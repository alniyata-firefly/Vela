//! QUIC-based external proxy outbounds: Hysteria2 (HTTP/3 auth + Salamander obfs + BBR)
//! and TUIC v5 (TLS exported keying material auth + 0-RTT multiplexed TCP streams).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, bail};
use blake2::{Blake2b, Digest};
use bytes::{BufMut, BytesMut};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use vela_routing::{ExternalOutboundConfig, ProtocolSpec};

use crate::outbound::TargetAddr;
use crate::transport::BoxedTransport;

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(6);
const HY2_TCP_REQ_ID: u64 = 0x401;
const HY2_AUTH_OK_STATUS: u16 = 233;
const TUIC_VERSION: u8 = 0x05;
const TUIC_CMD_AUTH: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct QuicPoolKey {
    server: String,
    port: u16,
    sni: String,
    alpn: Vec<String>,
    skip_cert_verify: bool,
    proto_tag: String,
}

struct PooledQuicSession {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    /// Keep Hysteria2 client HTTP/3 control stream open for the connection lifetime so peers
    /// never close with `H3_CLOSED_CRITICAL_STREAM`.
    _h3_control_tx: Option<quinn::SendStream>,
}

static QUIC_POOL: Lazy<DashMap<QuicPoolKey, Arc<AsyncMutex<Option<PooledQuicSession>>>>> =
    Lazy::new(DashMap::new);

/// Drop all pooled QUIC sessions on physical network handoff (e.g., Android Wi-Fi <-> 5G).
pub fn invalidate_quic_pool() {
    let entries: Vec<_> = QUIC_POOL.iter().map(|e| e.value().clone()).collect();
    QUIC_POOL.clear();
    for slot in entries {
        if let Ok(mut guard) = slot.try_lock() {
            if let Some(sess) = guard.take() {
                sess.conn.close(0u32.into(), b"network-changed");
            }
        }
    }
}

pub async fn dial_quic_tcp(
    cfg: &ExternalOutboundConfig,
    target: &TargetAddr,
) -> anyhow::Result<BoxedTransport> {
    let key = build_pool_key(cfg);
    let slot = QUIC_POOL
        .entry(key)
        .or_insert_with(|| Arc::new(AsyncMutex::new(None)))
        .clone();

    let conn = {
        let mut guard = slot.lock().await;
        let alive = guard
            .as_ref()
            .is_some_and(|s| s.conn.close_reason().is_none());
        if !alive {
            if let Some(old) = guard.take() {
                old.conn.close(0u32.into(), b"stale");
            }
            let fresh = establish_quic_session(cfg).await?;
            let conn = fresh.conn.clone();
            *guard = Some(fresh);
            conn
        } else {
            guard.as_ref().unwrap().conn.clone()
        }
    };

    match &cfg.protocol {
        ProtocolSpec::Hysteria2 { .. } => open_hysteria2_tcp(&conn, target).await,
        ProtocolSpec::Tuic { .. } => open_tuic_tcp(&conn, target).await,
        other => bail!("unsupported QUIC protocol {other:?}"),
    }
}

fn build_pool_key(cfg: &ExternalOutboundConfig) -> QuicPoolKey {
    let sni = cfg
        .transport
        .server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.server.as_str())
        .trim()
        .to_ascii_lowercase();
    let alpn = if cfg.transport.alpn.is_empty() {
        vec!["h3".to_owned()]
    } else {
        cfg.transport.alpn.clone()
    };
    let proto_tag = match &cfg.protocol {
        ProtocolSpec::Hysteria2 {
            password,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
        } => format!(
            "hy2:{}:{}:{}:{:?}:{:?}",
            password,
            obfs.as_deref().unwrap_or(""),
            obfs_password.as_deref().unwrap_or(""),
            up_mbps,
            down_mbps
        ),
        ProtocolSpec::Tuic {
            uuid,
            password,
            congestion_control,
            ..
        } => format!(
            "tuic:{}:{}:{}",
            uuid,
            password,
            congestion_control.as_deref().unwrap_or("bbr")
        ),
        other => format!("{other:?}"),
    };
    QuicPoolKey {
        server: cfg.server.trim().to_ascii_lowercase(),
        port: cfg.port,
        sni,
        alpn,
        skip_cert_verify: cfg.transport.skip_cert_verify,
        proto_tag,
    }
}

async fn resolve_udp_target(server: &str, port: u16) -> anyhow::Result<SocketAddr> {
    let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((trimmed, port)),
    )
    .await
    .with_context(|| format!("QUIC DNS lookup for {server}:{port} timed out"))?
    .with_context(|| format!("QUIC DNS lookup for {server}:{port} failed"))?
    .collect();
    if addrs.is_empty() {
        bail!("QUIC DNS lookup for {server}:{port} returned no addresses");
    }
    // Prefer IPv4 first on dual-stack mobile Wi-Fi without IPv6 uplink.
    addrs.sort_by_key(|a| a.is_ipv6());
    Ok(addrs[0])
}

fn build_quic_client_config(cfg: &ExternalOutboundConfig) -> anyhow::Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = if cfg.transport.skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipQuicCertVerification))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    tls_cfg.enable_early_data = true;
    tls_cfg.alpn_protocols = if cfg.transport.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        cfg.transport
            .alpn
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect()
    };

    let quic_crypto = QuicClientConfig::try_from(Arc::new(tls_cfg))
        .context("build Quinn rustls QuicClientConfig")?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(45)
            .try_into()
            .expect("valid idle timeout"),
    ));
    transport.receive_window((16 * 1024 * 1024u32).into());
    transport.stream_receive_window((8 * 1024 * 1024u32).into());
    transport.send_window(16 * 1024 * 1024);

    let use_cubic = matches!(
        &cfg.protocol,
        ProtocolSpec::Tuic {
            congestion_control: Some(cc),
            ..
        } if cc.eq_ignore_ascii_case("cubic")
    );
    if !use_cubic {
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

async fn establish_quic_session(cfg: &ExternalOutboundConfig) -> anyhow::Result<PooledQuicSession> {
    let remote = resolve_udp_target(&cfg.server, cfg.port).await?;
    let bind_addr: SocketAddr = if remote.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let std_udp = std::net::UdpSocket::bind(bind_addr)
        .with_context(|| format!("bind QUIC UDP socket {bind_addr}"))?;
    std_udp.set_nonblocking(true)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        crate::transport::apply_outbound_bypass_mark(std_udp.as_raw_fd(), Some(remote.ip()));
    }

    let runtime = quinn::default_runtime()
        .ok_or_else(|| anyhow::anyhow!("no Tokio runtime available for Quinn QUIC endpoint"))?;
    let mut endpoint = match &cfg.protocol {
        ProtocolSpec::Hysteria2 {
            obfs: Some(obfs),
            obfs_password: Some(obfs_pw),
            ..
        } if obfs.eq_ignore_ascii_case("salamander") && !obfs_pw.is_empty() => {
            let inner = runtime.wrap_udp_socket(std_udp)?;
            let wrapped: Arc<dyn AsyncUdpSocket> =
                Arc::new(SalamanderUdpSocket::new(inner, obfs_pw.as_bytes().to_vec()));
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                wrapped,
                runtime,
            )?
        }
        ProtocolSpec::Hysteria2 {
            obfs: Some(obfs), ..
        } if !obfs.trim().is_empty() && !obfs.eq_ignore_ascii_case("salamander") => {
            bail!("unsupported Hysteria2 obfs '{obfs}'")
        }
        _ => quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_udp, runtime)?,
    };
    endpoint.set_default_client_config(build_quic_client_config(cfg)?);

    let sni = cfg
        .transport
        .server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.server.as_str())
        .trim();

    let connecting = endpoint
        .connect(remote, sni)
        .with_context(|| format!("initiate QUIC connect to {remote} (SNI={sni})"))?;
    let conn = tokio::time::timeout(QUIC_HANDSHAKE_TIMEOUT, connecting)
        .await
        .with_context(|| format!("QUIC handshake to {remote} timed out"))?
        .with_context(|| format!("QUIC handshake to {remote} failed"))?;

    match &cfg.protocol {
        ProtocolSpec::Hysteria2 {
            password,
            down_mbps,
            ..
        } => {
            let h3_ctrl = authenticate_hysteria2(&conn, password, *down_mbps).await?;
            Ok(PooledQuicSession {
                _endpoint: endpoint,
                conn,
                _h3_control_tx: Some(h3_ctrl),
            })
        }
        ProtocolSpec::Tuic { uuid, password, .. } => {
            authenticate_tuic_v5(&conn, uuid, password).await?;
            Ok(PooledQuicSession {
                _endpoint: endpoint,
                conn,
                _h3_control_tx: None,
            })
        }
        other => bail!("unsupported QUIC protocol {other:?}"),
    }
}

// ============================================================================
// Hysteria2 (HTTP/3 POST /auth -> 233, TCP stream framing 0x401)
// ============================================================================

async fn authenticate_hysteria2(
    conn: &quinn::Connection,
    password: &str,
    down_mbps: Option<u32>,
) -> anyhow::Result<quinn::SendStream> {
    // Open client HTTP/3 control stream (type 0x00) + empty SETTINGS frame (type 0x04, len 0).
    let mut ctrl = conn
        .open_uni()
        .await
        .context("open Hysteria2 H3 control stream")?;
    ctrl.write_all(&[0x00, 0x04, 0x00])
        .await
        .context("write Hysteria2 H3 SETTINGS")?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("open Hysteria2 H3 auth stream")?;

    let cc_rx = down_mbps
        .map(|mbps| u64::from(mbps) * 125_000)
        .unwrap_or(0)
        .to_string();
    let pad = random_ascii_padding(64, 128);

    // Encode QPACK header block (RIC=0, DeltaBase=0, static indices + literal headers without Huffman).
    let mut qpack = BytesMut::with_capacity(256);
    qpack.put_u8(0x00); // Required Insert Count = 0
    qpack.put_u8(0x00); // Sign=0, Delta Base = 0
    qpack.put_u8(0xd4); // :method = POST (static table index 20)
    qpack.put_u8(0xd7); // :scheme = https (static table index 23)
    encode_qpack_literal_name_ref(&mut qpack, 0, b"hysteria"); // :authority = hysteria
    encode_qpack_literal_name_ref(&mut qpack, 1, b"/auth"); // :path = /auth
    encode_qpack_literal(&mut qpack, b"hysteria-auth", password.as_bytes());
    encode_qpack_literal(&mut qpack, b"hysteria-cc-rx", cc_rx.as_bytes());
    encode_qpack_literal(&mut qpack, b"hysteria-padding", pad.as_bytes());

    let mut frame = BytesMut::with_capacity(16 + qpack.len());
    encode_quic_varint(&mut frame, 0x01); // HTTP/3 HEADERS frame type
    encode_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);

    send.write_all(&frame)
        .await
        .context("write Hysteria2 H3 auth request")?;
    send.finish()
        .context("finish Hysteria2 H3 auth send stream")?;

    // Read HTTP/3 response HEADERS frame and verify `:status == 233`.
    let status = tokio::time::timeout(QUIC_HANDSHAKE_TIMEOUT, async {
        loop {
            let ftype = read_quic_varint(&mut recv).await?;
            let flen = read_quic_varint(&mut recv).await? as usize;
            if flen > 64 * 1024 {
                bail!("Hysteria2 H3 response frame too large: {flen}");
            }
            let mut body = vec![0u8; flen];
            recv.read_exact(&mut body).await?;
            if ftype == 0x01 {
                return parse_qpack_status(&body);
            }
        }
    })
    .await
    .context("Hysteria2 auth response timed out")??;

    if status != HY2_AUTH_OK_STATUS {
        bail!("Hysteria2 authentication rejected with HTTP/3 status {status}");
    }
    Ok(ctrl)
}

async fn open_hysteria2_tcp(
    conn: &quinn::Connection,
    target: &TargetAddr,
) -> anyhow::Result<BoxedTransport> {
    let (mut send, recv) = conn
        .open_bi()
        .await
        .context("open Hysteria2 TCP bidi stream")?;
    let addr_str = match target {
        TargetAddr::Ip(IpAddr::V6(v6), port) => format!("[{v6}]:{port}"),
        TargetAddr::Ip(IpAddr::V4(v4), port) => format!("{v4}:{port}"),
        TargetAddr::Domain(host, port) => format!("{host}:{port}"),
    };
    let pad = random_ascii_padding(16, 48);

    let mut hdr = BytesMut::with_capacity(32 + addr_str.len() + pad.len());
    encode_quic_varint(&mut hdr, HY2_TCP_REQ_ID);
    encode_quic_varint(&mut hdr, addr_str.len() as u64);
    hdr.extend_from_slice(addr_str.as_bytes());
    encode_quic_varint(&mut hdr, pad.len() as u64);
    hdr.extend_from_slice(pad.as_bytes());

    send.write_all(&hdr)
        .await
        .context("write Hysteria2 TCP request header")?;

    Ok(Box::new(Hysteria2TcpStream {
        send,
        recv,
        resp_parsed: false,
        resp_buf: BytesMut::with_capacity(64),
    }))
}

struct Hysteria2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    resp_parsed: bool,
    resp_buf: BytesMut,
}

impl Hysteria2TcpStream {
    fn try_parse_response(&mut self) -> io::Result<Option<usize>> {
        let buf = &self.resp_buf[..];
        if buf.is_empty() {
            return Ok(None);
        }
        let status = buf[0];
        let mut cursor = 1usize;
        let Some((msg_len, n1)) = decode_quic_varint_slice(&buf[cursor..]) else {
            return Ok(None);
        };
        cursor += n1;
        let msg_len = msg_len as usize;
        if buf.len() < cursor + msg_len {
            return Ok(None);
        }
        let msg = String::from_utf8_lossy(&buf[cursor..cursor + msg_len]).into_owned();
        cursor += msg_len;
        let Some((pad_len, n2)) = decode_quic_varint_slice(&buf[cursor..]) else {
            return Ok(None);
        };
        cursor += n2;
        let pad_len = pad_len as usize;
        if buf.len() < cursor + pad_len {
            return Ok(None);
        }
        cursor += pad_len;
        if status != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("Hysteria2 TCP rejected (status={status}): {msg}"),
            ));
        }
        Ok(Some(cursor))
    }
}

impl AsyncRead for Hysteria2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.resp_parsed {
            loop {
                if let Some(consumed) = self.try_parse_response()? {
                    let _ = self.resp_buf.split_to(consumed);
                    self.resp_parsed = true;
                    break;
                }
                let mut tmp = [0u8; 512];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.recv).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF before Hysteria2 TCP response header",
                            )));
                        }
                        self.resp_buf.extend_from_slice(filled);
                    }
                }
            }
        }
        if !self.resp_buf.is_empty() {
            let take = self.resp_buf.len().min(buf.remaining());
            let chunk = self.resp_buf.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

// ============================================================================
// TUIC v5 (TLS EKM Authenticate + 0-RTT Connect)
// ============================================================================

async fn authenticate_tuic_v5(
    conn: &quinn::Connection,
    uuid_str: &str,
    password: &str,
) -> anyhow::Result<()> {
    let uuid = Uuid::parse_str(uuid_str.trim()).context("invalid TUIC v5 UUID")?;
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| anyhow::anyhow!("TUIC v5 TLS keying material export failed"))?;

    let mut uni = conn.open_uni().await.context("open TUIC v5 auth stream")?;
    let mut pkt = [0u8; 2 + 16 + 32];
    pkt[0] = TUIC_VERSION;
    pkt[1] = TUIC_CMD_AUTH;
    pkt[2..18].copy_from_slice(uuid.as_bytes());
    pkt[18..50].copy_from_slice(&token);
    uni.write_all(&pkt)
        .await
        .context("write TUIC v5 Authenticate packet")?;
    uni.finish().context("finish TUIC v5 Authenticate stream")?;
    Ok(())
}

async fn open_tuic_tcp(
    conn: &quinn::Connection,
    target: &TargetAddr,
) -> anyhow::Result<BoxedTransport> {
    let (mut send, recv) = conn
        .open_bi()
        .await
        .context("open TUIC v5 Connect bidi stream")?;
    let mut hdr = BytesMut::with_capacity(64);
    hdr.put_u8(TUIC_VERSION);
    hdr.put_u8(TUIC_CMD_CONNECT);
    match target {
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.len() > 255 {
                bail!("TUIC v5 domain exceeds 255 bytes");
            }
            hdr.put_u8(0x00); // Domain
            hdr.put_u8(b.len() as u8);
            hdr.extend_from_slice(b);
            hdr.put_u16(*port);
        }
        TargetAddr::Ip(IpAddr::V4(v4), port) => {
            hdr.put_u8(0x01); // IPv4
            hdr.extend_from_slice(&v4.octets());
            hdr.put_u16(*port);
        }
        TargetAddr::Ip(IpAddr::V6(v6), port) => {
            hdr.put_u8(0x02); // IPv6
            hdr.extend_from_slice(&v6.octets());
            hdr.put_u16(*port);
        }
    }
    send.write_all(&hdr)
        .await
        .context("write TUIC v5 Connect header")?;

    Ok(Box::new(QuicBidiStream { send, recv }))
}

struct QuicBidiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicBidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

// ============================================================================
// Hysteria2 Salamander UDP Obfuscation (BLAKE2b-256(password || salt))
// ============================================================================

struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Vec<u8>,
}

impl SalamanderUdpSocket {
    fn new(inner: Arc<dyn AsyncUdpSocket>, password: Vec<u8>) -> Self {
        Self { inner, password }
    }

    fn derive_key(&self, salt: &[u8; 8]) -> [u8; 32] {
        let mut hasher = Blake2b256::new();
        hasher.update(&self.password);
        hasher.update(salt);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn obfuscate(&self, plain: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = self.derive_key(&salt);
        let mut out = Vec::with_capacity(8 + plain.len());
        out.extend_from_slice(&salt);
        for (i, &b) in plain.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        out
    }

    fn deobfuscate_in_place(&self, pkt: &mut [u8]) -> Option<usize> {
        if pkt.len() < 8 {
            return None;
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&pkt[..8]);
        let key = self.derive_key(&salt);
        let payload_len = pkt.len() - 8;
        for i in 0..payload_len {
            pkt[i] = pkt[8 + i] ^ key[i % 32];
        }
        Some(payload_len)
    }
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket").finish()
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            let obfs = self.obfuscate(chunk);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &obfs,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    let total_len = meta[i].len;
                    let old_stride = meta[i].stride.max(1);
                    if old_stride >= total_len {
                        let slice = &mut bufs[i][..total_len];
                        if let Some(plain_len) = self.deobfuscate_in_place(slice) {
                            meta[i].len = plain_len;
                            meta[i].stride = plain_len;
                        } else {
                            meta[i].len = 0;
                            meta[i].stride = 0;
                        }
                    } else {
                        // Deobfuscate each GRO-coalesced UDP datagram independently.
                        let new_stride = old_stride.saturating_sub(8);
                        let mut write_pos = 0usize;
                        let mut read_pos = 0usize;
                        while read_pos < total_len {
                            let seg_len = (total_len - read_pos).min(old_stride);
                            if seg_len <= 8 {
                                break;
                            }
                            let mut salt = [0u8; 8];
                            salt.copy_from_slice(&bufs[i][read_pos..read_pos + 8]);
                            let key = self.derive_key(&salt);
                            let plain_len = seg_len - 8;
                            for j in 0..plain_len {
                                bufs[i][write_pos + j] = bufs[i][read_pos + 8 + j] ^ key[j % 32];
                            }
                            write_pos += plain_len;
                            read_pos += seg_len;
                        }
                        meta[i].len = write_pos;
                        meta[i].stride = new_stride;
                    }
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

// ============================================================================
// RFC 9000 Varint & Minimal RFC 9204 QPACK Helpers (Zero External H3 Crates)
// ============================================================================

fn encode_quic_varint(out: &mut BytesMut, val: u64) {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        out.put_u16(0x4000 | (val as u16));
    } else if val < (1 << 30) {
        out.put_u32(0x8000_0000 | (val as u32));
    } else {
        out.put_u64(0xc000_0000_0000_0000 | val);
    }
}

fn decode_quic_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, len))
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut v = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            v = (v << 8) | u64::from(b);
        }
    }
    Ok(v)
}

fn encode_qpack_prefixed_int(out: &mut BytesMut, prefix_bits: u8, first_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.put_u8(first_mask | (val as u8));
    } else {
        out.put_u8(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.put_u8(((val & 0x7f) | 0x80) as u8);
            val >>= 7;
        }
        out.put_u8(val as u8);
    }
}

fn encode_qpack_literal_name_ref(out: &mut BytesMut, static_idx: usize, value: &[u8]) {
    // 01 N=0 T=1 (static) + 4-bit index
    encode_qpack_prefixed_int(out, 4, 0x50, static_idx);
    // H=0 (raw UTF-8) + 7-bit length
    encode_qpack_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn encode_qpack_literal(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    // 001 N=0 H=0 + 3-bit name length
    encode_qpack_prefixed_int(out, 3, 0x20, name.len());
    out.extend_from_slice(name);
    // H=0 + 7-bit value length
    encode_qpack_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn decode_qpack_prefixed_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let mask = (1usize << prefix_bits) - 1;
    let mut val = usize::from(first) & mask;
    if val < mask {
        return Some((val, 1));
    }
    let mut shift = 0usize;
    let mut idx = 1usize;
    loop {
        let b = *buf.get(idx)?;
        idx += 1;
        val = val.checked_add(usize::from(b & 0x7f).checked_shl(shift as u32)?)?;
        if (b & 0x80) == 0 {
            return Some((val, idx));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

/// Extract `:status` from an HTTP/3 QPACK header block (handles both static indexed status codes
/// and literal `:status` fields such as Hysteria2's `233`).
fn parse_qpack_status(block: &[u8]) -> anyhow::Result<u16> {
    let mut pos = 0usize;
    // Skip Required Insert Count + Delta Base (both 8-bit/7-bit prefixed ints).
    let (_, n1) = decode_qpack_prefixed_int(&block[pos..], 8).context("QPACK missing RIC")?;
    pos += n1;
    let (_, n2) = decode_qpack_prefixed_int(&block[pos..], 7).context("QPACK missing DeltaBase")?;
    pos += n2;

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line (1 T idx(6))
            let is_static = (b & 0x40) != 0;
            let (idx, n) =
                decode_qpack_prefixed_int(&block[pos..], 6).context("QPACK indexed field")?;
            pos += n;
            if is_static {
                let status = match idx {
                    24 => Some(103),
                    25 => Some(200),
                    26 => Some(304),
                    27 => Some(404),
                    28 => Some(503),
                    63 => Some(100),
                    64 => Some(204),
                    65 => Some(206),
                    66 => Some(302),
                    67 => Some(400),
                    68 => Some(403),
                    69 => Some(421),
                    70 => Some(425),
                    71 => Some(500),
                    _ => None,
                };
                if let Some(code) = status {
                    return Ok(code);
                }
            }
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference (01 N T idx(4))
            let is_static = (b & 0x10) != 0;
            let (idx, n) =
                decode_qpack_prefixed_int(&block[pos..], 4).context("QPACK name-ref idx")?;
            pos += n;
            let huffman = (*block.get(pos).context("QPACK val byte")? & 0x80) != 0;
            let (vlen, vn) =
                decode_qpack_prefixed_int(&block[pos..], 7).context("QPACK val len")?;
            pos += vn;
            if pos + vlen > block.len() {
                bail!("QPACK literal value truncated");
            }
            let raw_val = &block[pos..pos + vlen];
            pos += vlen;
            // Static table indices 24..=28 and 63..=71 all have name `:status`.
            let is_status_name = is_static && (matches!(idx, 24..=28 | 63..=71));
            if is_status_name {
                let decoded = if huffman {
                    decode_hpack_huffman_digits(raw_val)?
                } else {
                    std::str::from_utf8(raw_val)?.to_owned()
                };
                return Ok(decoded.trim().parse::<u16>()?);
            }
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name (001 N H name_len(3))
            let name_huff = (b & 0x08) != 0;
            let (nlen, nn) =
                decode_qpack_prefixed_int(&block[pos..], 3).context("QPACK name len")?;
            pos += nn;
            if pos + nlen > block.len() {
                bail!("QPACK literal name truncated");
            }
            let raw_name = &block[pos..pos + nlen];
            pos += nlen;
            let val_huff = (*block.get(pos).context("QPACK val byte")? & 0x80) != 0;
            let (vlen, vn) =
                decode_qpack_prefixed_int(&block[pos..], 7).context("QPACK val len")?;
            pos += vn;
            if pos + vlen > block.len() {
                bail!("QPACK literal value truncated");
            }
            let raw_val = &block[pos..pos + vlen];
            pos += vlen;
            if !name_huff && raw_name == b":status" {
                let decoded = if val_huff {
                    decode_hpack_huffman_digits(raw_val)?
                } else {
                    std::str::from_utf8(raw_val)?.to_owned()
                };
                return Ok(decoded.trim().parse::<u16>()?);
            }
        } else {
            bail!("unsupported QPACK field line prefix 0x{b:02x}");
        }
    }
    bail!("HTTP/3 response missing :status header")
}

/// Minimal RFC 7541 Appendix B Huffman decoder for ASCII digits `'0'..='9'` (HTTP status codes
/// sent by Hysteria2 servers using Go `qpack.Encoder`, which Huffman-encodes `"233"`).
fn decode_hpack_huffman_digits(encoded: &[u8]) -> anyhow::Result<String> {
    // RFC 7541 Huffman codes for '0'..'9':
    // '0' = 00000 (5 bits, 0x00)
    // '1' = 00001 (5 bits, 0x01)
    // '2' = 00010 (5 bits, 0x02)
    // '3' = 011000 (6 bits, 0x18)
    // '4' = 011001 (6 bits, 0x19)
    // '5' = 011010 (6 bits, 0x1a)
    // '6' = 011011 (6 bits, 0x1b)
    // '7' = 011100 (6 bits, 0x1c)
    // '8' = 011101 (6 bits, 0x1d)
    // '9' = 011110 (6 bits, 0x1e)
    let mut bits: u64 = 0;
    let mut nbits: u8 = 0;
    let mut out = String::new();
    for &byte in encoded {
        bits = (bits << 8) | u64::from(byte);
        nbits += 8;
        loop {
            if nbits >= 5 {
                let top5 = ((bits >> (nbits - 5)) & 0x1f) as u8;
                if top5 <= 2 {
                    out.push((b'0' + top5) as char);
                    nbits -= 5;
                    continue;
                }
            }
            if nbits >= 6 {
                let top6 = ((bits >> (nbits - 6)) & 0x3f) as u8;
                if (0x18..=0x1e).contains(&top6) {
                    out.push((b'3' + (top6 - 0x18)) as char);
                    nbits -= 6;
                    continue;
                }
            }
            break;
        }
        // Every digit code is 5 or 6 bits and EOS padding is at most 7 bits, so >= 8 leftover
        // unmatched bits guarantees invalid input (and prevents shift/u8 overflow on long inputs).
        if nbits >= 8 {
            bail!("invalid Huffman-encoded HTTP status");
        }
    }
    // Remaining trailing bits (<= 7) must all be 1s (EOS padding).
    if nbits > 7 || (nbits > 0 && (bits & ((1u64 << nbits) - 1)) != ((1u64 << nbits) - 1)) {
        bail!("invalid Huffman-encoded HTTP status");
    }
    Ok(out)
}

fn random_ascii_padding(min_len: usize, max_len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    let mut b = [0u8; 1];
    rng.fill_bytes(&mut b);
    let span = (max_len - min_len).max(1);
    let len = min_len + (b[0] as usize % span);
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    for c in &mut buf {
        *c = ALPHABET[(*c as usize) % ALPHABET.len()];
    }
    String::from_utf8(buf).expect("ASCII padding")
}

#[derive(Debug)]
struct SkipQuicCertVerification;

impl rustls::client::danger::ServerCertVerifier for SkipQuicCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::rustls::QuicServerConfig;
    use tokio::io::AsyncWriteExt;
    use vela_routing::TransportSpec;

    fn generate_self_signed_server_config(alpn: &[&[u8]]) -> quinn::ServerConfig {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        tls.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let quic_srv = QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        quinn::ServerConfig::with_crypto(Arc::new(quic_srv))
    }

    #[test]
    fn decodes_huffman_and_plaintext_hysteria2_status_233() {
        // Plaintext literal `:status` = "233"
        let mut blk = BytesMut::new();
        blk.put_u8(0x00);
        blk.put_u8(0x00);
        encode_qpack_literal_name_ref(&mut blk, 25, b"233");
        assert_eq!(parse_qpack_status(&blk).unwrap(), 233);

        // RFC 7541 Huffman for "233":
        // '2' = 00010 (5b), '3' = 011000 (6b), '3' = 011000 (6b), pad = 1111111 (7b)
        // bits: 00010_011 | 000_01100 | 0_1111111 = 0x13, 0x0c, 0x7f
        let huff_233 = [0x13u8, 0x0c, 0x7f];
        assert_eq!(decode_hpack_huffman_digits(&huff_233).unwrap(), "233");
        let mut hblk = BytesMut::new();
        hblk.put_u8(0x00);
        hblk.put_u8(0x00);
        encode_qpack_prefixed_int(&mut hblk, 4, 0x50, 25);
        encode_qpack_prefixed_int(&mut hblk, 7, 0x80, huff_233.len());
        hblk.extend_from_slice(&huff_233);
        assert_eq!(parse_qpack_status(&hblk).unwrap(), 233);
    }

    #[tokio::test]
    async fn hysteria2_auth_salamander_and_multiplexed_tcp_echo() {
        let srv_cfg = generate_self_signed_server_config(&[b"h3"]);
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let addr = std_udp.local_addr().unwrap();
        let rt = quinn::default_runtime().unwrap();
        let wrapped: Arc<dyn AsyncUdpSocket> = Arc::new(SalamanderUdpSocket::new(
            rt.wrap_udp_socket(std_udp).unwrap(),
            b"salamander-secret".to_vec(),
        ));
        let server_ep = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(srv_cfg),
            wrapped,
            rt,
        )
        .unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            // 1. Accept H3 auth bidi stream and reply HTTP/3 HEADERS :status=233 (Huffman encoded)
            let (mut auth_tx, mut auth_rx) = conn.accept_bi().await.unwrap();
            let ftype = read_quic_varint(&mut auth_rx).await.unwrap();
            let flen = read_quic_varint(&mut auth_rx).await.unwrap() as usize;
            assert_eq!(ftype, 0x01);
            let mut body = vec![0u8; flen];
            auth_rx.read_exact(&mut body).await.unwrap();
            assert!(body.windows(10).any(|w| w == b"hy2-secret"));
            let mut resp_qpack = BytesMut::new();
            resp_qpack.put_u8(0x00);
            resp_qpack.put_u8(0x00);
            encode_qpack_prefixed_int(&mut resp_qpack, 4, 0x50, 25);
            encode_qpack_prefixed_int(&mut resp_qpack, 7, 0x80, 3);
            resp_qpack.extend_from_slice(&[0x13, 0x0c, 0x7f]); // Huffman "233"
            let mut frame = BytesMut::new();
            encode_quic_varint(&mut frame, 0x01);
            encode_quic_varint(&mut frame, resp_qpack.len() as u64);
            frame.extend_from_slice(&resp_qpack);
            auth_tx.write_all(&frame).await.unwrap();
            auth_tx.finish().unwrap();

            // 2. Serve 2 multiplexed Hysteria2 TCP streams on the same QUIC connection
            for _ in 0..2 {
                let (mut s_tx, mut s_rx) = conn.accept_bi().await.unwrap();
                let req_id = read_quic_varint(&mut s_rx).await.unwrap();
                assert_eq!(req_id, HY2_TCP_REQ_ID);
                let alen = read_quic_varint(&mut s_rx).await.unwrap() as usize;
                let mut abuf = vec![0u8; alen];
                s_rx.read_exact(&mut abuf).await.unwrap();
                let plen = read_quic_varint(&mut s_rx).await.unwrap() as usize;
                let mut pbuf = vec![0u8; plen];
                s_rx.read_exact(&mut pbuf).await.unwrap();
                // Send OK response (status=0, msg="", pad="")
                s_tx.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
                let mut echo = [0u8; 16];
                let n = s_rx.read(&mut echo).await.unwrap().unwrap();
                s_tx.write_all(&echo[..n]).await.unwrap();
                s_tx.finish().unwrap();
                let _ = s_rx.read(&mut echo).await;
            }
            let _ = conn.closed().await;
        });

        let cfg = ExternalOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: addr.port(),
            protocol: ProtocolSpec::Hysteria2 {
                password: "hy2-secret".to_owned(),
                obfs: Some("salamander".to_owned()),
                obfs_password: Some("salamander-secret".to_owned()),
                up_mbps: Some(50),
                down_mbps: Some(200),
            },
            transport: TransportSpec {
                network: "udp".to_owned(),
                tls: true,
                server_name: Some("localhost".to_owned()),
                skip_cert_verify: true,
                alpn: vec!["h3".to_owned()],
                ..Default::default()
            },
            udp: true,
        };

        for msg in [b"hy2-stream-1".as_slice(), b"hy2-stream-2".as_slice()] {
            let mut s = dial_quic_tcp(&cfg, &TargetAddr::Domain("example.com".to_owned(), 443))
                .await
                .unwrap();
            s.write_all(msg).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, msg);
            let _ = s.shutdown().await;
        }
        server_task.abort();
    }

    #[tokio::test]
    async fn tuic_v5_ekm_auth_and_dual_stack_connect_echo() {
        let srv_cfg = generate_self_signed_server_config(&[b"h3"]);
        let server_ep = quinn::Endpoint::server(srv_cfg, "[::1]:0".parse().unwrap()).unwrap();
        let addr = server_ep.local_addr().unwrap();
        let uuid = Uuid::from_bytes([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77,
        ]);
        let uuid_str = uuid.to_string();

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();

            let mut expected_token = [0u8; 32];
            conn.export_keying_material(&mut expected_token, uuid.as_bytes(), b"tuic-pw")
                .unwrap();
            let mut auth_rx = conn.accept_uni().await.unwrap();
            let mut auth_pkt = [0u8; 50];
            auth_rx.read_exact(&mut auth_pkt).await.unwrap();
            assert_eq!(auth_pkt[0], TUIC_VERSION);
            assert_eq!(auth_pkt[1], TUIC_CMD_AUTH);
            assert_eq!(&auth_pkt[2..18], uuid.as_bytes());
            assert_eq!(&auth_pkt[18..50], &expected_token);

            let (mut s_tx, mut s_rx) = conn.accept_bi().await.unwrap();
            let mut hdr = [0u8; 3];
            s_rx.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], TUIC_VERSION);
            assert_eq!(hdr[1], TUIC_CMD_CONNECT);
            assert_eq!(hdr[2], 0x02); // IPv6 target
            let mut ip6_port = [0u8; 18];
            s_rx.read_exact(&mut ip6_port).await.unwrap();
            let mut buf = [0u8; 11];
            s_rx.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tuic-v6-ok!");
            s_tx.write_all(&buf).await.unwrap();
            s_tx.finish().unwrap();
            let _ = s_rx.read(&mut buf).await;
            let _ = conn.closed().await;
        });

        let cfg = ExternalOutboundConfig {
            server: "::1".to_owned(),
            port: addr.port(),
            protocol: ProtocolSpec::Tuic {
                uuid: uuid_str,
                password: "tuic-pw".to_owned(),
                congestion_control: Some("bbr".to_owned()),
            },
            transport: TransportSpec {
                network: "udp".to_owned(),
                tls: true,
                server_name: Some("localhost".to_owned()),
                skip_cert_verify: true,
                alpn: vec!["h3".to_owned()],
                ..Default::default()
            },
            udp: true,
        };

        let mut s = dial_quic_tcp(
            &cfg,
            &TargetAddr::Ip(IpAddr::V6("2001:db8::1".parse().unwrap()), 443),
        )
        .await
        .unwrap();
        s.write_all(b"tuic-v6-ok!").await.unwrap();
        let mut got = [0u8; 11];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tuic-v6-ok!");
        let _ = s.shutdown().await;
        server_task.abort();
    }

    #[test]
    fn huffman_decoder_rejects_malformed_long_input_without_overflow() {
        // 0xff bytes never match any 5- or 6-bit digit code; previously nbits grew past 64/255.
        let malformed = [0xffu8; 40];
        assert!(decode_hpack_huffman_digits(&malformed).is_err());
        let malformed_mid = [0xaa; 16];
        assert!(decode_hpack_huffman_digits(&malformed_mid).is_err());
    }
}
