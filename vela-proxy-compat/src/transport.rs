//! Orthogonal transport layer for external L4 proxy outbounds:
//! TCP, TLS (cached rustls TlsConnector w/ Session Resumption), REALITY (with Linux kTLS offload),
//! HTTPUpgrade, and zero-copy WebSocket framing.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use bytes::{Buf, BufMut, BytesMut};
use dashmap::DashMap;
use once_cell::sync::Lazy;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use vela_routing::TransportSpec;

const SERVER_ADDR_CACHE_TTL: Duration = Duration::from_secs(120);
const SERVER_CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);
const FAILED_ADDR_COOLDOWN_TTL: Duration = Duration::from_secs(30);
const HAPPY_EYEBALLS_MAX_CANDIDATES: usize = 4;

struct CachedServerAddrs {
    addrs: Vec<SocketAddr>,
    preferred_v6: bool,
    expires_at: Instant,
}

static SERVER_ADDR_CACHE: Lazy<DashMap<(String, u16), CachedServerAddrs>> = Lazy::new(DashMap::new);

static FAILED_ADDR_COOLDOWN: Lazy<DashMap<SocketAddr, Instant>> = Lazy::new(DashMap::new);

/// Flush cached proxy server IPs and failed-address cooldowns (e.g., on Android Wi-Fi <-> 5G switch).
pub fn invalidate_network_caches() {
    SERVER_ADDR_CACHE.clear();
    FAILED_ADDR_COOLDOWN.clear();
}

fn is_addr_cooled_down(addr: SocketAddr, now: Instant) -> bool {
    match FAILED_ADDR_COOLDOWN.get(&addr) {
        Some(expires) if *expires > now => true,
        Some(_) => {
            FAILED_ADDR_COOLDOWN.remove(&addr);
            false
        }
        None => false,
    }
}

fn mark_addr_failed(addr: SocketAddr) {
    let now = Instant::now();
    if FAILED_ADDR_COOLDOWN.len() >= 1024 {
        FAILED_ADDR_COOLDOWN.retain(|_, exp| *exp > now);
    }
    FAILED_ADDR_COOLDOWN.insert(addr, now + FAILED_ADDR_COOLDOWN_TTL);
}

async fn connect_tcp_cached(server: &str, port: u16) -> anyhow::Result<TcpStream> {
    let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        let tcp = tokio::time::timeout(
            SERVER_CONNECT_ATTEMPT_TIMEOUT,
            TcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        .with_context(|| format!("TCP connect to {server}:{port} timed out"))?
        .with_context(|| format!("TCP connect to {server}:{port} failed"))?;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    let key = (trimmed.to_ascii_lowercase(), port);
    let now = Instant::now();
    if let Some(cached) = SERVER_ADDR_CACHE.get(&key) {
        if cached.expires_at > now && !cached.addrs.is_empty() {
            let mut candidates = cached.addrs.clone();
            let pref_v6 = cached.preferred_v6;
            drop(cached);
            candidates.sort_by_key(|a| a.is_ipv6() != pref_v6);
            if let Ok((tcp, used_v6)) = try_connect_candidates(&candidates).await {
                if used_v6 != pref_v6 {
                    if let Some(mut entry) = SERVER_ADDR_CACHE.get_mut(&key) {
                        entry.preferred_v6 = used_v6;
                    }
                }
                return Ok(tcp);
            }
            // Cached IPs failed — invalidate and re-resolve once.
            SERVER_ADDR_CACHE.remove(&key);
        }
    }

    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        SERVER_CONNECT_ATTEMPT_TIMEOUT,
        tokio::net::lookup_host((trimmed, port)),
    )
    .await
    .with_context(|| format!("DNS lookup for {server}:{port} timed out"))?
    .with_context(|| format!("DNS lookup for {server}:{port} failed"))?
    .collect();
    if resolved.is_empty() {
        bail!("DNS lookup for {server}:{port} returned no addresses");
    }

    // Prefer IPv4 first on cold lookup when both families exist to avoid unreachable-v6 stalls
    // on IPv4-only Wi-Fi networks, then remember whichever family actually succeeds.
    let mut ordered = resolved;
    ordered.sort_by_key(|a| a.is_ipv6());
    let (tcp, used_v6) = try_connect_candidates(&ordered)
        .await
        .with_context(|| format!("TCP connect to {server}:{port} failed"))?;

    if SERVER_ADDR_CACHE.len() >= 1024 {
        SERVER_ADDR_CACHE.retain(|_, v| v.expires_at > now);
    }
    SERVER_ADDR_CACHE.insert(
        key,
        CachedServerAddrs {
            addrs: ordered,
            preferred_v6: used_v6,
            expires_at: now + SERVER_ADDR_CACHE_TTL,
        },
    );
    Ok(tcp)
}

async fn try_connect_candidates(candidates: &[SocketAddr]) -> anyhow::Result<(TcpStream, bool)> {
    if candidates.is_empty() {
        bail!("no candidate TCP address provided");
    }
    if candidates.len() == 1 {
        let addr = candidates[0];
        return match tokio::time::timeout(SERVER_CONNECT_ATTEMPT_TIMEOUT, TcpStream::connect(addr))
            .await
        {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                FAILED_ADDR_COOLDOWN.remove(&addr);
                Ok((tcp, addr.is_ipv6()))
            }
            Ok(Err(e)) => {
                mark_addr_failed(addr);
                Err(anyhow::Error::from(e))
            }
            Err(e) => {
                mark_addr_failed(addr);
                Err(anyhow::Error::from(e))
            }
        };
    }

    // RFC 8305 Happy Eyeballs staggered concurrent dialing:
    // - Deprioritize addresses that failed within the last 30s.
    // - Launch candidate 0 immediately; if it fails fast or takes >250ms, start the next
    //   candidate in parallel (up to 4 total). First connected stream wins; losers are aborted.
    let now = Instant::now();
    let mut ordered: Vec<SocketAddr> = candidates.to_vec();
    ordered.sort_by_key(|&a| is_addr_cooled_down(a, now));
    ordered.truncate(HAPPY_EYEBALLS_MAX_CANDIDATES);

    let mut set: tokio::task::JoinSet<(SocketAddr, anyhow::Result<TcpStream>)> =
        tokio::task::JoinSet::new();
    let spawn_one = |set: &mut tokio::task::JoinSet<(SocketAddr, anyhow::Result<TcpStream>)>,
                     addr: SocketAddr| {
        set.spawn(async move {
            let res =
                tokio::time::timeout(SERVER_CONNECT_ATTEMPT_TIMEOUT, TcpStream::connect(addr))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r.map_err(anyhow::Error::from));
            (addr, res)
        });
    };

    let mut next_idx = 0usize;
    spawn_one(&mut set, ordered[next_idx]);
    next_idx += 1;

    let mut last_err: Option<anyhow::Error> = None;
    while !set.is_empty() || next_idx < ordered.len() {
        if next_idx < ordered.len() {
            tokio::select! {
                biased;
                maybe_joined = set.join_next() => {
                    if let Some(Ok((addr, res))) = maybe_joined {
                        match res {
                            Ok(tcp) => {
                                let _ = tcp.set_nodelay(true);
                                FAILED_ADDR_COOLDOWN.remove(&addr);
                                set.abort_all();
                                return Ok((tcp, addr.is_ipv6()));
                            }
                            Err(e) => {
                                mark_addr_failed(addr);
                                last_err = Some(e);
                                // Fast failure: immediately launch next candidate without waiting 250ms.
                                spawn_one(&mut set, ordered[next_idx]);
                                next_idx += 1;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(HAPPY_EYEBALLS_STAGGER) => {
                    spawn_one(&mut set, ordered[next_idx]);
                    next_idx += 1;
                }
            }
        } else if let Some(joined) = set.join_next().await {
            if let Ok((addr, res)) = joined {
                match res {
                    Ok(tcp) => {
                        let _ = tcp.set_nodelay(true);
                        FAILED_ADDR_COOLDOWN.remove(&addr);
                        set.abort_all();
                        return Ok((tcp, addr.is_ipv6()));
                    }
                    Err(e) => {
                        mark_addr_failed(addr);
                        last_err = Some(e);
                    }
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no candidate TCP address connected")))
}

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TransportStream for T {}

pub type BoxedTransport = Box<dyn TransportStream>;

static ROOT_CERTS: Lazy<Arc<rustls::RootCertStore>> = Lazy::new(|| {
    Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
});

static TLS_CONNECTOR_CACHE: Lazy<DashMap<(bool, Vec<Vec<u8>>), Arc<TlsConnector>>> =
    Lazy::new(DashMap::new);

/// Return a process-wide cached `TlsConnector` keyed by `(skip_cert_verify, alpn)`.
/// Reusing `ClientConfig` avoids cloning ~140 Mozilla roots per connection and enables
/// TLS 1.3 session ticket resumption across outbound dials and probes.
pub fn shared_tls_connector(
    skip_cert_verify: bool,
    alpn: &[String],
) -> anyhow::Result<Arc<TlsConnector>> {
    let alpn_bytes: Vec<Vec<u8>> = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    let cache_key = (skip_cert_verify, alpn_bytes.clone());
    if let Some(existing) = TLS_CONNECTOR_CACHE.get(&cache_key) {
        return Ok(existing.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(ROOT_CERTS.clone())
            .with_no_client_auth()
    };
    if !alpn_bytes.is_empty() {
        cfg.alpn_protocols = alpn_bytes;
    }
    let connector = Arc::new(TlsConnector::from(Arc::new(cfg)));
    TLS_CONNECTOR_CACHE.insert(cache_key, connector.clone());
    Ok(connector)
}

pub struct TransportDialer;

impl TransportDialer {
    pub async fn connect(
        server: &str,
        port: u16,
        spec: &TransportSpec,
    ) -> anyhow::Result<BoxedTransport> {
        let tcp = connect_tcp_cached(server, port).await?;

        // 1. Security layer: REALITY (with Linux kTLS offload) or cached rustls TLS or cleartext.
        let mut stream: BoxedTransport = if let Some(pbk) = &spec.reality_public_key {
            #[cfg(target_os = "linux")]
            let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&tcp);

            let sni = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(server);
            let public_key = vela_reality::decode_key_32(pbk, "public_key")?;
            let short_id = match spec.reality_short_id.as_deref() {
                Some(sid) if !sid.is_empty() => vela_reality::decode_short_id(sid)?,
                _ => Vec::new(),
            };
            let fingerprint = spec
                .fingerprint
                .as_deref()
                .map(vela_reality::FingerprintProfile::parse)
                .transpose()?
                .unwrap_or_default();
            let cfg = vela_reality::RealityClientConfig {
                server_name: sni.to_owned(),
                public_key,
                short_id,
                fingerprint,
                padding: false,
                ktls: true,
            };
            let mut reality_stream = vela_reality::connect_reality(tcp, &cfg)
                .await
                .context("REALITY client handshake failed")?;

            #[cfg(target_os = "linux")]
            {
                let _ = reality_stream.try_enable_ktls(raw_fd);
                match reality_stream.into_inner_if_full_ktls() {
                    Ok(raw_tcp) => Box::new(raw_tcp),
                    Err(s) => Box::new(s),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                Box::new(reality_stream)
            }
        } else if spec.tls {
            let sni_host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(server);
            let connector = shared_tls_connector(spec.skip_cert_verify, &spec.alpn)?;
            let sni = ServerName::try_from(sni_host.to_owned())
                .map_err(|_| anyhow::anyhow!("invalid TLS SNI: {sni_host}"))?;
            let tls_stream = connector
                .connect(sni, tcp)
                .await
                .context("TLS client handshake failed")?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };

        // 2. Framing layer (orthogonal to TLS/REALITY): tcp | ws | httpupgrade
        match spec.network.to_ascii_lowercase().as_str() {
            "" | "tcp" => Ok(stream),
            "httpupgrade" => {
                let leftover = perform_http_upgrade(&mut stream, server, spec, "websocket").await?;
                if leftover.is_empty() {
                    Ok(stream)
                } else {
                    Ok(Box::new(PrefixedReadStream {
                        inner: stream,
                        prefix: leftover,
                    }))
                }
            }
            "ws" | "websocket" => {
                let leftover = perform_http_upgrade(&mut stream, server, spec, "websocket").await?;
                Ok(Box::new(WsBinaryStream::with_initial_raw(stream, leftover)))
            }
            other => bail!("transport network '{other}' is not yet enabled on TCP dialer"),
        }
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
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

/// Performs HTTP/1.1 Upgrade using buffered chunk reads (1-2 syscalls instead of 1-byte reads)
/// and returns any pipelined trailing bytes after `\r\n\r\n`.
async fn perform_http_upgrade(
    stream: &mut BoxedTransport,
    server: &str,
    spec: &TransportSpec,
    upgrade_proto: &str,
) -> anyhow::Result<BytesMut> {
    let path = spec
        .ws_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let host = spec
        .ws_headers
        .get("Host")
        .or_else(|| spec.ws_headers.get("host"))
        .map(String::as_str)
        .or(spec.server_name.as_deref())
        .unwrap_or(server);
    let mut key_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: {upgrade_proto}\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in &spec.ws_headers {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = BytesMut::with_capacity(512);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if resp.len() >= 4096 {
            bail!("HTTP Upgrade header exceeded 4096 bytes");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("EOF during HTTP Upgrade handshake");
        }
        resp.extend_from_slice(&chunk[..n]);
    };
    let header_bytes = resp.split_to(header_end);
    let header = std::str::from_utf8(&header_bytes).unwrap_or("");
    if !header.starts_with("HTTP/1.1 101") && !header.starts_with("HTTP/1.0 101") {
        bail!(
            "HTTP Upgrade rejected: {}",
            header.lines().next().unwrap_or("")
        );
    }
    Ok(resp)
}

struct PrefixedReadStream {
    inner: BoxedTransport,
    prefix: BytesMut,
}

impl AsyncRead for PrefixedReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedReadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Zero-copy RFC 6455 binary WebSocket frame wrapper with word-wide masking and `BytesMut` framing.
struct WsBinaryStream {
    inner: BoxedTransport,
    rx_raw: BytesMut,
    pending_frame_remaining: usize,
    write_frame: BytesMut,
    write_plain_len: usize,
}

impl WsBinaryStream {
    fn with_initial_raw(inner: BoxedTransport, initial_raw: BytesMut) -> Self {
        Self {
            inner,
            rx_raw: initial_raw,
            pending_frame_remaining: 0,
            write_frame: BytesMut::with_capacity(16 * 1024 + 16),
            write_plain_len: 0,
        }
    }
}

#[inline]
fn apply_ws_mask_wordwise(dst: &mut [u8], src: &[u8], mask: [u8; 4]) {
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut i = 0usize;
    let len = src.len();
    while i + 8 <= len {
        let word = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap()) ^ mask64;
        dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
        i += 8;
    }
    while i < len {
        dst[i] = src[i] ^ mask[i & 3];
        i += 1;
    }
}

impl AsyncRead for WsBinaryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // 1. Drain active frame payload without allocating temporary Vecs.
            if self.pending_frame_remaining > 0 {
                if !self.rx_raw.is_empty() {
                    let take = self
                        .pending_frame_remaining
                        .min(self.rx_raw.len())
                        .min(buf.remaining());
                    buf.put_slice(&self.rx_raw.split_to(take));
                    self.pending_frame_remaining -= take;
                    return Poll::Ready(Ok(()));
                }
                let limit = self.pending_frame_remaining.min(buf.remaining());
                let mut sub = buf.take(limit);
                return match Pin::new(&mut self.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = sub.filled().len();
                        let initialized = sub.initialized().len();
                        drop(sub);
                        // SAFETY: `sub` initialized `initialized` bytes of `buf`'s unfilled slice.
                        unsafe { buf.assume_init(initialized) };
                        buf.advance(filled);
                        self.pending_frame_remaining -= filled;
                        Poll::Ready(Ok(()))
                    }
                };
            }

            // 2. Parse next RFC 6455 frame header from `rx_raw` if complete.
            if self.rx_raw.len() >= 2 {
                let len_code = (self.rx_raw[1] & 0x7f) as usize;
                let (hdr_len, payload_len) = if len_code < 126 {
                    (2usize, len_code)
                } else if len_code == 126 {
                    if self.rx_raw.len() < 4 {
                        (usize::MAX, 0)
                    } else {
                        (
                            4,
                            u16::from_be_bytes([self.rx_raw[2], self.rx_raw[3]]) as usize,
                        )
                    }
                } else if self.rx_raw.len() < 10 {
                    (usize::MAX, 0)
                } else {
                    (
                        10,
                        u64::from_be_bytes(self.rx_raw[2..10].try_into().unwrap()) as usize,
                    )
                };
                if hdr_len != usize::MAX {
                    self.rx_raw.advance(hdr_len);
                    self.pending_frame_remaining = payload_len;
                    continue;
                }
            }

            // 3. Read more bytes from inner transport into `rx_raw` in bulk.
            let this = self.as_mut().get_mut();
            if this.rx_raw.capacity() - this.rx_raw.len() < 4096 {
                this.rx_raw.reserve(16 * 1024);
            }
            let spare_len = (this.rx_raw.capacity() - this.rx_raw.len()).min(16 * 1024);
            let spare = &mut this.rx_raw.spare_capacity_mut()[..spare_len];
            let mut rbuf = ReadBuf::uninit(spare);
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut rbuf);
            let n = rbuf.filled().len();
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    unsafe {
                        this.rx_raw.advance_mut(n);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for WsBinaryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_frame.is_empty() {
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut mask = [0u8; 4];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut mask);
            this.write_frame.reserve(data.len() + 14);
            this.write_frame.extend_from_slice(&[0x82]); // FIN + Binary opcode
            if data.len() < 126 {
                this.write_frame
                    .extend_from_slice(&[0x80 | (data.len() as u8)]);
            } else if data.len() <= u16::MAX as usize {
                this.write_frame.extend_from_slice(&[0x80 | 126]);
                this.write_frame
                    .extend_from_slice(&(data.len() as u16).to_be_bytes());
            } else {
                this.write_frame.extend_from_slice(&[0x80 | 127]);
                this.write_frame
                    .extend_from_slice(&(data.len() as u64).to_be_bytes());
            }
            this.write_frame.extend_from_slice(&mask);
            let start = this.write_frame.len();
            this.write_frame.resize(start + data.len(), 0);
            apply_ws_mask_wordwise(&mut this.write_frame[start..], data, mask);
            this.write_plain_len = data.len();
        }

        while !this.write_frame.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_frame) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_frame.advance(n);
                }
            }
        }
        let written = this.write_plain_len;
        this.write_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.write_frame.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_frame) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_frame.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ws_binary_stream_handles_wordwise_mask_and_uninit_read_buf() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let mut ws = WsBinaryStream::with_initial_raw(Box::new(client_io), BytesMut::new());

        // Test client->server masked write (non-multiple-of-8 length to exercise tail bytes).
        let payload = vec![0x37u8; 3005];
        let payload_copy = payload.clone();
        let writer = tokio::spawn(async move {
            ws.write_all(&payload_copy).await.unwrap();
            ws.flush().await.unwrap();
            // Now read back server-unmasked frame using `read_buf` (which passes an UNINITIALIZED ReadBuf!).
            let mut dst = BytesMut::with_capacity(4096);
            while dst.len() < 2051 {
                let n = ws.read_buf(&mut dst).await.unwrap();
                assert!(n > 0);
            }
            dst
        });

        // Server decodes masked RFC 6455 frame from client
        let mut hdr = [0u8; 4];
        server_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x82);
        assert_eq!(hdr[1], 0x80 | 126);
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        assert_eq!(len, 3005);
        let mut mask = [0u8; 4];
        server_io.read_exact(&mut mask).await.unwrap();
        let mut masked = vec![0u8; len];
        server_io.read_exact(&mut masked).await.unwrap();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        assert_eq!(masked, payload);

        // Server sends unmasked binary frame (2051 bytes) back to client
        let reply = vec![0x9Cu8; 2051];
        let mut frame = Vec::with_capacity(4 + reply.len());
        frame.push(0x82);
        frame.push(126);
        frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
        frame.extend_from_slice(&reply);
        server_io.write_all(&frame).await.unwrap();
        server_io.flush().await.unwrap();

        let got = writer.await.unwrap();
        assert_eq!(got.as_ref(), reply.as_slice());
    }

    #[tokio::test]
    async fn happy_eyeballs_fails_over_fast_and_cools_down_bad_candidate() {
        invalidate_network_caches();
        let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = good_listener.accept().await;
            let _ = good_listener.accept().await;
        });

        // Closed local port fails fast with ECONNREFUSED; non-routable TEST-NET-1 stalls silently.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let started = Instant::now();
        let (_stream, is_v6) = try_connect_candidates(&[closed_addr, good_addr])
            .await
            .expect("should connect to good candidate");
        assert!(!is_v6);
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "Happy Eyeballs failover took {:?}",
            started.elapsed()
        );
        assert!(is_addr_cooled_down(closed_addr, Instant::now()));

        // Second call puts good_addr ahead of cooled-down closed_addr automatically.
        let started2 = Instant::now();
        let (_stream2, _) = try_connect_candidates(&[closed_addr, good_addr])
            .await
            .expect("should prefer healthy candidate");
        assert!(started2.elapsed() < Duration::from_millis(500));

        invalidate_network_caches();
        assert!(!is_addr_cooled_down(closed_addr, Instant::now()));
        accept_task.abort();
    }
}
