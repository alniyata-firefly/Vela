//! External proxy outbound protocol adapters:
//! VLESS (TCP + TLS/REALITY), Trojan, Shadowsocks (AEAD + 2022-BLAKE3), and Direct.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use base64::Engine as _;
use bytes::{Buf, BufMut, BytesMut};
use dashmap::DashMap;
use hkdf::Hkdf;
use md5::Md5;
use once_cell::sync::Lazy;
use rand::RngCore;
use ring::aead::{self as ring_aead, Aad as RingAad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sha1::Sha1;
use sha2::{Digest as Sha2Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;
use vela_routing::{
    EndpointProber, ExternalOutboundConfig, OutboundEndpointSpec, ProbeResult, ProtocolSpec,
    hex_encode,
};

use crate::blake3_mini;
use crate::transport::{BoxedTransport, TransportDialer, VisionTransport, shared_tls_connector};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(_, p) | Self::Domain(_, p) => *p,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(ip, _) => ip.to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }
}

pub struct ExternalOutboundDialer;

impl ExternalOutboundDialer {
    pub async fn dial_direct(target: &TargetAddr) -> anyhow::Result<BoxedTransport> {
        let tcp = match target {
            TargetAddr::Ip(ip, port) => {
                crate::transport::connect_tcp_tuned(
                    std::net::SocketAddr::new(*ip, *port),
                    Duration::from_secs(8),
                    false,
                )
                .await?
            }
            TargetAddr::Domain(host, port) => {
                crate::transport::connect_tcp_cached(host, *port, false).await?
            }
        };
        Ok(Box::new(tcp))
    }

    pub(crate) async fn dial_direct_resolved(
        addrs: &[std::net::SocketAddr],
    ) -> anyhow::Result<BoxedTransport> {
        let (tcp, _) = crate::transport::try_connect_candidates(addrs, false).await?;
        Ok(Box::new(tcp))
    }

    pub async fn dial_tcp(
        cfg: &ExternalOutboundConfig,
        target: &TargetAddr,
    ) -> anyhow::Result<BoxedTransport> {
        match &cfg.protocol {
            ProtocolSpec::Hysteria2 { .. } | ProtocolSpec::Tuic { .. } => {
                return crate::quic_outbound::dial_quic_tcp(cfg, target).await;
            }
            _ => {}
        }
        if let ProtocolSpec::Vless { uuid, flow } = &cfg.protocol {
            if is_vision_flow(flow.as_deref())
                && cfg.transport.reality_public_key.is_some()
                && (cfg.transport.network.is_empty()
                    || cfg.transport.network.eq_ignore_ascii_case("tcp"))
            {
                let id = Uuid::parse_str(uuid).context("invalid VLESS UUID")?;
                let vision_transport =
                    TransportDialer::connect_for_vision(&cfg.server, cfg.port, &cfg.transport)
                        .await?;
                let hdr =
                    encode_vless_request_header(id.as_bytes(), Some("xtls-rprx-vision"), target)?;
                return Ok(Box::new(VlessVisionStream::new(
                    vision_transport,
                    *id.as_bytes(),
                    hdr,
                )));
            }
        }
        let transport = TransportDialer::connect(&cfg.server, cfg.port, &cfg.transport).await?;
        match &cfg.protocol {
            ProtocolSpec::Vless { uuid, .. } => {
                let id = Uuid::parse_str(uuid).context("invalid VLESS UUID")?;
                let hdr = encode_vless_request_header(id.as_bytes(), None, target)?;
                Ok(Box::new(VlessClientStream {
                    inner: transport,
                    pending_hdr: BytesMut::from(hdr.as_slice()),
                    tx_buf: BytesMut::new(),
                    tx_plain_len: 0,
                    resp_state: VlessRespState::Header {
                        buf: [0u8; 2],
                        read: 0,
                    },
                }))
            }
            ProtocolSpec::Trojan { password } => {
                let hash = hex_encode(&<Sha224 as Sha2Digest>::digest(password.as_bytes()));
                let mut hdr = Vec::with_capacity(96);
                hdr.extend_from_slice(hash.as_bytes());
                hdr.extend_from_slice(b"\r\n");
                hdr.push(0x01); // CMD_CONNECT
                encode_socks5_addr(target, &mut hdr)?;
                hdr.extend_from_slice(b"\r\n");
                Ok(Box::new(CoalescedPrefixStream {
                    inner: transport,
                    pending_hdr: BytesMut::from(hdr.as_slice()),
                    tx_buf: BytesMut::new(),
                    tx_plain_len: 0,
                }))
            }
            ProtocolSpec::Shadowsocks { method, password } => {
                let mut addr_hdr = Vec::with_capacity(64);
                encode_socks5_addr(target, &mut addr_hdr)?;
                let ss = ShadowsocksStream::connect_with_prefix(
                    transport,
                    method,
                    password,
                    Some(addr_hdr),
                )?;
                Ok(Box::new(ss))
            }
            ProtocolSpec::Vmess {
                uuid,
                alter_id,
                security,
            } => {
                let vmess = crate::vmess::VmessStream::connect(
                    transport, uuid, *alter_id, security, target,
                )?;
                Ok(Box::new(vmess))
            }
            other => bail!("external protocol {other:?} is unsupported on TCP dial"),
        }
    }
}

fn is_vision_flow(flow: Option<&str>) -> bool {
    matches!(
        flow.map(str::trim),
        Some("xtls-rprx-vision") | Some("xtls-rprx-vision-udp443")
    )
}

fn encode_vless_request_header(
    uuid: &[u8; 16],
    flow: Option<&str>,
    target: &TargetAddr,
) -> anyhow::Result<Vec<u8>> {
    let mut hdr = Vec::with_capacity(96);
    hdr.push(0x00); // VLESS version 0
    hdr.extend_from_slice(uuid);
    if let Some(flow_name) = flow.filter(|s| !s.is_empty()) {
        // Protobuf Addons { string Flow = 1; } -> tag 0x0a, varint len, UTF-8 bytes
        let fb = flow_name.as_bytes();
        if fb.len() >= 120 {
            bail!("VLESS flow addon exceeds single-byte varint length");
        }
        hdr.push((2 + fb.len()) as u8);
        hdr.push(0x0a);
        hdr.push(fb.len() as u8);
        hdr.extend_from_slice(fb);
    } else {
        hdr.push(0x00);
    }
    hdr.push(0x01); // command = TCP
    hdr.extend_from_slice(&target.port().to_be_bytes());
    encode_vless_addr(target, &mut hdr)?;
    Ok(hdr)
}

fn encode_vless_addr(target: &TargetAddr, out: &mut Vec<u8>) -> anyhow::Result<()> {
    match target {
        TargetAddr::Ip(IpAddr::V4(v4), _) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        TargetAddr::Domain(host, _) => {
            let bytes = host.as_bytes();
            if bytes.len() > 255 {
                bail!("domain name exceeds 255 bytes");
            }
            out.push(0x02);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        TargetAddr::Ip(IpAddr::V6(v6), _) => {
            out.push(0x03);
            out.extend_from_slice(&v6.octets());
        }
    }
    Ok(())
}

fn encode_socks5_addr(target: &TargetAddr, out: &mut Vec<u8>) -> anyhow::Result<()> {
    match target {
        TargetAddr::Ip(IpAddr::V4(v4), port) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            if bytes.len() > 255 {
                bail!("domain name exceeds 255 bytes");
            }
            out.push(0x03);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(v6), port) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

enum VlessRespState {
    Header { buf: [u8; 2], read: usize },
    Addons { remaining: usize },
    Payload,
}

struct VlessClientStream {
    inner: BoxedTransport,
    pending_hdr: BytesMut,
    tx_buf: BytesMut,
    tx_plain_len: usize,
    resp_state: VlessRespState,
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.resp_state {
                VlessRespState::Header { buf: hdr, read } => {
                    let mut rbuf = ReadBuf::new(&mut hdr[*read..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if *read == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated VLESS response header",
                                )));
                            }
                            *read += n;
                            if *read == 2 {
                                if hdr[0] != 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unsupported VLESS response version {}", hdr[0]),
                                    )));
                                }
                                let addons_len = hdr[1] as usize;
                                this.resp_state = if addons_len > 0 {
                                    VlessRespState::Addons {
                                        remaining: addons_len,
                                    }
                                } else {
                                    VlessRespState::Payload
                                };
                            }
                        }
                    }
                }
                VlessRespState::Addons { remaining } => {
                    let mut skip = [0u8; 255];
                    let want = (*remaining).min(skip.len());
                    let mut rbuf = ReadBuf::new(&mut skip[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated VLESS response addons",
                                )));
                            }
                            *remaining -= n;
                            if *remaining == 0 {
                                this.resp_state = VlessRespState::Payload;
                            }
                        }
                    }
                }
                VlessRespState::Payload => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

fn poll_coalesced_write(
    inner: &mut BoxedTransport,
    pending_hdr: &mut BytesMut,
    tx_buf: &mut BytesMut,
    tx_plain_len: &mut usize,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if tx_buf.is_empty() {
        if pending_hdr.is_empty() {
            return Pin::new(inner).poll_write(cx, buf);
        }
        tx_buf.reserve(pending_hdr.len() + buf.len());
        tx_buf.extend_from_slice(pending_hdr);
        pending_hdr.clear();
        tx_buf.extend_from_slice(buf);
        *tx_plain_len = buf.len();
    }
    while !tx_buf.is_empty() {
        match Pin::new(&mut *inner).poll_write(cx, tx_buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "coalesced header write zero",
                )));
            }
            Poll::Ready(Ok(n)) => tx_buf.advance(n),
        }
    }
    let written = *tx_plain_len;
    *tx_plain_len = 0;
    Poll::Ready(Ok(written))
}

fn poll_coalesced_flush(
    inner: &mut BoxedTransport,
    pending_hdr: &mut BytesMut,
    tx_buf: &mut BytesMut,
    tx_plain_len: &mut usize,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if tx_buf.is_empty() && !pending_hdr.is_empty() {
        tx_buf.extend_from_slice(pending_hdr);
        pending_hdr.clear();
        *tx_plain_len = 0;
    }
    while !tx_buf.is_empty() {
        match Pin::new(&mut *inner).poll_write(cx, tx_buf) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "coalesced flush write zero",
                )));
            }
            Poll::Ready(Ok(n)) => tx_buf.advance(n),
        }
    }
    Pin::new(inner).poll_flush(cx)
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        poll_coalesced_write(
            &mut this.inner,
            &mut this.pending_hdr,
            &mut this.tx_buf,
            &mut this.tx_plain_len,
            cx,
            buf,
        )
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_coalesced_flush(
            &mut this.inner,
            &mut this.pending_hdr,
            &mut this.tx_buf,
            &mut this.tx_plain_len,
            cx,
        )
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// VLESS XTLS-Vision (`xtls-rprx-vision`) single-encryption splice stream
// ============================================================================

const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;
const VISION_MAX_CHUNK: usize = 8192;
const VISION_MAX_FILTER_PACKETS: u8 = 8;

trait VisionCapableStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn supports_split_direct(&self) -> bool;
    fn enable_tx_direct(&mut self);
    fn enable_rx_direct(&mut self);
}

impl VisionCapableStream for VisionTransport {
    fn supports_split_direct(&self) -> bool {
        matches!(self, Self::Reality(_))
    }

    fn enable_tx_direct(&mut self) {
        VisionTransport::enable_tx_direct(self);
    }

    fn enable_rx_direct(&mut self) {
        VisionTransport::enable_rx_direct(self);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisionRxState {
    RespHeader,
    RespAddons(usize),
    FirstUuid,
    BlockHeader,
    BlockContent {
        cmd: u8,
        rem_content: usize,
        rem_pad: usize,
    },
    BlockPadding {
        cmd: u8,
        rem_pad: usize,
    },
    UnpaddedOuter,
    DirectPassthrough,
}

struct VlessVisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    pending_hdr: BytesMut,
    tx_buf: BytesMut,
    tx_plain_len: usize,
    tx_first_block_sent: bool,
    tx_padding_ended: bool,
    tx_pending_direct: bool,
    tx_direct: bool,
    tx_filter_remaining: u8,
    client_tls_seen: bool,
    tls13_confirmed: bool,
    rx_state: VisionRxState,
    rx_raw: BytesMut,
    rx_plain: BytesMut,
}

impl<S: VisionCapableStream> VlessVisionStream<S> {
    fn new(inner: S, uuid: [u8; 16], vless_hdr: Vec<u8>) -> Self {
        Self {
            inner,
            uuid,
            pending_hdr: BytesMut::from(vless_hdr.as_slice()),
            tx_buf: BytesMut::with_capacity(16 * 1024),
            tx_plain_len: 0,
            tx_first_block_sent: false,
            tx_padding_ended: false,
            tx_pending_direct: false,
            tx_direct: false,
            tx_filter_remaining: VISION_MAX_FILTER_PACKETS,
            client_tls_seen: false,
            tls13_confirmed: false,
            rx_state: VisionRxState::RespHeader,
            rx_raw: BytesMut::with_capacity(16 * 1024),
            rx_plain: BytesMut::with_capacity(16 * 1024),
        }
    }

    fn push_vision_block(&mut self, cmd: u8, content: &[u8]) {
        if !self.pending_hdr.is_empty() {
            self.tx_buf.extend_from_slice(&self.pending_hdr);
            self.pending_hdr.clear();
        }
        if !self.tx_first_block_sent {
            self.tx_buf.extend_from_slice(&self.uuid);
            self.tx_first_block_sent = true;
        }
        let mut rand_bytes = [0u8; 2];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let r = u16::from_be_bytes(rand_bytes) as usize;
        let pad_len = if content.len() < 900 && cmd == VISION_CMD_CONTINUE {
            let extra = 900usize.saturating_sub(content.len());
            (r % 256) + extra.min(500)
        } else {
            r % 256
        };
        let pad_len = pad_len.min(u16::MAX as usize);
        self.tx_buf.put_u8(cmd);
        self.tx_buf.put_u16(content.len() as u16);
        self.tx_buf.put_u16(pad_len as u16);
        self.tx_buf.extend_from_slice(content);
        if pad_len > 0 {
            let start = self.tx_buf.len();
            self.tx_buf.resize(start + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut self.tx_buf[start..]);
        }
    }

    fn process_rx_raw(&mut self) -> io::Result<()> {
        loop {
            match self.rx_state {
                VisionRxState::RespHeader => {
                    if self.rx_raw.len() < 2 {
                        return Ok(());
                    }
                    let ver = self.rx_raw[0];
                    let addons_len = self.rx_raw[1] as usize;
                    self.rx_raw.advance(2);
                    if ver != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported VLESS Vision response version {ver}"),
                        ));
                    }
                    self.rx_state = if addons_len > 0 {
                        VisionRxState::RespAddons(addons_len)
                    } else {
                        VisionRxState::FirstUuid
                    };
                }
                VisionRxState::RespAddons(rem) => {
                    if self.rx_raw.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.rx_raw.len());
                    self.rx_raw.advance(take);
                    if take == rem {
                        self.rx_state = VisionRxState::FirstUuid;
                    } else {
                        self.rx_state = VisionRxState::RespAddons(rem - take);
                    }
                }
                VisionRxState::FirstUuid => {
                    if self.rx_raw.len() < 16 {
                        return Ok(());
                    }
                    if &self.rx_raw[..16] == &self.uuid {
                        self.rx_raw.advance(16);
                        self.rx_state = VisionRxState::BlockHeader;
                    } else {
                        // Peer did not send Vision UUID prefix: fall back to unpadded outer TLS.
                        self.rx_plain.extend_from_slice(&self.rx_raw);
                        self.rx_raw.clear();
                        self.rx_state = VisionRxState::UnpaddedOuter;
                        return Ok(());
                    }
                }
                VisionRxState::BlockHeader => {
                    if self.rx_raw.len() < 5 {
                        return Ok(());
                    }
                    let cmd = self.rx_raw[0];
                    let content_len = u16::from_be_bytes([self.rx_raw[1], self.rx_raw[2]]) as usize;
                    let pad_len = u16::from_be_bytes([self.rx_raw[3], self.rx_raw[4]]) as usize;
                    self.rx_raw.advance(5);
                    self.rx_state = VisionRxState::BlockContent {
                        cmd,
                        rem_content: content_len,
                        rem_pad: pad_len,
                    };
                }
                VisionRxState::BlockContent {
                    cmd,
                    rem_content,
                    rem_pad,
                } => {
                    if rem_content == 0 {
                        self.rx_state = VisionRxState::BlockPadding { cmd, rem_pad };
                        continue;
                    }
                    if self.rx_raw.is_empty() {
                        return Ok(());
                    }
                    let take = rem_content.min(self.rx_raw.len());
                    let chunk = self.rx_raw.split_to(take);
                    if !self.tls13_confirmed && detect_tls13_server_hello(&chunk) {
                        self.tls13_confirmed = true;
                    }
                    self.rx_plain.extend_from_slice(&chunk);
                    let left = rem_content - take;
                    if left == 0 {
                        self.rx_state = VisionRxState::BlockPadding { cmd, rem_pad };
                    } else {
                        self.rx_state = VisionRxState::BlockContent {
                            cmd,
                            rem_content: left,
                            rem_pad,
                        };
                        return Ok(());
                    }
                }
                VisionRxState::BlockPadding { cmd, rem_pad } => {
                    if rem_pad > 0 {
                        if self.rx_raw.is_empty() {
                            return Ok(());
                        }
                        let drop_n = rem_pad.min(self.rx_raw.len());
                        self.rx_raw.advance(drop_n);
                        if drop_n < rem_pad {
                            self.rx_state = VisionRxState::BlockPadding {
                                cmd,
                                rem_pad: rem_pad - drop_n,
                            };
                            return Ok(());
                        }
                    }
                    match cmd {
                        VISION_CMD_CONTINUE => {
                            self.rx_state = VisionRxState::BlockHeader;
                        }
                        VISION_CMD_END => {
                            if !self.rx_raw.is_empty() {
                                self.rx_plain.extend_from_slice(&self.rx_raw);
                                self.rx_raw.clear();
                            }
                            self.rx_state = VisionRxState::UnpaddedOuter;
                            return Ok(());
                        }
                        VISION_CMD_DIRECT => {
                            if !self.rx_raw.is_empty() {
                                self.rx_plain.extend_from_slice(&self.rx_raw);
                                self.rx_raw.clear();
                            }
                            self.inner.enable_rx_direct();
                            self.rx_state = VisionRxState::DirectPassthrough;
                            return Ok(());
                        }
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown VLESS Vision command 0x{other:02x}"),
                            ));
                        }
                    }
                }
                VisionRxState::UnpaddedOuter | VisionRxState::DirectPassthrough => {
                    if !self.rx_raw.is_empty() {
                        self.rx_plain.extend_from_slice(&self.rx_raw);
                        self.rx_raw.clear();
                    }
                    return Ok(());
                }
            }
        }
    }
}

fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x03 && buf[5] == 0x01
}

fn is_tls_record_like(buf: &[u8]) -> bool {
    buf.len() >= 5 && matches!(buf[0], 0x14 | 0x16 | 0x17) && buf[1] == 0x03 && buf[2] <= 0x03
}

fn is_tls_app_data(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03
}

/// Detect TLS 1.3 ServerHello (`0x16 0x03 0x03` + HandshakeType=ServerHello `0x02` +
/// `supported_versions` extension `0x00 0x2b 0x00 0x02 0x03 0x04`).
fn detect_tls13_server_hello(buf: &[u8]) -> bool {
    if buf.len() < 44 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] != 0x03 || buf[5] != 0x02 {
        return false;
    }
    buf.windows(6)
        .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
}

impl<S: VisionCapableStream> AsyncRead for VlessVisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = buf.remaining().min(this.rx_plain.len());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if matches!(
                this.rx_state,
                VisionRxState::UnpaddedOuter | VisionRxState::DirectPassthrough
            ) {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(filled);
                    if let Err(e) = this.process_rx_raw() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl<S: VisionCapableStream> AsyncWrite for VlessVisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.tx_direct
            || (this.tx_padding_ended && this.tx_buf.is_empty() && this.pending_hdr.is_empty())
        {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if this.tx_buf.is_empty() && !this.tx_pending_direct {
            let chunk_len = buf.len().min(VISION_MAX_CHUNK);
            let slice = &buf[..chunk_len];
            if is_tls_client_hello(slice) {
                this.client_tls_seen = true;
            }
            let cmd = if this.tls13_confirmed
                && this.inner.supports_split_direct()
                && is_tls_app_data(slice)
            {
                this.tx_pending_direct = true;
                VISION_CMD_DIRECT
            } else if this.client_tls_seen
                && this.tx_filter_remaining > 0
                && is_tls_record_like(slice)
            {
                this.tx_filter_remaining -= 1;
                VISION_CMD_CONTINUE
            } else {
                this.tx_padding_ended = true;
                VISION_CMD_END
            };
            this.push_vision_block(cmd, slice);
            this.tx_plain_len = chunk_len;
        }

        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS Vision write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_buf.advance(n),
            }
        }

        if this.tx_pending_direct {
            match Pin::new(&mut this.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    this.inner.enable_tx_direct();
                    this.tx_direct = true;
                    this.tx_pending_direct = false;
                }
            }
        }

        let written = this.tx_plain_len;
        this.tx_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while !this.tx_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS Vision flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_buf.advance(n),
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if this.tx_pending_direct {
                    this.inner.enable_tx_direct();
                    this.tx_direct = true;
                    this.tx_pending_direct = false;
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct CoalescedPrefixStream {
    inner: BoxedTransport,
    pending_hdr: BytesMut,
    tx_buf: BytesMut,
    tx_plain_len: usize,
}

impl AsyncRead for CoalescedPrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CoalescedPrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        poll_coalesced_write(
            &mut this.inner,
            &mut this.pending_hdr,
            &mut this.tx_buf,
            &mut this.tx_plain_len,
            cx,
            buf,
        )
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_coalesced_flush(
            &mut this.inner,
            &mut this.pending_hdr,
            &mut this.tx_buf,
            &mut this.tx_plain_len,
            cx,
        )
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl SsCipherKind {
    fn parse(method: &str) -> anyhow::Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => bail!("unsupported Shadowsocks cipher: {other}"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::Digest as _;
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        let d = h.finalize();
        out.extend_from_slice(&d);
        prev = d.to_vec();
    }
    out.truncate(key_len);
    out
}

fn derive_subkey(kind: SsCipherKind, psk: &[u8], salt: &[u8]) -> anyhow::Result<Vec<u8>> {
    if kind.is_2022() {
        let mut material = Vec::with_capacity(psk.len() + salt.len());
        material.extend_from_slice(psk);
        material.extend_from_slice(salt);
        let derived = blake3_mini::derive_key("shadowsocks 2022 session subkey", &material);
        Ok(derived[..kind.key_len()].to_vec())
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), psk);
        let mut subkey = vec![0u8; kind.key_len()];
        hk.expand(b"ss-subkey", &mut subkey)
            .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
        Ok(subkey)
    }
}

fn make_ring_key(kind: SsCipherKind, key: &[u8]) -> io::Result<LessSafeKey> {
    let alg = match kind {
        SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => &ring_aead::AES_128_GCM,
        SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => &ring_aead::AES_256_GCM,
        SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly1305 => {
            &ring_aead::CHACHA20_POLY1305
        }
    };
    let unbound = UnboundKey::new(alg, key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad aead key"))?;
    Ok(LessSafeKey::new(unbound))
}

#[inline]
fn ss_nonce(counter: u64) -> RingNonce {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    RingNonce::assume_unique_for_key(nonce)
}

#[inline]
fn ring_seal_in_place(
    key: &LessSafeKey,
    nonce_counter: u64,
    buf: &mut [u8],
) -> io::Result<[u8; 16]> {
    let tag = key
        .seal_in_place_separate_tag(ss_nonce(nonce_counter), RingAad::empty(), buf)
        .map_err(|_| io::Error::other("aead seal failed"))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

#[inline]
fn ring_open_in_place<'a>(
    key: &LessSafeKey,
    nonce_counter: u64,
    buf: &'a mut [u8],
) -> io::Result<&'a mut [u8]> {
    key.open_in_place(ss_nonce(nonce_counter), RingAad::empty(), buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead open failed"))
}

#[cfg(test)]
fn aead_seal(
    kind: SsCipherKind,
    key: &[u8],
    nonce_counter: u64,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    let ring_key = make_ring_key(kind, key)?;
    let tag = ring_seal_in_place(&ring_key, nonce_counter, buf)?;
    buf.extend_from_slice(&tag);
    Ok(())
}

#[cfg(test)]
fn aead_open(
    kind: SsCipherKind,
    key: &[u8],
    nonce_counter: u64,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    if buf.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short aead chunk",
        ));
    }
    let ring_key = make_ring_key(kind, key)?;
    let plain_len = ring_open_in_place(&ring_key, nonce_counter, buf)?.len();
    buf.truncate(plain_len);
    Ok(())
}

static SS_PSK_CACHE: Lazy<DashMap<(u8, String), Arc<[u8]>>> = Lazy::new(DashMap::new);

fn cached_ss_psk(kind: SsCipherKind, password: &str) -> anyhow::Result<Arc<[u8]>> {
    let kind_id = match kind {
        SsCipherKind::Aes128Gcm => 1,
        SsCipherKind::Aes256Gcm => 2,
        SsCipherKind::ChaCha20Poly1305 => 3,
        SsCipherKind::Blake3Aes128Gcm => 4,
        SsCipherKind::Blake3Aes256Gcm => 5,
        SsCipherKind::Blake3ChaCha20Poly1305 => 6,
    };
    let key = (kind_id, password.to_owned());
    if let Some(existing) = SS_PSK_CACHE.get(&key) {
        return Ok(Arc::clone(existing.value()));
    }
    let psk = if kind.is_2022() {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(password.trim())
            .context("SS-2022 password must be base64 PSK")?;
        if decoded.len() != kind.key_len() {
            bail!(
                "SS-2022 PSK length mismatch: expected {}, got {}",
                kind.key_len(),
                decoded.len()
            );
        }
        decoded
    } else {
        evp_bytes_to_key(password.as_bytes(), kind.key_len())
    };
    let shared: Arc<[u8]> = Arc::from(psk.into_boxed_slice());
    if SS_PSK_CACHE.len() >= 512 {
        SS_PSK_CACHE.clear();
    }
    SS_PSK_CACHE.insert(key, Arc::clone(&shared));
    Ok(shared)
}

pub struct ShadowsocksStream {
    inner: BoxedTransport,
    kind: SsCipherKind,
    psk: Arc<[u8]>,
    tx_key: LessSafeKey,
    tx_salt: Option<Vec<u8>>,
    tx_salt_sent: Vec<u8>,
    tx_prefix: Option<Vec<u8>>,
    tx_nonce: u64,
    tx_pending: BytesMut,
    tx_plain_len: usize,
    rx_key: Option<LessSafeKey>,
    rx_2022_hdr_parsed: bool,
    rx_nonce: u64,
    rx_pending_payload_len: Option<usize>,
    rx_plain: BytesMut,
    rx_raw: BytesMut,
    rx_eof: bool,
}

impl ShadowsocksStream {
    pub fn connect(inner: BoxedTransport, method: &str, password: &str) -> anyhow::Result<Self> {
        Self::connect_with_prefix(inner, method, password, None)
    }

    pub fn connect_with_prefix(
        inner: BoxedTransport,
        method: &str,
        password: &str,
        tx_prefix: Option<Vec<u8>>,
    ) -> anyhow::Result<Self> {
        let kind = SsCipherKind::parse(method)?;
        let psk = cached_ss_psk(kind, password)?;
        let mut salt = vec![0u8; kind.key_len()];
        rand::thread_rng().fill_bytes(&mut salt);
        let tx_subkey = derive_subkey(kind, &psk, &salt)?;
        let tx_key = make_ring_key(kind, &tx_subkey)?;
        let tx_salt_sent = salt.clone();
        Ok(Self {
            inner,
            kind,
            psk,
            tx_key,
            tx_salt: Some(salt),
            tx_salt_sent,
            tx_prefix,
            tx_nonce: 0,
            tx_pending: BytesMut::with_capacity(0x4000 + 128),
            tx_plain_len: 0,
            rx_key: None,
            rx_2022_hdr_parsed: false,
            rx_nonce: 0,
            rx_pending_payload_len: None,
            rx_plain: BytesMut::with_capacity(0x4000),
            rx_raw: BytesMut::with_capacity(32 * 1024),
            rx_eof: false,
        })
    }

    fn encode_tx_2022_request(
        &mut self,
        prefix: &[u8],
        pad_len: usize,
        payload: &[u8],
    ) -> io::Result<()> {
        let var_len = prefix.len() + 2 + pad_len + payload.len();
        if var_len > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS-2022 variable request header exceeds u16::MAX",
            ));
        }
        let salt = self.tx_salt.take().unwrap_or_default();
        self.tx_pending.clear();
        self.tx_pending.reserve(salt.len() + 11 + 16 + var_len + 16);
        self.tx_pending.extend_from_slice(&salt);

        // 1. SIP022 fixed-length request header: type(0x00) | timestamp(u64_be) | var_len(u16_be)
        let fixed_start = self.tx_pending.len();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.tx_pending.put_u8(0x00);
        self.tx_pending.extend_from_slice(&ts.to_be_bytes());
        self.tx_pending
            .extend_from_slice(&(var_len as u16).to_be_bytes());
        let fixed_tag = ring_seal_in_place(
            &self.tx_key,
            self.tx_nonce,
            &mut self.tx_pending[fixed_start..fixed_start + 11],
        )?;
        self.tx_nonce += 1;
        self.tx_pending.extend_from_slice(&fixed_tag);

        // 2. SIP022 variable-length request header: target_addr | pad_len(u16_be) | pad | payload
        let var_start = self.tx_pending.len();
        if !prefix.is_empty() {
            self.tx_pending.extend_from_slice(prefix);
        }
        self.tx_pending
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        if pad_len > 0 {
            let pstart = self.tx_pending.len();
            self.tx_pending.resize(pstart + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut self.tx_pending[pstart..]);
        }
        if !payload.is_empty() {
            self.tx_pending.extend_from_slice(payload);
        }
        let var_tag = ring_seal_in_place(
            &self.tx_key,
            self.tx_nonce,
            &mut self.tx_pending[var_start..var_start + var_len],
        )?;
        self.tx_nonce += 1;
        self.tx_pending.extend_from_slice(&var_tag);
        Ok(())
    }

    fn encode_tx_chunk(&mut self, prefix: &[u8], payload: &[u8]) -> io::Result<()> {
        let combined_len = prefix.len() + payload.len();
        self.tx_pending.clear();
        self.tx_pending.reserve(combined_len + 96);
        if let Some(salt) = self.tx_salt.take() {
            self.tx_pending.extend_from_slice(&salt);
        }

        // 1. Encrypt 2-byte big-endian payload length in-place inside `tx_pending`.
        let len_start = self.tx_pending.len();
        self.tx_pending
            .extend_from_slice(&(combined_len as u16).to_be_bytes());
        let len_tag = ring_seal_in_place(
            &self.tx_key,
            self.tx_nonce,
            &mut self.tx_pending[len_start..len_start + 2],
        )?;
        self.tx_nonce += 1;
        self.tx_pending.extend_from_slice(&len_tag);

        // 2. Encrypt payload in-place inside `tx_pending` (zero intermediate Vec allocations).
        let body_start = self.tx_pending.len();
        if !prefix.is_empty() {
            self.tx_pending.extend_from_slice(prefix);
        }
        self.tx_pending.extend_from_slice(payload);
        let body_tag = ring_seal_in_place(
            &self.tx_key,
            self.tx_nonce,
            &mut self.tx_pending[body_start..body_start + combined_len],
        )?;
        self.tx_nonce += 1;
        self.tx_pending.extend_from_slice(&body_tag);
        Ok(())
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.tx_pending.is_empty() {
            if this.kind.is_2022() && this.tx_salt.is_some() {
                let prefix = this.tx_prefix.take().unwrap_or_default();
                let mut r = [0u8; 1];
                rand::thread_rng().fill_bytes(&mut r);
                let pad_len = 16usize + (r[0] as usize % 49);
                let max_payload = (u16::MAX as usize).saturating_sub(prefix.len() + 2 + pad_len);
                let chunk_len = buf.len().min(max_payload);
                this.encode_tx_2022_request(&prefix, pad_len, &buf[..chunk_len])?;
                this.tx_plain_len = chunk_len;
            } else {
                if buf.is_empty() && this.tx_prefix.is_none() {
                    return Poll::Ready(Ok(0));
                }
                let prefix = this.tx_prefix.take().unwrap_or_default();
                let max_chunk = if this.kind.is_2022() {
                    u16::MAX as usize
                } else {
                    0x3fffusize
                };
                let max_payload = max_chunk.saturating_sub(prefix.len());
                let chunk_len = buf.len().min(max_payload);
                this.encode_tx_chunk(&prefix, &buf[..chunk_len])?;
                this.tx_plain_len = chunk_len;
            }
        }

        while !this.tx_pending.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending.advance(n),
            }
        }
        let written = this.tx_plain_len;
        this.tx_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.tx_pending.is_empty() {
            if this.kind.is_2022() && this.tx_salt.is_some() {
                let prefix = this.tx_prefix.take().unwrap_or_default();
                let mut r = [0u8; 1];
                rand::thread_rng().fill_bytes(&mut r);
                let pad_len = 16usize + (r[0] as usize % 49);
                this.encode_tx_2022_request(&prefix, pad_len, &[])?;
                this.tx_plain_len = 0;
            } else if let Some(prefix) = this.tx_prefix.take() {
                this.encode_tx_chunk(&prefix, &[])?;
                this.tx_plain_len = 0;
            }
        }
        while !this.tx_pending.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pending.advance(n),
            }
        }
        this.tx_plain_len = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.rx_plain.is_empty() {
                let n = this.rx_plain.len().min(buf.remaining());
                buf.put_slice(&this.rx_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }

            // 1. Decode salt once.
            if this.rx_key.is_none() {
                let klen = this.kind.key_len();
                if this.rx_raw.len() >= klen {
                    let salt = this.rx_raw.split_to(klen);
                    let subkey = derive_subkey(this.kind, &this.psk, &salt)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    this.rx_key = Some(make_ring_key(this.kind, &subkey)?);
                }
            }

            // 2. Decode SIP022 response fixed header or chunk length header ONCE per frame,
            // then decrypt payload in-place once complete.
            if let Some(rx_key) = &this.rx_key {
                if this.kind.is_2022() && !this.rx_2022_hdr_parsed {
                    let klen = this.kind.key_len();
                    let hdr_ct_len = 1 + 8 + klen + 2 + 16;
                    if this.rx_raw.len() >= hdr_ct_len {
                        let mut hdr_block = this.rx_raw.split_to(hdr_ct_len);
                        let plain = ring_open_in_place(rx_key, this.rx_nonce, &mut hdr_block)?;
                        this.rx_nonce += 1;
                        if plain[0] != 0x01 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid SS-2022 response header type 0x{:02x}", plain[0]),
                            )));
                        }
                        let server_ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                        let now_ts = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        if now_ts.abs_diff(server_ts) > 30 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 response timestamp outside +/-30s window",
                            )));
                        }
                        if &plain[9..9 + klen] != this.tx_salt_sent.as_slice() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 response request salt mismatch",
                            )));
                        }
                        let first_payload_len =
                            u16::from_be_bytes([plain[9 + klen], plain[10 + klen]]) as usize;
                        this.rx_2022_hdr_parsed = true;
                        this.rx_pending_payload_len = Some(first_payload_len);
                    }
                } else if this.rx_pending_payload_len.is_none() && this.rx_raw.len() >= 18 {
                    let mut len_block = this.rx_raw.split_to(18);
                    let plain_len_bytes =
                        ring_open_in_place(rx_key, this.rx_nonce, &mut len_block)?;
                    this.rx_nonce += 1;
                    let raw_len = u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]]);
                    let payload_len = if this.kind.is_2022() {
                        raw_len as usize
                    } else {
                        (raw_len & 0x3fff) as usize
                    };
                    this.rx_pending_payload_len = Some(payload_len);
                }

                if let Some(payload_len) = this.rx_pending_payload_len {
                    let needed = payload_len + 16;
                    if this.rx_raw.len() >= needed {
                        let mut frame = this.rx_raw.split_to(needed);
                        let plain_len =
                            ring_open_in_place(rx_key, this.rx_nonce, &mut frame)?.len();
                        this.rx_nonce += 1;
                        this.rx_pending_payload_len = None;
                        frame.truncate(plain_len);
                        this.rx_plain = frame;
                        continue;
                    }
                }
            }

            if this.rx_eof {
                if this.rx_raw.is_empty() && this.rx_pending_payload_len.is_none() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated shadowsocks AEAD frame at EOF",
                )));
            }

            // 3. Read ciphertext directly into `rx_raw` spare capacity (32 KiB chunks, zero stack copy).
            if this.rx_raw.capacity() - this.rx_raw.len() < 16 * 1024 {
                this.rx_raw.reserve(32 * 1024);
            }
            let spare_len = (this.rx_raw.capacity() - this.rx_raw.len()).min(32 * 1024);
            let spare = &mut this.rx_raw.spare_capacity_mut()[..spare_len];
            let mut rbuf = ReadBuf::uninit(spare);
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut rbuf);
            let n = rbuf.filled().len();
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if n == 0 {
                        this.rx_eof = true;
                        if this.rx_raw.is_empty() && this.rx_pending_payload_len.is_none() {
                            return Poll::Ready(Ok(()));
                        }
                    } else {
                        unsafe {
                            this.rx_raw.advance_mut(n);
                        }
                    }
                }
            }
        }
    }
}

/// Real end-to-end URL 204 prober implementing `vela_routing::EndpointProber`.
pub struct CompatEndpointProber;

#[async_trait]
impl EndpointProber for CompatEndpointProber {
    fn supports_endpoint(&self, endpoint: &OutboundEndpointSpec) -> bool {
        endpoint.kind == vela_routing::OutboundKind::External && endpoint.external.is_some()
    }

    async fn probe(
        &self,
        endpoint: &OutboundEndpointSpec,
        probe_url: &str,
        timeout: Duration,
    ) -> ProbeResult {
        let fut = async {
            let parsed = url::Url::parse(probe_url)?;
            let host = parsed
                .host_str()
                .context("probe url missing host")?
                .to_owned();
            let is_https = parsed.scheme() == "https";
            let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
            let path = parsed.path();
            let target = if let Ok(ip) = host.parse::<IpAddr>() {
                TargetAddr::Ip(ip, port)
            } else {
                TargetAddr::Domain(host.clone(), port)
            };
            let mut stream: BoxedTransport = if let Some(ext) = &endpoint.external {
                ExternalOutboundDialer::dial_tcp(ext, &target).await?
            } else {
                ExternalOutboundDialer::dial_direct(&target).await?
            };
            let req_keepalive = format!(
                "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\nUser-Agent: Vela/3.0\r\n\r\n"
            );
            let req_close = format!(
                "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: Vela/3.0\r\n\r\n"
            );
            if !is_https {
                // Clash `unified-delay` style for plain HTTP: first HEAD warms up the exit-to-target
                // TCP connection; second HEAD measures true 1-RTT steady-state proxy round-trip.
                stream.write_all(req_keepalive.as_bytes()).await?;
                stream.flush().await?;
                let first_resp = read_http_headers(&mut stream).await?;
                if !first_resp.starts_with("HTTP/") {
                    bail!("invalid HTTP warmup response");
                }
                let start = Instant::now();
                stream.write_all(req_close.as_bytes()).await?;
                stream.flush().await?;
                let resp = read_http_headers(&mut stream).await?;
                if !resp.starts_with("HTTP/") {
                    bail!("invalid HTTP probe response");
                }
                Ok::<u32, anyhow::Error>(start.elapsed().as_millis().max(1) as u32)
            } else {
                // Clash `unified-delay` style for HTTPS: establish proxy tunnel + TLS 1.3 first,
                // then measure ONLY the steady-state 1-RTT HTTPS HEAD -> 204 round-trip.
                let connector = shared_tls_connector(false, &[])?;
                let sni = rustls::pki_types::ServerName::try_from(host.clone())?;
                let mut tls = connector.connect(sni, stream).await?;

                let start = Instant::now();
                tls.write_all(req_close.as_bytes()).await?;
                tls.flush().await?;
                let resp = read_http_headers(&mut tls).await?;
                if !resp.starts_with("HTTP/") {
                    bail!("invalid HTTPS probe response");
                }
                Ok::<u32, anyhow::Error>(start.elapsed().as_millis().max(1) as u32)
            }
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(rtt_ms)) => ProbeResult {
                endpoint_id: endpoint.id.clone(),
                alive: true,
                rtt_ms: Some(rtt_ms),
            },
            _ => ProbeResult {
                endpoint_id: endpoint.id.clone(),
                alive: false,
                rtt_ms: None,
            },
        }
    }
}

async fn read_http_headers<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    while buf.len() < 8192 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn encodes_ipv4_ipv6_and_domain_headers() {
        let mut buf = Vec::new();
        encode_socks5_addr(
            &TargetAddr::Domain("www.google.com".to_owned(), 443),
            &mut buf,
        )
        .unwrap();
        assert_eq!(buf[0], 0x03);
        assert_eq!(buf[1], 14);
        assert_eq!(&buf[2..16], b"www.google.com");
        assert_eq!(&buf[16..18], &443u16.to_be_bytes());

        let mut v6buf = Vec::new();
        encode_vless_addr(
            &TargetAddr::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
            &mut v6buf,
        )
        .unwrap();
        assert_eq!(v6buf[0], 0x03);
        assert_eq!(v6buf.len(), 17);

        let mut v4buf = Vec::new();
        encode_vless_addr(
            &TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            &mut v4buf,
        )
        .unwrap();
        assert_eq!(v4buf, vec![0x01, 1, 1, 1, 1]);
    }

    #[test]
    fn shadowsocks_aead_and_2022_roundtrip() {
        let psk = vec![0x42u8; 16];
        let salt = vec![0x11u8; 16];
        for kind in [SsCipherKind::Aes128Gcm, SsCipherKind::Blake3Aes128Gcm] {
            let subkey = derive_subkey(kind, &psk, &salt).unwrap();
            let mut data = b"hello shadowsocks".to_vec();
            aead_seal(kind, &subkey, 0, &mut data).unwrap();
            assert_ne!(&data[..17], b"hello shadowsocks");
            aead_open(kind, &subkey, 0, &mut data).unwrap();
            assert_eq!(&data, b"hello shadowsocks");
        }
    }

    #[tokio::test]
    async fn shadowsocks_stream_handles_multi_chunk_coalesced_reads() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut client =
            ShadowsocksStream::connect(Box::new(a), "aes-256-gcm", "test-pass").unwrap();
        let mut server =
            ShadowsocksStream::connect(Box::new(b), "aes-256-gcm", "test-pass").unwrap();

        // Write 3 separate chunks before reading so ciphertext chunks coalesce on the wire.
        client.write_all(b"chunk-one|").await.unwrap();
        client.write_all(b"chunk-two|").await.unwrap();
        client.write_all(b"chunk-three").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let mut out = Vec::new();
        server.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"chunk-one|chunk-two|chunk-three");
    }

    /// Reusable QA harness: parses a local Clash/sing-box/URI subscription pointed to by
    /// `VELA_TEST_SUB_FILE` without logging any secrets/servers, verifies regex filtering &
    /// region classification, and when `VELA_TEST_LIVE_DIAL=1` probes live nodes + dual-stack targets.
    #[tokio::test]
    #[ignore]
    async fn live_subscription_parse_and_dual_stack_probe_from_env() {
        use std::collections::BTreeMap;
        use vela_routing::{
            ConnectionMeta, OutboundKind, PolicyDecision, PolicyGroupFilter, PolicyGroupKind,
            PolicyGroupSpec, PolicyRouter, ProbeScheduler, ProxyPolicyBundle, RoutingMode,
        };

        let path =
            std::env::var("VELA_TEST_SUB_FILE").expect("set VELA_TEST_SUB_FILE=/path/to/sub.yaml");
        let exclude = std::env::var("VELA_TEST_EXCLUDE_REGEX")
            .ok()
            .or_else(|| Some("免费|过期".to_owned()));
        let raw = std::fs::read_to_string(&path).expect("read subscription file");
        let parsed = crate::parse_subscription(
            &raw,
            &crate::SubscriptionParseOptions {
                format_hint: None,
                include_regex: None,
                exclude_regex: exclude,
                provider_tag: Some("qa-sub".to_owned()),
            },
        )
        .expect("parse subscription");

        let mut by_region: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_proto: BTreeMap<String, usize> = BTreeMap::new();
        for ep in &parsed.endpoints {
            *by_region.entry(ep.region.clone()).or_default() += 1;
            let proto = match ep.external.as_ref().map(|e| &e.protocol) {
                Some(ProtocolSpec::Shadowsocks { method, .. }) => format!("ss:{method}"),
                Some(ProtocolSpec::Vless { .. }) => "vless".to_owned(),
                Some(ProtocolSpec::Trojan { .. }) => "trojan".to_owned(),
                Some(ProtocolSpec::Vmess { .. }) => "vmess".to_owned(),
                Some(ProtocolSpec::Hysteria2 { .. }) => "hysteria2".to_owned(),
                Some(ProtocolSpec::Tuic { .. }) => "tuic".to_owned(),
                None => "none".to_owned(),
            };
            *by_proto.entry(proto).or_default() += 1;
        }
        println!(
            "SUB_PARSE_OK format={} total={} after_filter={} regions={:?} protos={:?}",
            parsed.detected_format,
            parsed.total_parsed,
            parsed.endpoints.len(),
            by_region,
            by_proto
        );
        assert!(parsed.total_parsed > 0);
        assert!(!parsed.endpoints.is_empty());

        if std::env::var("VELA_TEST_LIVE_DIAL").as_deref() != Ok("1") {
            return;
        }

        // Select supported (SS/VLESS/Trojan/VMess) endpoints prioritizing HK/TW/JP for live probing.
        let mut candidates: Vec<_> = parsed
            .endpoints
            .iter()
            .filter(|ep| {
                matches!(
                    ep.external.as_ref().map(|e| &e.protocol),
                    Some(
                        ProtocolSpec::Shadowsocks { .. }
                            | ProtocolSpec::Vless { .. }
                            | ProtocolSpec::Trojan { .. }
                            | ProtocolSpec::Vmess { .. }
                    )
                )
            })
            .cloned()
            .collect();
        candidates.sort_by_key(|ep| match ep.region.as_str() {
            "HK" => 0,
            "TW" => 1,
            "JP" => 2,
            "SG" => 3,
            _ => 4,
        });
        let mut sample = Vec::new();
        for region in ["HK", "TW", "JP", "SG"] {
            for ep in candidates.iter().filter(|e| e.region == region).take(3) {
                sample.push(ep.clone());
            }
        }
        assert!(!sample.is_empty(), "no supported external endpoints found");

        let router = std::sync::Arc::new(PolicyRouter::new());
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            endpoints: sample.clone(),
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Fallback,
                candidates: Vec::new(),
                filter: Some(PolicyGroupFilter {
                    kinds: vec![OutboundKind::External],
                    ..Default::default()
                }),
                default_target: None,
                probe_url: "https://www.google.com/generate_204".to_owned(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
            }],
            ..Default::default()
        };
        router.apply_bundle(bundle, &std::collections::HashMap::new());

        let scheduler =
            ProbeScheduler::new(router.clone(), std::sync::Arc::new(CompatEndpointProber));
        let results = scheduler.probe_now(Some("PROXY"), None).await;
        let alive_count = results.iter().filter(|r| r.alive).count();
        for r in &results {
            let clean_name: String = r.name.chars().filter(|&c| (c as u32) < 0x1F000).collect();
            println!(
                "PROBE region={} alive={} rtt_ms={:?} name={}",
                r.region,
                r.alive,
                r.rtt_ms,
                clean_name.trim()
            );
        }
        assert!(alive_count > 0, "expected at least one live endpoint");

        // Verify PolicyRouter selects the top healthy priority node and proxy real IPv4 + IPv6 targets through it.
        let meta = ConnectionMeta {
            domain: Some("www.google.com".to_owned()),
            dst_port: 443,
            proto: 6,
            ..Default::default()
        };
        let selected = match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => endpoint,
            other => panic!("expected Endpoint decision, got {other:?}"),
        };
        let ext = selected.external.as_ref().expect("external config");
        let clean_sel: String = selected
            .name
            .chars()
            .filter(|&c| (c as u32) < 0x1F000)
            .collect();
        println!(
            "SELECTED_PRIMARY region={} name={}",
            selected.region,
            clean_sel.trim()
        );

        // Live IPv4 HTTP/1.1 check via proxy (1.1.1.1:80)
        let mut s4 =
            ExternalOutboundDialer::dial_tcp(ext, &TargetAddr::Ip("1.1.1.1".parse().unwrap(), 80))
                .await
                .expect("dial IPv4 target via external proxy");
        s4.write_all(b"HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        s4.flush().await.unwrap();
        let mut resp4 = vec![0u8; 256];
        let n4 = tokio::time::timeout(Duration::from_secs(8), s4.read(&mut resp4))
            .await
            .unwrap()
            .unwrap();
        let line4 = String::from_utf8_lossy(&resp4[..n4])
            .lines()
            .next()
            .unwrap_or("")
            .to_owned();
        println!("PROXY_IPV4_HTTP: {line4}");
        assert!(
            line4.starts_with("HTTP/"),
            "unexpected IPv4 response: {line4}"
        );

        // Live Domain HTTPS TLS check via proxy (www.google.com:443)
        let s_dom = ExternalOutboundDialer::dial_tcp(
            ext,
            &TargetAddr::Domain("www.google.com".to_owned(), 443),
        )
        .await
        .expect("dial domain target via external proxy");
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls_cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_cfg));
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("www.google.com").unwrap(),
                s_dom,
            )
            .await
            .expect("TLS handshake over external proxy");
        tls.write_all(
            b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
        let mut resp_tls = vec![0u8; 256];
        let n_tls = tokio::time::timeout(Duration::from_secs(8), tls.read(&mut resp_tls))
            .await
            .unwrap()
            .unwrap();
        let line_tls = String::from_utf8_lossy(&resp_tls[..n_tls])
            .lines()
            .next()
            .unwrap_or("")
            .to_owned();
        println!("PROXY_DOMAIN_HTTPS: {line_tls}");
        assert!(
            line_tls.contains("204"),
            "expected 204 from google, got: {line_tls}"
        );

        // Live IPv6 target check via proxy ([2606:4700:4700::1111]:80) — best-effort report if exit node has IPv6
        match tokio::time::timeout(
            Duration::from_secs(6),
            ExternalOutboundDialer::dial_tcp(
                ext,
                &TargetAddr::Ip("2606:4700:4700::1111".parse().unwrap(), 80),
            ),
        )
        .await
        {
            Ok(Ok(mut s6)) => {
                let _ = s6
                    .write_all(b"HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: [2606:4700:4700::1111]\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = s6.flush().await;
                let mut resp6 = vec![0u8; 256];
                if let Ok(Ok(n6)) =
                    tokio::time::timeout(Duration::from_secs(6), s6.read(&mut resp6)).await
                {
                    let line6 = String::from_utf8_lossy(&resp6[..n6])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    println!("PROXY_IPV6_HTTP: {line6}");
                } else {
                    println!("PROXY_IPV6_HTTP: exit node has no IPv6 egress");
                }
            }
            _ => println!("PROXY_IPV6_HTTP: exit node has no IPv6 egress"),
        }
    }

    struct MockVisionStream {
        duplex: tokio::io::DuplexStream,
        tx_direct: Arc<std::sync::atomic::AtomicBool>,
        rx_direct: Arc<std::sync::atomic::AtomicBool>,
    }

    impl AsyncRead for MockVisionStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for MockVisionStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.duplex).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.duplex).poll_shutdown(cx)
        }
    }

    impl VisionCapableStream for MockVisionStream {
        fn supports_split_direct(&self) -> bool {
            true
        }
        fn enable_tx_direct(&mut self) {
            self.tx_direct
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn enable_rx_direct(&mut self) {
            self.rx_direct
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn vless_vision_tls13_transitions_both_directions_to_direct_splice() {
        let uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let target = TargetAddr::Domain("example.com".to_owned(), 443);
        let hdr = encode_vless_request_header(uuid.as_bytes(), Some("xtls-rprx-vision"), &target)
            .unwrap();
        // Verify protobuf Addons { Flow = "xtls-rprx-vision" }
        assert_eq!(hdr[0], 0x00);
        assert_eq!(&hdr[1..17], uuid.as_bytes());
        assert_eq!(hdr[17], 18); // 2 + 16
        assert_eq!(hdr[18], 0x0a);
        assert_eq!(hdr[19], 16);
        assert_eq!(&hdr[20..36], b"xtls-rprx-vision");

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let tx_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rx_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut client = VlessVisionStream::new(
            MockVisionStream {
                duplex: client_io,
                tx_direct: tx_direct.clone(),
                rx_direct: rx_direct.clone(),
            },
            *uuid.as_bytes(),
            hdr.clone(),
        );

        // 1. Client writes inner TLS ClientHello -> server sees VLESS hdr + UUID + cmd=0x00
        let client_hello = [0x16u8, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
        client.write_all(&client_hello).await.unwrap();
        client.flush().await.unwrap();
        assert!(!tx_direct.load(std::sync::atomic::Ordering::SeqCst));

        let mut recv_hdr = vec![0u8; hdr.len()];
        server_io.read_exact(&mut recv_hdr).await.unwrap();
        assert_eq!(recv_hdr, hdr);
        let mut recv_uuid = [0u8; 16];
        server_io.read_exact(&mut recv_uuid).await.unwrap();
        assert_eq!(&recv_uuid, uuid.as_bytes());
        let mut blk = [0u8; 5];
        server_io.read_exact(&mut blk).await.unwrap();
        assert_eq!(blk[0], VISION_CMD_CONTINUE);
        let clen = u16::from_be_bytes([blk[1], blk[2]]) as usize;
        let plen = u16::from_be_bytes([blk[3], blk[4]]) as usize;
        assert_eq!(clen, client_hello.len());
        let mut payload = vec![0u8; clen + plen];
        server_io.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload[..clen], &client_hello);

        // 2. Server replies with VLESS response hdr + Vision UUID + TLS 1.3 ServerHello (cmd=0x00)
        //    followed by Vision DIRECT (cmd=0x02) + raw passthrough payload.
        let mut server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x30, 0x02];
        server_hello.resize(40, 0xaa);
        server_hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions=TLS 1.3
        let mut srv_wire = Vec::new();
        srv_wire.extend_from_slice(&[0x00, 0x00]); // VLESS resp hdr
        srv_wire.extend_from_slice(uuid.as_bytes());
        srv_wire.push(VISION_CMD_CONTINUE);
        srv_wire.extend_from_slice(&(server_hello.len() as u16).to_be_bytes());
        srv_wire.extend_from_slice(&4u16.to_be_bytes());
        srv_wire.extend_from_slice(&server_hello);
        srv_wire.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let direct_app = [0x17u8, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        srv_wire.push(VISION_CMD_DIRECT);
        srv_wire.extend_from_slice(&(direct_app.len() as u16).to_be_bytes());
        srv_wire.extend_from_slice(&2u16.to_be_bytes());
        srv_wire.extend_from_slice(&direct_app);
        srv_wire.extend_from_slice(&[0x99, 0x88]);
        srv_wire.extend_from_slice(b"RAW_DIRECT_RX");
        server_io.write_all(&srv_wire).await.unwrap();

        let mut got_sh = vec![0u8; server_hello.len()];
        client.read_exact(&mut got_sh).await.unwrap();
        assert_eq!(got_sh, server_hello);
        let mut got_app = vec![0u8; direct_app.len()];
        client.read_exact(&mut got_app).await.unwrap();
        assert_eq!(got_app, direct_app);
        assert!(rx_direct.load(std::sync::atomic::Ordering::SeqCst));
        let mut got_raw = [0u8; 13];
        client.read_exact(&mut got_raw).await.unwrap();
        assert_eq!(&got_raw, b"RAW_DIRECT_RX");

        // 3. Client now sends TLS 1.3 Application Data -> triggers VISION_CMD_DIRECT + tx_direct!
        let cli_app = [0x17u8, 0x03, 0x03, 0x00, 0x04, 9, 8, 7, 6];
        client.write_all(&cli_app).await.unwrap();
        assert!(tx_direct.load(std::sync::atomic::Ordering::SeqCst));
        server_io.read_exact(&mut blk).await.unwrap();
        assert_eq!(blk[0], VISION_CMD_DIRECT);
        let clen2 = u16::from_be_bytes([blk[1], blk[2]]) as usize;
        let plen2 = u16::from_be_bytes([blk[3], blk[4]]) as usize;
        let mut payload2 = vec![0u8; clen2 + plen2];
        server_io.read_exact(&mut payload2).await.unwrap();
        assert_eq!(&payload2[..clen2], &cli_app);

        // 4. Subsequent client writes bypass Vision framing completely (raw direct TCP splice)
        client.write_all(b"RAW_DIRECT_TX").await.unwrap();
        let mut srv_raw = [0u8; 13];
        server_io.read_exact(&mut srv_raw).await.unwrap();
        assert_eq!(&srv_raw, b"RAW_DIRECT_TX");
    }

    #[tokio::test]
    async fn vless_vision_non_tls_falls_back_to_padding_end() {
        let uuid = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let target = TargetAddr::Domain("example.com".to_owned(), 80);
        let hdr = encode_vless_request_header(uuid.as_bytes(), Some("xtls-rprx-vision"), &target)
            .unwrap();
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let tx_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rx_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut client = VlessVisionStream::new(
            MockVisionStream {
                duplex: client_io,
                tx_direct: tx_direct.clone(),
                rx_direct: rx_direct.clone(),
            },
            *uuid.as_bytes(),
            hdr.clone(),
        );

        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(!tx_direct.load(std::sync::atomic::Ordering::SeqCst));

        let mut skip_hdr = vec![0u8; hdr.len() + 16];
        server_io.read_exact(&mut skip_hdr).await.unwrap();
        let mut blk = [0u8; 5];
        server_io.read_exact(&mut blk).await.unwrap();
        assert_eq!(blk[0], VISION_CMD_END);
        let clen = u16::from_be_bytes([blk[1], blk[2]]) as usize;
        let plen = u16::from_be_bytes([blk[3], blk[4]]) as usize;
        let mut p = vec![0u8; clen + plen];
        server_io.read_exact(&mut p).await.unwrap();
        assert_eq!(&p[..clen], b"GET / HTTP/1.1\r\n\r\n");

        // Next write goes directly unpadded (still over outer TLS, not direct raw TCP)
        client.write_all(b"SECOND").await.unwrap();
        let mut second = [0u8; 6];
        server_io.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"SECOND");
        assert!(!tx_direct.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn compat_prober_skips_vela_native_and_preserves_native_rtt() {
        use std::sync::Arc;
        use vela_routing::{
            OutboundEndpointSpec, OutboundKind, PolicyRouter, ProbeScheduler, ProxyPolicyBundle,
        };

        let router = Arc::new(PolicyRouter::new());
        let bundle = ProxyPolicyBundle {
            enabled: true,
            endpoints: vec![OutboundEndpointSpec {
                id: "native:vpn:hk-exit".to_owned(),
                name: "HK-Exit".to_owned(),
                kind: OutboundKind::VelaNative,
                region: "HK".to_owned(),
                tags: Vec::new(),
                native_peer_ip: None,
                native_member_id: None,
                source_network_id: None,
                source_network_name: None,
                native_l3: None,
                external: None,
                weight: 1,
                enabled: true,
            }],
            ..Default::default()
        };
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        router.update_endpoint_health("native:vpn:hk-exit", true, Some(45));

        let scheduler = ProbeScheduler::new(router.clone(), Arc::new(CompatEndpointProber));
        let results = scheduler.probe_now(None, None).await;
        let hk = results
            .iter()
            .find(|r| r.id == "native:vpn:hk-exit")
            .expect("native endpoint present");
        assert!(hk.alive);
        assert_eq!(
            hk.rtt_ms,
            Some(45),
            "CompatEndpointProber must not overwrite VelaNative RTT with dial_direct"
        );
    }

    #[tokio::test]
    async fn vless_client_stream_resumes_partial_1byte_header_and_addons() {
        let (client_io, mut server_io) = tokio::io::duplex(1024);
        let mut client = VlessClientStream {
            inner: Box::new(client_io),
            pending_hdr: BytesMut::new(),
            tx_buf: BytesMut::new(),
            tx_plain_len: 0,
            resp_state: VlessRespState::Header {
                buf: [0u8; 2],
                read: 0,
            },
        };

        let server = tokio::spawn(async move {
            // Drip VLESS response 1 byte at a time across yields: ver=0, addons_len=3, 3 addon bytes, payload.
            for &b in &[0x00u8, 0x03, 0xaa, 0xbb, 0xcc, b'O', b'K', b'!'] {
                server_io.write_all(&[b]).await.unwrap();
                server_io.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            server_io.shutdown().await.unwrap();
        });

        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        server.await.unwrap();
        assert_eq!(out, b"OK!");
    }

    #[tokio::test]
    async fn shadowsocks_2022_sip022_handshake_and_large_chunk_roundtrip() {
        let psk_bytes = [0x5Au8; 16];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk_bytes);
        let kind = SsCipherKind::Blake3Aes128Gcm;

        let mut target_addr = Vec::new();
        encode_socks5_addr(
            &TargetAddr::Domain("example.com".to_owned(), 443),
            &mut target_addr,
        )
        .unwrap();

        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let mut client = ShadowsocksStream::connect_with_prefix(
            Box::new(client_io),
            "2022-blake3-aes-128-gcm",
            &psk_b64,
            Some(target_addr.clone()),
        )
        .unwrap();

        let large_reply = vec![0x7Du8; 20_000]; // > 0x3fff to verify full 16-bit SIP022 chunk length
        let large_reply_srv = large_reply.clone();
        let target_addr_srv = target_addr.clone();

        let server = tokio::spawn(async move {
            // 1. Read client salt (16B) and derive client->server subkey.
            let mut req_salt = [0u8; 16];
            server_io.read_exact(&mut req_salt).await.unwrap();
            let c2s_subkey = derive_subkey(kind, &psk_bytes, &req_salt).unwrap();

            // 2. Decrypt SIP022 fixed request header (11 + 16 = 27 bytes, nonce 0).
            let mut fixed = vec![0u8; 11 + 16];
            server_io.read_exact(&mut fixed).await.unwrap();
            aead_open(kind, &c2s_subkey, 0, &mut fixed).unwrap();
            assert_eq!(fixed[0], 0x00, "SIP022 client header type must be 0x00");
            let client_ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert!(now_ts.abs_diff(client_ts) <= 30);
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;

            // 3. Decrypt SIP022 variable request header (var_len + 16 bytes, nonce 1).
            let mut var = vec![0u8; var_len + 16];
            server_io.read_exact(&mut var).await.unwrap();
            aead_open(kind, &c2s_subkey, 1, &mut var).unwrap();
            assert_eq!(&var[..target_addr_srv.len()], target_addr_srv.as_slice());
            let pad_off = target_addr_srv.len();
            let pad_len = u16::from_be_bytes([var[pad_off], var[pad_off + 1]]) as usize;
            assert!((1..=900).contains(&pad_len));
            let init_payload = &var[pad_off + 2 + pad_len..];
            assert_eq!(init_payload, b"hello-2022");

            // 4. Send SIP022 server response: salt + fixed response header (type=1, ts, req_salt, first_len)
            //    + first payload chunk ("first-ok") + large 20000-byte chunk.
            let resp_salt = [0x99u8; 16];
            let s2c_subkey = derive_subkey(kind, &psk_bytes, &resp_salt).unwrap();
            server_io.write_all(&resp_salt).await.unwrap();

            let first_chunk = b"first-ok";
            let mut resp_fixed = Vec::with_capacity(1 + 8 + 16 + 2 + 16);
            resp_fixed.push(0x01);
            resp_fixed.extend_from_slice(&now_ts.to_be_bytes());
            resp_fixed.extend_from_slice(&req_salt);
            resp_fixed.extend_from_slice(&(first_chunk.len() as u16).to_be_bytes());
            aead_seal(kind, &s2c_subkey, 0, &mut resp_fixed).unwrap();
            server_io.write_all(&resp_fixed).await.unwrap();

            let mut first_ct = first_chunk.to_vec();
            aead_seal(kind, &s2c_subkey, 1, &mut first_ct).unwrap();
            server_io.write_all(&first_ct).await.unwrap();

            let mut len2 = (large_reply_srv.len() as u16).to_be_bytes().to_vec();
            aead_seal(kind, &s2c_subkey, 2, &mut len2).unwrap();
            server_io.write_all(&len2).await.unwrap();

            let mut body2 = large_reply_srv;
            aead_seal(kind, &s2c_subkey, 3, &mut body2).unwrap();
            server_io.write_all(&body2).await.unwrap();
            server_io.flush().await.unwrap();
            server_io.shutdown().await.unwrap();
        });

        client.write_all(b"hello-2022").await.unwrap();
        client.flush().await.unwrap();

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        server.await.unwrap();
        assert_eq!(&received[..8], b"first-ok");
        assert_eq!(&received[8..], large_reply.as_slice());
    }
}
