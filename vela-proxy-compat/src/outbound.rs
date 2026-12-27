//! External proxy outbound protocol adapters:
//! VLESS (TCP + TLS/REALITY), Trojan, Shadowsocks (AEAD + 2022-BLAKE3), and Direct.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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
use tokio::net::TcpStream;
use uuid::Uuid;
use vela_routing::{
    EndpointProber, ExternalOutboundConfig, OutboundEndpointSpec, ProbeResult, ProtocolSpec,
    hex_encode,
};

use crate::blake3_mini;
use crate::transport::{BoxedTransport, TransportDialer, shared_tls_connector};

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
            TargetAddr::Ip(ip, port) => TcpStream::connect((*ip, *port)).await?,
            TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await?,
        };
        let _ = tcp.set_nodelay(true);
        Ok(Box::new(tcp))
    }

    pub async fn dial_tcp(
        cfg: &ExternalOutboundConfig,
        target: &TargetAddr,
    ) -> anyhow::Result<BoxedTransport> {
        let transport = TransportDialer::connect(&cfg.server, cfg.port, &cfg.transport).await?;
        match &cfg.protocol {
            ProtocolSpec::Vless { uuid, .. } => {
                let id = Uuid::parse_str(uuid).context("invalid VLESS UUID")?;
                let mut hdr = Vec::with_capacity(64);
                hdr.push(0x00); // VLESS version 0
                hdr.extend_from_slice(id.as_bytes());
                hdr.push(0x00); // addons length
                hdr.push(0x01); // command = TCP
                hdr.extend_from_slice(&target.port().to_be_bytes());
                encode_vless_addr(target, &mut hdr)?;
                Ok(Box::new(VlessClientStream {
                    inner: transport,
                    pending_hdr: BytesMut::from(hdr.as_slice()),
                    tx_buf: BytesMut::new(),
                    tx_plain_len: 0,
                    resp_hdr_parsed: false,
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
            other => bail!("external protocol {other:?} is scheduled for phase 2"),
        }
    }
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

struct VlessClientStream {
    inner: BoxedTransport,
    pending_hdr: BytesMut,
    tx_buf: BytesMut,
    tx_plain_len: usize,
    resp_hdr_parsed: bool,
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.resp_hdr_parsed {
            let mut hdr = [0u8; 2];
            let mut rbuf = ReadBuf::new(&mut hdr);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if rbuf.filled().len() < 2 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated VLESS response header",
                        )));
                    }
                    if hdr[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported VLESS response version {}", hdr[0]),
                        )));
                    }
                    let addons_len = hdr[1] as usize;
                    if addons_len > 0 {
                        let mut skip = vec![0u8; addons_len];
                        let mut sb = ReadBuf::new(&mut skip);
                        match Pin::new(&mut self.inner).poll_read(cx, &mut sb) {
                            Poll::Ready(Ok(())) => {}
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        }
                    }
                    self.resp_hdr_parsed = true;
                }
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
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
    tx_prefix: Option<Vec<u8>>,
    tx_nonce: u64,
    tx_pending: BytesMut,
    tx_plain_len: usize,
    rx_key: Option<LessSafeKey>,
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
        Ok(Self {
            inner,
            kind,
            psk,
            tx_key,
            tx_salt: Some(salt),
            tx_prefix,
            tx_nonce: 0,
            tx_pending: BytesMut::with_capacity(0x4000 + 128),
            tx_plain_len: 0,
            rx_key: None,
            rx_nonce: 0,
            rx_pending_payload_len: None,
            rx_plain: BytesMut::with_capacity(0x4000),
            rx_raw: BytesMut::with_capacity(32 * 1024),
            rx_eof: false,
        })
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
            if buf.is_empty() && this.tx_prefix.is_none() {
                return Poll::Ready(Ok(0));
            }
            let prefix = this.tx_prefix.take().unwrap_or_default();
            let max_payload = 0x3fffusize.saturating_sub(prefix.len());
            let chunk_len = buf.len().min(max_payload);
            this.encode_tx_chunk(&prefix, &buf[..chunk_len])?;
            this.tx_plain_len = chunk_len;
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
            if let Some(prefix) = this.tx_prefix.take() {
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

            // 2. Decode length header ONCE per frame, then decrypt payload in-place once complete.
            if let Some(rx_key) = &this.rx_key {
                if this.rx_pending_payload_len.is_none() && this.rx_raw.len() >= 18 {
                    let mut len_block = this.rx_raw.split_to(18);
                    let plain_len_bytes =
                        ring_open_in_place(rx_key, this.rx_nonce, &mut len_block)?;
                    this.rx_nonce += 1;
                    let payload_len = (u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]])
                        & 0x3fff) as usize;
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

        // Select up to 6 supported (SS/VLESS/Trojan) endpoints prioritizing HK/TW/JP for live probing.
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
            for ep in candidates.iter().filter(|e| e.region == region).take(2) {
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
}
