//! External proxy outbound protocol adapters:
//! VLESS (TCP + TLS/REALITY), Trojan, Shadowsocks (AEAD + 2022-BLAKE3), and Direct.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, aead::AeadInPlace};
use anyhow::{Context as _, bail};
use async_trait::async_trait;
use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::Md5;
use rand::RngCore;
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
use crate::transport::{BoxedTransport, TransportDialer};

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
        let mut transport = TransportDialer::connect(&cfg.server, cfg.port, &cfg.transport).await?;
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
                transport.write_all(&hdr).await?;
                transport.flush().await?;
                Ok(Box::new(VlessClientStream {
                    inner: transport,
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
                transport.write_all(&hdr).await?;
                transport.flush().await?;
                Ok(transport)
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

impl AsyncWrite for VlessClientStream {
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

fn aead_seal(kind: SsCipherKind, key: &[u8], nonce_counter: u64, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&nonce_counter.to_le_bytes());
    let tag = match kind {
        SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
            .encrypt_in_place_detached((&nonce).into(), b"", buf)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "aead seal failed"))?
            .to_vec(),
        SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
            .encrypt_in_place_detached((&nonce).into(), b"", buf)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "aead seal failed"))?
            .to_vec(),
        SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly1305 => {
            ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
                .encrypt_in_place_detached((&nonce).into(), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "aead seal failed"))?
                .to_vec()
        }
    };
    buf.extend_from_slice(&tag);
    Ok(())
}

fn aead_open(kind: SsCipherKind, key: &[u8], nonce_counter: u64, buf: &mut Vec<u8>) -> io::Result<()> {
    if buf.len() < 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short aead chunk"));
    }
    let tag_pos = buf.len() - 16;
    let tag = buf.split_off(tag_pos);
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&nonce_counter.to_le_bytes());
    match kind {
        SsCipherKind::Aes128Gcm | SsCipherKind::Blake3Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
            .decrypt_in_place_detached((&nonce).into(), b"", buf, tag.as_slice().into())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead open failed")),
        SsCipherKind::Aes256Gcm | SsCipherKind::Blake3Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
            .decrypt_in_place_detached((&nonce).into(), b"", buf, tag.as_slice().into())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead open failed")),
        SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Blake3ChaCha20Poly1305 => {
            ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad key"))?
                .decrypt_in_place_detached((&nonce).into(), b"", buf, tag.as_slice().into())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead open failed"))
        }
    }
}

pub struct ShadowsocksStream {
    inner: BoxedTransport,
    kind: SsCipherKind,
    psk: Vec<u8>,
    tx_subkey: Vec<u8>,
    tx_salt: Option<Vec<u8>>,
    tx_prefix: Option<Vec<u8>>,
    tx_nonce: u64,
    tx_pending: Vec<u8>,
    tx_pos: usize,
    tx_plain_len: usize,
    rx_subkey: Option<Vec<u8>>,
    rx_nonce: u64,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    rx_raw: Vec<u8>,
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
        let mut salt = vec![0u8; kind.key_len()];
        rand::thread_rng().fill_bytes(&mut salt);
        let tx_subkey = derive_subkey(kind, &psk, &salt)?;
        Ok(Self {
            inner,
            kind,
            psk,
            tx_subkey,
            tx_salt: Some(salt),
            tx_prefix,
            tx_nonce: 0,
            tx_pending: Vec::new(),
            tx_pos: 0,
            tx_plain_len: 0,
            rx_subkey: None,
            rx_nonce: 0,
            rx_plain: Vec::new(),
            rx_pos: 0,
            rx_raw: Vec::new(),
            rx_eof: false,
        })
    }
}

impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.tx_pending.is_empty() {
            if buf.is_empty() && self.tx_prefix.is_none() {
                return Poll::Ready(Ok(0));
            }
            let prefix = self.tx_prefix.take().unwrap_or_default();
            let max_payload = 0x3fffusize.saturating_sub(prefix.len());
            let chunk_len = buf.len().min(max_payload);
            let combined_len = prefix.len() + chunk_len;
            let mut frame = Vec::with_capacity(combined_len + 64);
            if let Some(salt) = self.tx_salt.take() {
                frame.extend_from_slice(&salt);
            }
            let mut len_block = (combined_len as u16).to_be_bytes().to_vec();
            let nonce0 = self.tx_nonce;
            aead_seal(self.kind, &self.tx_subkey, nonce0, &mut len_block)?;
            self.tx_nonce += 1;
            frame.extend_from_slice(&len_block);

            let mut payload = Vec::with_capacity(combined_len + 16);
            payload.extend_from_slice(&prefix);
            payload.extend_from_slice(&buf[..chunk_len]);
            let nonce1 = self.tx_nonce;
            aead_seal(self.kind, &self.tx_subkey, nonce1, &mut payload)?;
            self.tx_nonce += 1;
            frame.extend_from_slice(&payload);

            self.tx_pending = frame;
            self.tx_pos = 0;
            self.tx_plain_len = chunk_len;
        }

        while self.tx_pos < self.tx_pending.len() {
            let pos = self.tx_pos;
            let slice = self.tx_pending[pos..].to_vec();
            match Pin::new(&mut self.inner).poll_write(cx, &slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        let written = self.tx_plain_len;
        self.tx_pending.clear();
        self.tx_pos = 0;
        self.tx_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx_pending.is_empty() {
            if let Some(prefix) = self.tx_prefix.take() {
                let mut frame = Vec::with_capacity(prefix.len() + 64);
                if let Some(salt) = self.tx_salt.take() {
                    frame.extend_from_slice(&salt);
                }
                let mut len_block = (prefix.len() as u16).to_be_bytes().to_vec();
                let nonce0 = self.tx_nonce;
                aead_seal(self.kind, &self.tx_subkey, nonce0, &mut len_block)?;
                self.tx_nonce += 1;
                frame.extend_from_slice(&len_block);
                let mut payload = prefix;
                let nonce1 = self.tx_nonce;
                aead_seal(self.kind, &self.tx_subkey, nonce1, &mut payload)?;
                self.tx_nonce += 1;
                frame.extend_from_slice(&payload);
                self.tx_pending = frame;
                self.tx_pos = 0;
                self.tx_plain_len = 0;
            }
        }
        while self.tx_pos < self.tx_pending.len() {
            let pos = self.tx_pos;
            let slice = self.tx_pending[pos..].to_vec();
            match Pin::new(&mut self.inner).poll_write(cx, &slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        self.tx_pending.clear();
        self.tx_pos = 0;
        self.tx_plain_len = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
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
        loop {
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // 1. Always attempt to decode complete AEAD chunks already buffered in `rx_raw`
            // BEFORE reading from `inner` to prevent deadlocks when multiple chunks coalesce.
            if self.rx_subkey.is_none() {
                let klen = self.kind.key_len();
                if self.rx_raw.len() >= klen {
                    let salt: Vec<u8> = self.rx_raw.drain(..klen).collect();
                    let subkey = derive_subkey(self.kind, &self.psk, &salt)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.rx_subkey = Some(subkey);
                }
            }

            if let Some(subkey) = self.rx_subkey.clone() {
                if self.rx_raw.len() >= 18 {
                    let mut len_block = self.rx_raw[..18].to_vec();
                    aead_open(self.kind, &subkey, self.rx_nonce, &mut len_block)?;
                    let payload_len =
                        (u16::from_be_bytes([len_block[0], len_block[1]]) & 0x3fff) as usize;
                    if self.rx_raw.len() >= 18 + payload_len + 16 {
                        self.rx_raw.drain(..18);
                        self.rx_nonce += 1;
                        let mut payload: Vec<u8> = self.rx_raw.drain(..payload_len + 16).collect();
                        aead_open(self.kind, &subkey, self.rx_nonce, &mut payload)?;
                        self.rx_nonce += 1;
                        self.rx_plain = payload;
                        self.rx_pos = 0;
                        continue;
                    }
                }
            }

            if self.rx_eof {
                if self.rx_raw.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated shadowsocks AEAD frame at EOF",
                )));
            }

            // 2. Need more ciphertext from underlying transport.
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        self.rx_eof = true;
                        if self.rx_raw.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                    } else {
                        self.rx_raw.extend_from_slice(rbuf.filled());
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
            let host = parsed.host_str().context("probe url missing host")?.to_owned();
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
                let roots = rustls::RootCertStore {
                    roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                };
                let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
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
        encode_socks5_addr(&TargetAddr::Domain("www.google.com".to_owned(), 443), &mut buf).unwrap();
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
        let mut client = ShadowsocksStream::connect(Box::new(a), "aes-256-gcm", "test-pass").unwrap();
        let mut server = ShadowsocksStream::connect(Box::new(b), "aes-256-gcm", "test-pass").unwrap();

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

        let path = std::env::var("VELA_TEST_SUB_FILE")
            .expect("set VELA_TEST_SUB_FILE=/path/to/sub.yaml");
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

        let scheduler = ProbeScheduler::new(router.clone(), std::sync::Arc::new(CompatEndpointProber));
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
        let clean_sel: String = selected.name.chars().filter(|&c| (c as u32) < 0x1F000).collect();
        println!(
            "SELECTED_PRIMARY region={} name={}",
            selected.region,
            clean_sel.trim()
        );

        // Live IPv4 HTTP/1.1 check via proxy (1.1.1.1:80)
        let mut s4 = ExternalOutboundDialer::dial_tcp(
            ext,
            &TargetAddr::Ip("1.1.1.1".parse().unwrap(), 80),
        )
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
        assert!(line4.starts_with("HTTP/"), "unexpected IPv4 response: {line4}");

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
            .connect(rustls::pki_types::ServerName::try_from("www.google.com").unwrap(), s_dom)
            .await
            .expect("TLS handshake over external proxy");
        tls.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n")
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
        assert!(line_tls.contains("204"), "expected 204 from google, got: {line_tls}");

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
                if let Ok(Ok(n6)) = tokio::time::timeout(Duration::from_secs(6), s6.read(&mut resp6)).await {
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
