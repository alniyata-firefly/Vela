//! Orthogonal transport layer for external L4 proxy outbounds:
//! TCP, TLS (rustls), REALITY (reusing `vela-reality`), HTTPUpgrade, and WebSocket framing.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Context as _, bail};
use base64::Engine as _;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use vela_routing::TransportSpec;

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TransportStream for T {}

pub type BoxedTransport = Box<dyn TransportStream>;

pub struct TransportDialer;

impl TransportDialer {
    pub async fn connect(
        server: &str,
        port: u16,
        spec: &TransportSpec,
    ) -> anyhow::Result<BoxedTransport> {
        let tcp = TcpStream::connect((server, port))
            .await
            .with_context(|| format!("TCP connect to {server}:{port} failed"))?;
        let _ = tcp.set_nodelay(true);

        // 1. Security layer: REALITY (reusing `vela-reality`) or standard TLS 1.2/1.3 or cleartext.
        let mut stream: BoxedTransport = if let Some(pbk) = &spec.reality_public_key {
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
            let reality_stream = vela_reality::connect_reality(tcp, &cfg)
                .await
                .context("REALITY client handshake failed")?;
            Box::new(reality_stream)
        } else if spec.tls {
            let sni_host = spec
                .server_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(server);
            let tls_cfg = build_rustls_client_config(spec)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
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
                perform_http_upgrade(&mut stream, server, spec, "websocket").await?;
                Ok(stream)
            }
            "ws" | "websocket" => {
                perform_http_upgrade(&mut stream, server, spec, "websocket").await?;
                Ok(Box::new(WsBinaryStream::new(stream)))
            }
            other => bail!("transport network '{other}' is not yet enabled on TCP dialer"),
        }
    }
}

fn build_rustls_client_config(spec: &TransportSpec) -> anyhow::Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if spec.skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if !spec.alpn.is_empty() {
        cfg.alpn_protocols = spec.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(cfg)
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

async fn perform_http_upgrade(
    stream: &mut BoxedTransport,
    server: &str,
    spec: &TransportSpec,
    upgrade_proto: &str,
) -> anyhow::Result<()> {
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

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") && resp.len() < 4096 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("EOF during HTTP Upgrade handshake");
        }
        resp.push(byte[0]);
    }
    let header = std::str::from_utf8(&resp).unwrap_or("");
    if !header.starts_with("HTTP/1.1 101") && !header.starts_with("HTTP/1.0 101") {
        bail!(
            "HTTP Upgrade rejected: {}",
            header.lines().next().unwrap_or("")
        );
    }
    Ok(())
}

/// Lightweight RFC 6455 binary WebSocket frame wrapper implementing `AsyncRead + AsyncWrite`.
struct WsBinaryStream {
    inner: BoxedTransport,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_frame_remaining: usize,
    write_frame: Vec<u8>,
    write_pos: usize,
}

impl WsBinaryStream {
    fn new(inner: BoxedTransport) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_frame_remaining: 0,
            write_frame: Vec::new(),
            write_pos: 0,
        }
    }
}

impl AsyncRead for WsBinaryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // Read next frame payload if already inside a frame.
        if self.pending_frame_remaining > 0 {
            let limit = self.pending_frame_remaining.min(buf.remaining());
            let mut tmp = vec![0u8; limit];
            let mut rbuf = ReadBuf::new(&mut tmp);
            return match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    self.pending_frame_remaining -= n;
                    buf.put_slice(rbuf.filled());
                    Poll::Ready(Ok(()))
                }
            };
        }

        // Read 2-byte WS header (server-to-client frames are unmasked per RFC 6455).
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
                        "truncated ws header",
                    )));
                }
            }
        }
        let len_code = (hdr[1] & 0x7f) as usize;
        let payload_len = if len_code < 126 {
            len_code
        } else if len_code == 126 {
            let mut ext = [0u8; 2];
            let mut eb = ReadBuf::new(&mut ext);
            match Pin::new(&mut self.inner).poll_read(cx, &mut eb) {
                Poll::Ready(Ok(())) if eb.filled().len() == 2 => u16::from_be_bytes(ext) as usize,
                Poll::Pending => return Poll::Pending,
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated ws ext16",
                    )));
                }
            }
        } else {
            let mut ext = [0u8; 8];
            let mut eb = ReadBuf::new(&mut ext);
            match Pin::new(&mut self.inner).poll_read(cx, &mut eb) {
                Poll::Ready(Ok(())) if eb.filled().len() == 8 => u64::from_be_bytes(ext) as usize,
                Poll::Pending => return Poll::Pending,
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated ws ext64",
                    )));
                }
            }
        };
        self.pending_frame_remaining = payload_len;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWrite for WsBinaryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_frame.is_empty() {
            let mut mask = [0u8; 4];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut mask);
            let mut frame = Vec::with_capacity(data.len() + 14);
            frame.push(0x82); // FIN + Binary opcode
            if data.len() < 126 {
                frame.push(0x80 | (data.len() as u8));
            } else if data.len() <= u16::MAX as usize {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            } else {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
            }
            frame.extend_from_slice(&mask);
            for (i, &b) in data.iter().enumerate() {
                frame.push(b ^ mask[i & 3]);
            }
            self.write_frame = frame;
            self.write_pos = 0;
        }

        while self.write_pos < self.write_frame.len() {
            let pos = self.write_pos;
            let remaining = self.write_frame[pos..].to_vec();
            match Pin::new(&mut self.inner).poll_write(cx, &remaining) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws inner write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_frame.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
