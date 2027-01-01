//! Orthogonal transport layer for external L4 proxy outbounds:
//! TCP, TLS (cached rustls TlsConnector w/ Session Resumption), REALITY (with Linux kTLS offload),
//! HTTPUpgrade, and zero-copy WebSocket framing.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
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
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(100);
const FAILED_ADDR_COOLDOWN_TTL: Duration = Duration::from_secs(30);
const HAPPY_EYEBALLS_MAX_CANDIDATES: usize = 4;
/// Bound unsent kernel TCP write queue to prevent on-device bufferbloat on mobile
/// uploads/downloads without limiting in-flight BDP (ACM IMC 2016 / RFC 7413).
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT_BYTES: i32 = 128 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_TCP_NOTSENT_LOWAT: libc::c_int = 25;
#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_TCP_FASTOPEN_CONNECT: libc::c_int = 30;

static ANDROID_PRIMARY_NETWORK_HANDLE: AtomicU64 = AtomicU64::new(0);
static LINUX_BYPASS_FWMARK: AtomicU32 = AtomicU32::new(0);

/// Default Linux `SO_MARK` / `FRA_FWMARK` used by Vela's standalone transparent proxy policy
/// routing so outbound proxy, DNS, and reply sockets bypass the transparent proxy routing table.
pub const VELA_LINUX_BYPASS_FWMARK: u32 = 0x5645_4c41;

/// Record the current Android winning physical `Network.getNetworkHandle()` so outbound proxy
/// TCP and QUIC sockets can bind immediately via NDK `android_setsocknetwork`.
pub fn set_android_primary_network_handle(handle: Option<u64>) {
    ANDROID_PRIMARY_NETWORK_HANDLE.store(handle.unwrap_or(0), Ordering::Release);
}

pub fn android_primary_network_handle() -> Option<u64> {
    let raw = ANDROID_PRIMARY_NETWORK_HANDLE.load(Ordering::Acquire);
    (raw != 0).then_some(raw)
}

/// Enable or disable the Linux `SO_MARK` applied to outbound proxy sockets while standalone
/// transparent proxy policy routing is active. Passing `None` (or `Some(0)`) leaves `SO_MARK`
/// untouched.
pub fn set_linux_bypass_fwmark(mark: Option<u32>) {
    LINUX_BYPASS_FWMARK.store(mark.unwrap_or(0), Ordering::Release);
}

pub fn linux_bypass_fwmark() -> Option<u32> {
    let raw = LINUX_BYPASS_FWMARK.load(Ordering::Acquire);
    (raw != 0).then_some(raw)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn apply_outbound_bypass_mark(fd: libc::c_int, remote_ip: Option<std::net::IpAddr>) {
    if remote_ip.is_some_and(|ip| ip.is_loopback()) {
        return;
    }
    #[cfg(target_os = "android")]
    if let Some(ip) = remote_ip {
        bind_fd_to_android_primary_network(fd, ip);
    }
    #[cfg(target_os = "linux")]
    if let Some(mark) = linux_bypass_fwmark() {
        let mark_val: libc::c_int = mark as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark_val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                tracing::debug!(
                    fwmark = format_args!("{mark:#x}"),
                    ?err,
                    "best-effort SO_MARK failed on proxy outbound socket"
                );
            }
        }
    }
}

#[cfg(target_os = "android")]
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: libc::c_int) -> libc::c_int;
}

#[cfg(target_os = "android")]
pub(crate) fn bind_fd_to_android_primary_network(fd: libc::c_int, remote_ip: std::net::IpAddr) {
    if remote_ip.is_loopback() {
        return;
    }
    if let Some(handle) = android_primary_network_handle() {
        let rc = unsafe { android_setsocknetwork(handle, fd) };
        if rc != 0 {
            tracing::debug!(
                network_handle = handle,
                error = ?io::Error::last_os_error(),
                "best-effort android_setsocknetwork failed on proxy outbound socket"
            );
        }
    }
}

/// Apply low-latency TCP options (`TCP_NODELAY` + Linux/Android `TCP_NOTSENT_LOWAT`) to a connected socket.
pub(crate) fn tune_connected_tcp(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let lowat = TCP_NOTSENT_LOWAT_BYTES;
        unsafe {
            let _ = libc::setsockopt(
                tcp.as_raw_fd(),
                libc::IPPROTO_TCP,
                LINUX_TCP_NOTSENT_LOWAT,
                (&lowat as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Dial a TCP stream with best-effort `TCP_FASTOPEN_CONNECT` (RFC 7413) and `TCP_NOTSENT_LOWAT`
/// on Linux/Android. Automatically omits TFO when `enable_tfo` is false (blackhole fallback).
pub(crate) async fn connect_tcp_tuned(
    addr: SocketAddr,
    timeout: Duration,
    enable_tfo: bool,
) -> anyhow::Result<TcpStream> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .with_context(|| format!("create TCP socket for {addr}"))?;
        sock.set_nonblocking(true)?;
        let _ = sock.set_tcp_nodelay(true);
        apply_outbound_bypass_mark(sock.as_raw_fd(), Some(addr.ip()));
        if enable_tfo {
            let one: libc::c_int = 1;
            unsafe {
                let _ = libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    LINUX_TCP_FASTOPEN_CONNECT,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let lowat = TCP_NOTSENT_LOWAT_BYTES;
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                LINUX_TCP_NOTSENT_LOWAT,
                (&lowat as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let tokio_sock = unsafe { tokio::net::TcpSocket::from_raw_fd(sock.into_raw_fd()) };
        let tcp = tokio::time::timeout(timeout, tokio_sock.connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?;
        tune_connected_tcp(&tcp);
        Ok(tcp)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = enable_tfo;
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?;
        tune_connected_tcp(&tcp);
        Ok(tcp)
    }
}

struct CachedServerAddrs {
    addrs: Vec<SocketAddr>,
    preferred_v6: bool,
    expires_at: Instant,
}

static SERVER_ADDR_CACHE: Lazy<DashMap<(String, u16), CachedServerAddrs>> = Lazy::new(DashMap::new);

static FAILED_ADDR_COOLDOWN: Lazy<DashMap<SocketAddr, Instant>> = Lazy::new(DashMap::new);

/// Flush cached proxy server IPs, failed-address cooldowns, and pooled QUIC connections
/// (e.g., on Android Wi-Fi <-> 5G switch).
pub fn invalidate_network_caches() {
    SERVER_ADDR_CACHE.clear();
    FAILED_ADDR_COOLDOWN.clear();
    crate::quic_outbound::invalidate_quic_pool();
}

fn is_addr_cooled_down(addr: SocketAddr, now: Instant) -> bool {
    // The shard read guard must be released before any write on the same map;
    // holding `Ref` while calling `remove` self-deadlocks the DashMap shard.
    let active = FAILED_ADDR_COOLDOWN
        .get(&addr)
        .map(|expires| *expires > now);
    match active {
        Some(true) => true,
        Some(false) => {
            FAILED_ADDR_COOLDOWN.remove_if(&addr, |_, expires| *expires <= now);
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

pub(crate) async fn connect_tcp_cached(
    server: &str,
    port: u16,
    allow_tfo: bool,
) -> anyhow::Result<TcpStream> {
    let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let enable_tfo = allow_tfo && !is_addr_cooled_down(addr, Instant::now());
        match connect_tcp_tuned(addr, SERVER_CONNECT_ATTEMPT_TIMEOUT, enable_tfo).await {
            Ok(tcp) => {
                FAILED_ADDR_COOLDOWN.remove(&addr);
                return Ok(tcp);
            }
            Err(err) => {
                mark_addr_failed(addr);
                return Err(err);
            }
        }
    }

    let key = (trimmed.to_ascii_lowercase(), port);
    let now = Instant::now();
    if let Some(cached) = SERVER_ADDR_CACHE.get(&key) {
        if cached.expires_at > now && !cached.addrs.is_empty() {
            let mut candidates = cached.addrs.clone();
            let pref_v6 = cached.preferred_v6;
            drop(cached);
            candidates.sort_by_key(|a| a.is_ipv6() != pref_v6);
            if let Ok((tcp, used_v6)) = try_connect_candidates(&candidates, allow_tfo).await {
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
    let (tcp, used_v6) = try_connect_candidates(&ordered, allow_tfo)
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

pub(crate) async fn try_connect_candidates(
    candidates: &[SocketAddr],
    allow_tfo: bool,
) -> anyhow::Result<(TcpStream, bool)> {
    if candidates.is_empty() {
        bail!("no candidate TCP address provided");
    }
    if candidates.len() == 1 {
        let addr = candidates[0];
        let enable_tfo = allow_tfo && !is_addr_cooled_down(addr, Instant::now());
        return match connect_tcp_tuned(addr, SERVER_CONNECT_ATTEMPT_TIMEOUT, enable_tfo).await {
            Ok(tcp) => {
                FAILED_ADDR_COOLDOWN.remove(&addr);
                Ok((tcp, addr.is_ipv6()))
            }
            Err(e) => {
                mark_addr_failed(addr);
                Err(e)
            }
        };
    }

    // RFC 8305 Happy Eyeballs staggered concurrent dialing:
    // - Deprioritize addresses that failed within the last 30s.
    // - Keep TFO off during multi-candidate racing so deferred-SYN `connect()` never falsely wins.
    // - Launch candidate 0 immediately; if it fails fast or takes >100ms, start the next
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
            let res = connect_tcp_tuned(addr, SERVER_CONNECT_ATTEMPT_TIMEOUT, false).await;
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

pub enum VisionTransport {
    Reality(vela_reality::RealityStream<TcpStream>),
    Rustls(tokio_rustls::client::TlsStream<TcpStream>),
    DirectTcp { tcp: TcpStream, rx_prefix: BytesMut },
    Empty,
}

impl VisionTransport {
    /// Switch outbound direction to raw TCP passthrough (for `RealityStream` directly; for
    /// `Rustls`, unwrapping completes once both TX and RX transition to direct splice).
    pub fn enable_tx_direct(&mut self) {
        if let Self::Reality(r) = self {
            r.enable_tx_raw_passthrough();
        }
    }

    pub fn enable_rx_direct(&mut self) {
        if let Self::Reality(r) = self {
            r.enable_rx_raw_passthrough();
        }
    }

    /// When both directions have transitioned to XTLS-Vision direct splice, unwrap `Rustls`
    /// back to raw `TcpStream` so inner TLS 1.3 flows without redundant outer TLS encryption.
    pub fn unwrap_to_direct_if_both_ready(&mut self) {
        if !matches!(self, Self::Rustls(_)) {
            return;
        }
        if let Self::Rustls(tls) = std::mem::replace(self, Self::Empty) {
            let (tcp, _conn) = tls.into_inner();
            *self = Self::DirectTcp {
                tcp,
                rx_prefix: BytesMut::new(),
            };
        }
    }
}

impl AsyncRead for VisionTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Reality(r) => Pin::new(r).poll_read(cx, buf),
            Self::Rustls(t) => Pin::new(t).poll_read(cx, buf),
            Self::DirectTcp { tcp, rx_prefix } => {
                if !rx_prefix.is_empty() {
                    let n = buf.remaining().min(rx_prefix.len());
                    buf.put_slice(&rx_prefix.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                Pin::new(tcp).poll_read(cx, buf)
            }
            Self::Empty => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for VisionTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Reality(r) => Pin::new(r).poll_write(cx, buf),
            Self::Rustls(t) => Pin::new(t).poll_write(cx, buf),
            Self::DirectTcp { tcp, .. } => Pin::new(tcp).poll_write(cx, buf),
            Self::Empty => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vision transport empty",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Reality(r) => Pin::new(r).poll_flush(cx),
            Self::Rustls(t) => Pin::new(t).poll_flush(cx),
            Self::DirectTcp { tcp, .. } => Pin::new(tcp).poll_flush(cx),
            Self::Empty => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Reality(r) => Pin::new(r).poll_shutdown(cx),
            Self::Rustls(t) => Pin::new(t).poll_shutdown(cx),
            Self::DirectTcp { tcp, .. } => Pin::new(tcp).poll_shutdown(cx),
            Self::Empty => Poll::Ready(Ok(())),
        }
    }
}

pub struct TransportDialer;

impl TransportDialer {
    /// Connect an unwrap-capable REALITY or TLS transport for VLESS XTLS-Vision (disables kTLS
    /// so Vision can drop outer TLS encryption once inner TLS 1.3 reaches application data).
    pub async fn connect_for_vision(
        server: &str,
        port: u16,
        spec: &TransportSpec,
    ) -> anyhow::Result<VisionTransport> {
        let tcp = connect_tcp_cached(server, port, spec.tcp_fast_open).await?;
        if let Some(pbk) = &spec.reality_public_key {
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
                ktls: false,
            };
            let reality_stream = vela_reality::connect_reality(tcp, &cfg)
                .await
                .context("REALITY Vision handshake failed")?;
            return Ok(VisionTransport::Reality(reality_stream));
        }
        if spec.tls {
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
                .context("TLS Vision handshake failed")?;
            return Ok(VisionTransport::Rustls(tls_stream));
        }
        Ok(VisionTransport::DirectTcp {
            tcp,
            rx_prefix: BytesMut::new(),
        })
    }

    pub async fn connect(
        server: &str,
        port: u16,
        spec: &TransportSpec,
    ) -> anyhow::Result<BoxedTransport> {
        let tcp = connect_tcp_cached(server, port, spec.tcp_fast_open).await?;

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
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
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
    rx_mask: Option<([u8; 4], usize)>,
    rx_eof: bool,
    pending_pong: BytesMut,
    write_frame: BytesMut,
    write_plain_len: usize,
}

impl WsBinaryStream {
    fn with_initial_raw(inner: BoxedTransport, initial_raw: BytesMut) -> Self {
        Self {
            inner,
            rx_raw: initial_raw,
            pending_frame_remaining: 0,
            rx_mask: None,
            rx_eof: false,
            pending_pong: BytesMut::new(),
            write_frame: BytesMut::with_capacity(16 * 1024 + 16),
            write_plain_len: 0,
        }
    }

    fn queue_pong_frame(&mut self, payload: &[u8]) {
        // Cap queued control replies to prevent unbounded memory growth under ping floods.
        if self.pending_pong.len().saturating_add(payload.len() + 6) > 4096 {
            return;
        }
        let mut mask = [0u8; 4];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut mask);
        self.pending_pong.reserve(6 + payload.len());
        self.pending_pong.put_u8(0x8A); // FIN + Pong opcode
        self.pending_pong.put_u8(0x80 | (payload.len() as u8));
        self.pending_pong.extend_from_slice(&mask);
        let start = self.pending_pong.len();
        self.pending_pong.resize(start + payload.len(), 0);
        apply_ws_mask_wordwise(&mut self.pending_pong[start..], payload, mask);
    }

    fn try_flush_pending_pong(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.write_frame.is_empty() {
            return Ok(());
        }
        while !self.pending_pong.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_pong) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws pong write zero",
                    ));
                }
                Poll::Ready(Ok(n)) => self.pending_pong.advance(n),
            }
        }
        Ok(())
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
        let this = self.as_mut().get_mut();
        loop {
            if this.rx_eof {
                return Poll::Ready(Ok(()));
            }

            // Opportunistically flush queued Pong frames when no data frame is mid-flight.
            if !this.pending_pong.is_empty() {
                if let Err(e) = this.try_flush_pending_pong(cx) {
                    return Poll::Ready(Err(e));
                }
            }

            // 1. Drain active data frame payload without allocating temporary Vecs.
            if this.pending_frame_remaining > 0 {
                if !this.rx_raw.is_empty() {
                    let take = this
                        .pending_frame_remaining
                        .min(this.rx_raw.len())
                        .min(buf.remaining());
                    let before = buf.filled().len();
                    buf.put_slice(&this.rx_raw.split_to(take));
                    if let Some((mask, offset)) = &mut this.rx_mask {
                        for b in &mut buf.filled_mut()[before..before + take] {
                            *b ^= mask[*offset];
                            *offset = (*offset + 1) & 3;
                        }
                    }
                    this.pending_frame_remaining -= take;
                    if this.pending_frame_remaining == 0 {
                        this.rx_mask = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                let limit = this.pending_frame_remaining.min(buf.remaining());
                let before = buf.filled().len();
                let mut sub = buf.take(limit);
                return match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = sub.filled().len();
                        let initialized = sub.initialized().len();
                        drop(sub);
                        // SAFETY: `sub` initialized `initialized` bytes of `buf`'s unfilled slice.
                        unsafe { buf.assume_init(initialized) };
                        buf.advance(filled);
                        if let Some((mask, offset)) = &mut this.rx_mask {
                            for b in &mut buf.filled_mut()[before..before + filled] {
                                *b ^= mask[*offset];
                                *offset = (*offset + 1) & 3;
                            }
                        }
                        this.pending_frame_remaining -= filled;
                        if this.pending_frame_remaining == 0 {
                            this.rx_mask = None;
                        }
                        Poll::Ready(Ok(()))
                    }
                };
            }

            // 2. Parse next RFC 6455 frame header from `rx_raw` if complete.
            if this.rx_raw.len() >= 2 {
                let opcode = this.rx_raw[0] & 0x0f;
                let masked = (this.rx_raw[1] & 0x80) != 0;
                let len_code = (this.rx_raw[1] & 0x7f) as usize;
                let base_hdr = if len_code < 126 {
                    Some((2usize, len_code))
                } else if len_code == 126 {
                    if this.rx_raw.len() < 4 {
                        None
                    } else {
                        Some((
                            4,
                            u16::from_be_bytes([this.rx_raw[2], this.rx_raw[3]]) as usize,
                        ))
                    }
                } else if this.rx_raw.len() < 10 {
                    None
                } else {
                    let raw_len = u64::from_be_bytes(this.rx_raw[2..10].try_into().unwrap());
                    if (raw_len & (1u64 << 63)) != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ws frame length MSB set",
                        )));
                    }
                    let Ok(plen) = usize::try_from(raw_len) else {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ws frame length overflows usize",
                        )));
                    };
                    Some((10, plen))
                };

                if let Some((len_hdr, payload_len)) = base_hdr {
                    let hdr_len = len_hdr + if masked { 4 } else { 0 };
                    if this.rx_raw.len() >= hdr_len {
                        let mask = if masked {
                            let m = &this.rx_raw[len_hdr..hdr_len];
                            Some([m[0], m[1], m[2], m[3]])
                        } else {
                            None
                        };
                        match opcode {
                            // Data frames: Continuation (0x0), Text (0x1), Binary (0x2)
                            0x0 | 0x1 | 0x2 => {
                                this.rx_raw.advance(hdr_len);
                                this.pending_frame_remaining = payload_len;
                                this.rx_mask = if payload_len > 0 {
                                    mask.map(|m| (m, 0usize))
                                } else {
                                    None
                                };
                                continue;
                            }
                            // Close (0x8): clean EOF without leaking close code into payload
                            0x8 => {
                                if payload_len > 125 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ws close frame payload > 125",
                                    )));
                                }
                                this.rx_raw.clear();
                                this.rx_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            // Ping (0x9): consume payload and queue masked Pong reply
                            0x9 => {
                                if payload_len > 125 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ws ping frame payload > 125",
                                    )));
                                }
                                if this.rx_raw.len() >= hdr_len + payload_len {
                                    this.rx_raw.advance(hdr_len);
                                    let mut payload = this.rx_raw.split_to(payload_len);
                                    if let Some(m) = mask {
                                        for (i, b) in payload.iter_mut().enumerate() {
                                            *b ^= m[i & 3];
                                        }
                                    }
                                    this.queue_pong_frame(&payload);
                                    if let Err(e) = this.try_flush_pending_pong(cx) {
                                        return Poll::Ready(Err(e));
                                    }
                                    continue;
                                }
                            }
                            // Pong (0xA): discard silently without leaking into payload
                            0xA => {
                                if payload_len > 125 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ws pong frame payload > 125",
                                    )));
                                }
                                if this.rx_raw.len() >= hdr_len + payload_len {
                                    this.rx_raw.advance(hdr_len + payload_len);
                                    continue;
                                }
                            }
                            other => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unsupported ws opcode 0x{other:x}"),
                                )));
                            }
                        }
                    }
                }
            }

            // 3. Read more bytes from inner transport into `rx_raw` in bulk.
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
            while !this.pending_pong.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.pending_pong) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ws pong write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.pending_pong.advance(n),
                }
            }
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
        while !this.pending_pong.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.pending_pong) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws flush pong write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.pending_pong.advance(n),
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

    /// Serializes tests that touch the process-global `FAILED_ADDR_COOLDOWN`.
    static COOLDOWN_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Runs `f` on a dedicated OS thread so a synchronous DashMap deadlock
    /// surfaces as a test failure instead of hanging the test harness.
    fn run_with_deadlock_guard<T, F>(timeout: Duration, f: F) -> T
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(timeout)
            .expect("FAILED_ADDR_COOLDOWN access deadlocked (shard guard held across write)")
    }

    fn expired_instant() -> Instant {
        let now = Instant::now();
        now.checked_sub(Duration::from_secs(1)).unwrap_or(now)
    }

    #[tokio::test]
    async fn cooldown_expired_entry_is_removed_without_deadlock() {
        let _guard = COOLDOWN_TEST_LOCK.lock().await;
        let expired_addr: SocketAddr = "192.0.2.201:443".parse().unwrap();
        let active_addr: SocketAddr = "[2001:db8::201]:443".parse().unwrap();
        FAILED_ADDR_COOLDOWN.insert(expired_addr, expired_instant());
        FAILED_ADDR_COOLDOWN.insert(active_addr, Instant::now() + FAILED_ADDR_COOLDOWN_TTL);

        let (expired_result, active_result) =
            run_with_deadlock_guard(Duration::from_secs(5), move || {
                let now = Instant::now();
                (
                    is_addr_cooled_down(expired_addr, now),
                    is_addr_cooled_down(active_addr, now),
                )
            });

        assert!(
            !expired_result,
            "expired cooldown must report not cooled down"
        );
        assert!(
            !FAILED_ADDR_COOLDOWN.contains_key(&expired_addr),
            "expired cooldown entry must be removed"
        );
        assert!(active_result, "unexpired cooldown must stay active");
        assert!(FAILED_ADDR_COOLDOWN.contains_key(&active_addr));
        FAILED_ADDR_COOLDOWN.remove(&active_addr);

        // Absent entry stays a read-only miss.
        assert!(!is_addr_cooled_down(expired_addr, Instant::now()));
    }

    #[tokio::test]
    async fn happy_eyeballs_with_expired_cooldown_candidate_does_not_deadlock() {
        let _guard = COOLDOWN_TEST_LOCK.lock().await;
        let (result, expired_addr, good_addr) =
            run_with_deadlock_guard(Duration::from_secs(10), || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let good_addr = good_listener.local_addr().unwrap();
                    let accept_task = tokio::spawn(async move {
                        let _ = good_listener.accept().await;
                    });
                    let closed_listener =
                        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let expired_addr = closed_listener.local_addr().unwrap();
                    drop(closed_listener);

                    FAILED_ADDR_COOLDOWN.remove(&good_addr);
                    FAILED_ADDR_COOLDOWN.insert(expired_addr, expired_instant());

                    let result = try_connect_candidates(&[expired_addr, good_addr], false)
                        .await
                        .map(|(_stream, is_v6)| is_v6)
                        .map_err(|e| e.to_string());
                    accept_task.abort();
                    (result, expired_addr, good_addr)
                })
            });

        let is_v6 = result.expect("should connect to healthy candidate");
        assert!(!is_v6);
        assert!(!FAILED_ADDR_COOLDOWN.contains_key(&good_addr));
        // The expired entry was purged during ordering; a fresh failure may re-mark it.
        if let Some(expires) = FAILED_ADDR_COOLDOWN.get(&expired_addr).map(|e| *e) {
            assert!(
                expires > Instant::now(),
                "stale expired entry must not survive"
            );
        }
        FAILED_ADDR_COOLDOWN.remove(&expired_addr);
    }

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
    async fn ws_binary_stream_handles_ping_pong_close_and_masked_server_frames() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let mut ws = WsBinaryStream::with_initial_raw(Box::new(client_io), BytesMut::new());

        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            ws.read_to_end(&mut out).await.unwrap();
            out
        });

        // 1. Server sends Ping("keep") -> must NOT leak into data, client must emit masked Pong("keep")
        server_io
            .write_all(&[0x89, 4, b'k', b'e', b'e', b'p'])
            .await
            .unwrap();
        // 2. Server sends unsolicited Pong("noop") -> must NOT leak into data
        server_io
            .write_all(&[0x8A, 4, b'n', b'o', b'o', b'p'])
            .await
            .unwrap();
        // 3. Server sends masked Binary("hello!") -> must be unmasked cleanly
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut masked_body = *b"hello!";
        for (i, b) in masked_body.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        let mut masked_frame = vec![0x82, 0x80 | (masked_body.len() as u8)];
        masked_frame.extend_from_slice(&mask);
        masked_frame.extend_from_slice(&masked_body);
        server_io.write_all(&masked_frame).await.unwrap();
        // 4. Server sends Close(1000) -> must yield clean EOF without leaking 0x03 0xe8
        server_io.write_all(&[0x88, 2, 0x03, 0xe8]).await.unwrap();
        server_io.flush().await.unwrap();

        // Verify client sent back a masked Pong("keep")
        let mut pong_hdr = [0u8; 6];
        server_io.read_exact(&mut pong_hdr).await.unwrap();
        assert_eq!(pong_hdr[0], 0x8A);
        assert_eq!(pong_hdr[1], 0x80 | 4);
        let pong_mask = [pong_hdr[2], pong_hdr[3], pong_hdr[4], pong_hdr[5]];
        let mut pong_payload = [0u8; 4];
        server_io.read_exact(&mut pong_payload).await.unwrap();
        for (i, b) in pong_payload.iter_mut().enumerate() {
            *b ^= pong_mask[i & 3];
        }
        assert_eq!(&pong_payload, b"keep");

        let received = reader.await.unwrap();
        assert_eq!(received, b"hello!");
    }

    #[tokio::test]
    async fn happy_eyeballs_fails_over_fast_and_cools_down_bad_candidate() {
        let _guard = COOLDOWN_TEST_LOCK.lock().await;
        FAILED_ADDR_COOLDOWN.clear();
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
        let (_stream, is_v6) = try_connect_candidates(&[closed_addr, good_addr], false)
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
        let (_stream2, _) = try_connect_candidates(&[closed_addr, good_addr], false)
            .await
            .expect("should prefer healthy candidate");
        assert!(started2.elapsed() < Duration::from_millis(500));

        FAILED_ADDR_COOLDOWN.remove(&closed_addr);
        assert!(!is_addr_cooled_down(closed_addr, Instant::now()));
        accept_task.abort();
    }

    #[tokio::test]
    async fn tuned_tcp_connect_v4_and_v6_with_tfo_and_lowat() {
        for bind_ip in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(bind_ip).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
            });
            let mut client = connect_tcp_tuned(addr, Duration::from_secs(3), true)
                .await
                .unwrap();
            assert!(client.nodelay().unwrap());
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                use std::os::fd::AsRawFd;
                let mut lowat: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        client.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        LINUX_TCP_NOTSENT_LOWAT,
                        (&mut lowat as *mut libc::c_int).cast(),
                        &mut len,
                    )
                };
                assert_eq!(rc, 0);
                assert_eq!(lowat, TCP_NOTSENT_LOWAT_BYTES);
            }
            client.write_all(b"tfo-ping").await.unwrap();
            let mut got = [0u8; 8];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"tfo-ping");
            srv.await.unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_bypass_fwmark_applies_so_mark_on_non_loopback_and_skips_loopback() {
        use std::os::fd::AsRawFd;

        fn read_so_mark(fd: libc::c_int) -> u32 {
            let mut mark: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&mut mark as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt(SO_MARK) failed");
            mark as u32
        }

        // Default disarmed state leaves SO_MARK at 0.
        set_linux_bypass_fwmark(None);
        assert_eq!(linux_bypass_fwmark(), None);

        let probe_sock =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        let can_set_mark = probe_sock.set_mark(1).is_ok();
        drop(probe_sock);

        set_linux_bypass_fwmark(Some(VELA_LINUX_BYPASS_FWMARK));
        assert_eq!(linux_bypass_fwmark(), Some(VELA_LINUX_BYPASS_FWMARK));

        let v4_remote =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        apply_outbound_bypass_mark(
            v4_remote.as_raw_fd(),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
        );
        let v6_remote =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        apply_outbound_bypass_mark(
            v6_remote.as_raw_fd(),
            Some("2606:4700:4700::1111".parse().unwrap()),
        );
        let loopback =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        apply_outbound_bypass_mark(
            loopback.as_raw_fd(),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        );

        if can_set_mark {
            assert_eq!(
                read_so_mark(v4_remote.as_raw_fd()),
                VELA_LINUX_BYPASS_FWMARK
            );
            assert_eq!(
                read_so_mark(v6_remote.as_raw_fd()),
                VELA_LINUX_BYPASS_FWMARK
            );
        }
        assert_eq!(read_so_mark(loopback.as_raw_fd()), 0);

        set_linux_bypass_fwmark(None);
        assert_eq!(linux_bypass_fwmark(), None);
    }
}
