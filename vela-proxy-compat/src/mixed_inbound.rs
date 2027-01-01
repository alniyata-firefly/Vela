//! Single-port mixed HTTP proxy (`CONNECT` + plain HTTP forwarding) and SOCKS5 (`CONNECT` +
//! `UDP ASSOCIATE`) inbound listener for Vela local proxy & LAN sharing.
//!
//! Strictly gated inside `vela-proxy-compat` (`proxy-compat` feature), bound only to the local
//! proxy plane's `PolicyRouter` + `DnsRouter` + `ExternalOutboundDialer`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use async_trait::async_trait;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use vela_routing::{
    ConnectionGuard, ConnectionMeta, DnsRouter, LocalInboundConfig, OutboundKind, PolicyDecision,
    PolicyRouter,
};

use crate::outbound::{ExternalOutboundDialer, TargetAddr};
use crate::transport::BoxedTransport;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Optional dialer bridging L4 mixed inbound (`7890` / `setHttpProxy` / LAN sharing) directly
/// into an active Mesh network plane (critical on Android where the app process bypasses `tun0`).
#[async_trait]
pub trait MeshStreamDialer: Send + Sync + 'static {
    async fn dial_mesh(
        &self,
        target: &TargetAddr,
        resolved_ip: Option<IpAddr>,
    ) -> anyhow::Result<BoxedTransport>;

    /// Optional Native v2 Inline-L4 stream dialer (`L4_OPEN` over shared-slot REALITY+kTLS
    /// tunnel, avoiding TCP-over-TCP for `7890` mixed inbound and mobile `smoltcp` clients).
    async fn dial_native(
        &self,
        endpoint_id: &str,
        target: &TargetAddr,
    ) -> anyhow::Result<BoxedTransport> {
        let _ = (endpoint_id, target);
        bail!("native L4 stream dialer not configured")
    }
}

pub struct MixedInboundServer {
    shutdown_tx: watch::Sender<bool>,
    bound_addrs: Vec<SocketAddr>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MixedInboundServer {
    pub async fn start(
        cfg: LocalInboundConfig,
        router: Arc<PolicyRouter>,
        dns: Arc<DnsRouter>,
    ) -> anyhow::Result<Self> {
        Self::start_with_mesh_dialer(cfg, router, dns, None).await
    }

    pub async fn start_with_mesh_dialer(
        cfg: LocalInboundConfig,
        router: Arc<PolicyRouter>,
        dns: Arc<DnsRouter>,
        mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
    ) -> anyhow::Result<Self> {
        let port = cfg.mixed_port;
        let listeners = bind_listeners(cfg.allow_lan, port).await?;
        let bound_addrs: Vec<SocketAddr> = listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .collect();
        let listen_ports: Arc<Vec<u16>> = Arc::new(bound_addrs.iter().map(|a| a.port()).collect());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = Arc::new(cfg);

        let mut tasks = Vec::with_capacity(listeners.len());
        for listener in listeners {
            let mut rx = shutdown_rx.clone();
            let cfg_c = Arc::clone(&cfg);
            let router_c = Arc::clone(&router);
            let dns_c = Arc::clone(&dns);
            let ports_c = Arc::clone(&listen_ports);
            let mesh_c = mesh_dialer.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, peer_addr)) => {
                                    let _ = stream.set_nodelay(true);
                                    let cfg_h = Arc::clone(&cfg_c);
                                    let router_h = Arc::clone(&router_c);
                                    let dns_h = Arc::clone(&dns_c);
                                    let ports_h = Arc::clone(&ports_c);
                                    let mesh_h = mesh_c.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) = handle_client(
                                            stream,
                                            normalize_peer_addr(peer_addr),
                                            cfg_h,
                                            router_h,
                                            dns_h,
                                            ports_h,
                                            mesh_h,
                                        )
                                        .await
                                        {
                                            tracing::debug!(%peer_addr, ?err, "mixed inbound client closed");
                                        }
                                    });
                                }
                                Err(err) => {
                                    tracing::warn!(?err, "mixed inbound accept error");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            }));
        }

        tracing::info!(
            ?bound_addrs,
            allow_lan = cfg.allow_lan,
            "started mixed HTTP/SOCKS5 inbound"
        );
        Ok(Self {
            shutdown_tx,
            bound_addrs,
            tasks,
        })
    }

    pub fn bound_addrs(&self) -> &[SocketAddr] {
        &self.bound_addrs
    }

    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Drop for MixedInboundServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn bind_listeners(allow_lan: bool, port: u16) -> anyhow::Result<Vec<TcpListener>> {
    let mut out = Vec::new();
    if allow_lan {
        // Bind IPv6 wildcard first: on Linux/Android with default bindv6only=0 this accepts
        // both IPv6 and IPv4-mapped LAN clients on a single dual-stack socket; if bindv6only=1
        // is enabled, binding 0.0.0.0:port afterwards also succeeds.
        match TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)).await {
            Ok(v6) => {
                let actual_port = v6.local_addr().map(|a| a.port()).unwrap_or(port);
                out.push(v6);
                if let Ok(v4) = TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    actual_port,
                ))
                .await
                {
                    out.push(v4);
                }
            }
            Err(_) => {
                let v4 =
                    TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
                        .await
                        .with_context(|| {
                            format!("failed to bind LAN mixed inbound on 0.0.0.0:{port}")
                        })?;
                out.push(v4);
            }
        }
    } else {
        let v4 = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .await
            .with_context(|| {
                format!("failed to bind loopback mixed inbound on 127.0.0.1:{port}")
            })?;
        let actual_port = v4.local_addr().map(|a| a.port()).unwrap_or(port);
        out.push(v4);
        if let Ok(v6) = TcpListener::bind(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            actual_port,
        ))
        .await
        {
            out.push(v6);
        }
    }
    Ok(out)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn normalize_peer_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(addr.ip()), addr.port())
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    let norm = normalize_ip(ip);
    norm.is_loopback() || norm.is_unspecified()
}

fn is_loopback_target(target: &TargetAddr) -> bool {
    match target {
        TargetAddr::Ip(ip, _) => is_loopback_ip(*ip),
        TargetAddr::Domain(host, _) => {
            let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
            h == "localhost" || h.ends_with(".localhost")
        }
    }
}

fn is_ip_forbidden(
    peer: SocketAddr,
    ip: IpAddr,
    port: u16,
    listen_ports: &[u16],
    local_ip: Option<IpAddr>,
) -> bool {
    let norm = normalize_ip(ip);
    let loopback = is_loopback_ip(norm);
    // Always prevent dialing our own listener port on loopback or on our own bound interface IP (self-loop).
    if listen_ports.contains(&port)
        && (loopback || local_ip.is_some_and(|lip| normalize_ip(lip) == norm))
    {
        return true;
    }
    // Prevent remote LAN clients from accessing device-local loopback services (SSRF guard).
    if !peer.ip().is_loopback() && loopback {
        return true;
    }
    false
}

fn is_target_forbidden(
    peer: SocketAddr,
    target: &TargetAddr,
    listen_ports: &[u16],
    local_ip: Option<IpAddr>,
) -> bool {
    match target {
        TargetAddr::Ip(ip, port) => is_ip_forbidden(peer, *ip, *port, listen_ports, local_ip),
        TargetAddr::Domain(_, port) => {
            let loopback_target = is_loopback_target(target);
            if loopback_target && listen_ports.contains(port) {
                return true;
            }
            if !peer.ip().is_loopback() && loopback_target {
                return true;
            }
            false
        }
    }
}

async fn resolve_direct_addrs(target: &TargetAddr) -> anyhow::Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(ip, port) => Ok(vec![SocketAddr::new(normalize_ip(*ip), *port)]),
        TargetAddr::Domain(host, port) => {
            let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(normalize_ip(ip), *port)]);
            }
            let mut addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((trimmed, *port)),
            )
            .await
            .with_context(|| format!("DNS lookup for {host}:{port} timed out"))?
            .with_context(|| format!("DNS lookup for {host}:{port} failed"))?
            .map(|a| SocketAddr::new(normalize_ip(a.ip()), a.port()))
            .collect();
            if addrs.is_empty() {
                bail!("DNS lookup for {host}:{port} returned no addresses");
            }
            addrs.sort_by_key(|a| a.is_ipv6());
            Ok(addrs)
        }
    }
}

fn validate_resolved_addrs(
    peer: SocketAddr,
    addrs: &[SocketAddr],
    listen_ports: &[u16],
    local_ip: Option<IpAddr>,
) -> bool {
    !addrs
        .iter()
        .any(|a| is_ip_forbidden(peer, a.ip(), a.port(), listen_ports, local_ip))
}

fn auth_required(cfg: &LocalInboundConfig) -> bool {
    !cfg.auth_username.is_empty() || !cfg.auth_password.is_empty()
}

async fn handle_client(
    stream: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<LocalInboundConfig>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    listen_ports: Arc<Vec<u16>>,
    mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        crate::transport::apply_outbound_bypass_mark(stream.as_raw_fd(), Some(peer_addr.ip()));
    }
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .context("mixed inbound peek timed out")??;
    if first[0] == 0x05 {
        handle_socks5(
            stream,
            peer_addr,
            cfg,
            router,
            dns,
            listen_ports,
            mesh_dialer,
        )
        .await
    } else {
        handle_http(
            stream,
            peer_addr,
            cfg,
            router,
            dns,
            listen_ports,
            mesh_dialer,
        )
        .await
    }
}

enum ResolvedDial {
    Reject,
    Stream(BoxedTransport, ConnectionGuard),
}

fn evaluate_route(
    peer_addr: SocketAddr,
    target: &TargetAddr,
    inbound_user: Option<&str>,
    router: &PolicyRouter,
) -> (Option<IpAddr>, PolicyDecision) {
    let (dst_ip, domain) = match target {
        TargetAddr::Ip(ip, _) => (Some(normalize_ip(*ip)), None),
        TargetAddr::Domain(d, _) => (None, Some(d.clone())),
    };
    let meta = ConnectionMeta {
        proto: 6,
        src_ip: Some(peer_addr.ip()),
        dst_ip,
        src_port: peer_addr.port(),
        dst_port: target.port(),
        domain,
        inbound: Some("mixed".to_owned()),
        inbound_user: inbound_user.map(ToOwned::to_owned),
        ..Default::default()
    };
    (dst_ip, router.route(&meta, None))
}

#[allow(clippy::too_many_arguments)]
async fn dial_with_decision(
    protocol: &str,
    peer_addr: SocketAddr,
    target: &TargetAddr,
    dst_ip: Option<IpAddr>,
    decision: PolicyDecision,
    router: &PolicyRouter,
    dns: &DnsRouter,
    mesh_dialer: Option<&Arc<dyn MeshStreamDialer>>,
    listen_ports: &[u16],
    local_ip: Option<IpAddr>,
    pre_resolved_direct: Option<&[SocketAddr]>,
) -> anyhow::Result<ResolvedDial> {
    let dst_host = target.host_string();
    let dst_ip_str = dst_ip.map(|i| i.to_string()).unwrap_or_default();

    match decision {
        PolicyDecision::Reject { .. } => Ok(ResolvedDial::Reject),
        PolicyDecision::Mesh { matched_rule } => {
            let resolved_ips: Vec<IpAddr> = match target {
                TargetAddr::Ip(ip, _) => vec![normalize_ip(*ip)],
                TargetAddr::Domain(host, _) => {
                    let mut ips = dns.resolve_real_ips(host, false).await;
                    if ips.is_empty() {
                        ips = dns.resolve_real_ips(host, true).await;
                    }
                    ips.into_iter().map(normalize_ip).collect()
                }
            };
            if resolved_ips
                .iter()
                .any(|&ip| is_ip_forbidden(peer_addr, ip, target.port(), listen_ports, local_ip))
            {
                return Ok(ResolvedDial::Reject);
            }
            let resolved_ip = resolved_ips.first().copied();
            let fallback_addrs =
                if mesh_dialer.is_none() && !cfg!(target_os = "android") && resolved_ip.is_none() {
                    let addrs = resolve_direct_addrs(target).await?;
                    if !validate_resolved_addrs(peer_addr, &addrs, listen_ports, local_ip) {
                        return Ok(ResolvedDial::Reject);
                    }
                    Some(addrs)
                } else {
                    None
                };
            let display_ip = resolved_ip
                .or_else(|| {
                    fallback_addrs
                        .as_ref()
                        .and_then(|v| v.first().map(|a| a.ip()))
                })
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| dst_ip_str.clone());
            let guard = router.open_connection(
                protocol,
                peer_addr.to_string(),
                dst_host,
                display_ip,
                target.port(),
                matched_rule,
                "MESH",
                OutboundKind::Mesh,
            );
            let outbound = if let Some(dialer) = mesh_dialer {
                dialer.dial_mesh(target, resolved_ip).await?
            } else if cfg!(target_os = "android") {
                bail!("mesh stream dialer not configured for Android mixed inbound");
            } else if let Some(ip) = resolved_ip {
                ExternalOutboundDialer::dial_direct(&TargetAddr::Ip(ip, target.port())).await?
            } else if let Some(addrs) = fallback_addrs {
                ExternalOutboundDialer::dial_direct_resolved(&addrs).await?
            } else {
                ExternalOutboundDialer::dial_direct(target).await?
            };
            Ok(ResolvedDial::Stream(outbound, guard))
        }
        PolicyDecision::Direct { matched_rule } => {
            let owned_addrs;
            let dial_addrs: Option<&[SocketAddr]> = if let Some(addrs) = pre_resolved_direct {
                Some(addrs)
            } else if matches!(target, TargetAddr::Domain(..)) {
                owned_addrs = resolve_direct_addrs(target).await?;
                if !validate_resolved_addrs(peer_addr, &owned_addrs, listen_ports, local_ip) {
                    return Ok(ResolvedDial::Reject);
                }
                Some(&owned_addrs)
            } else {
                None
            };
            let display_ip = dial_addrs
                .and_then(|a| a.first().map(|s| s.ip().to_string()))
                .unwrap_or(dst_ip_str);
            let guard = router.open_connection(
                protocol,
                peer_addr.to_string(),
                dst_host,
                display_ip,
                target.port(),
                matched_rule,
                "DIRECT",
                OutboundKind::Direct,
            );
            let outbound = if let Some(addrs) = dial_addrs {
                ExternalOutboundDialer::dial_direct_resolved(addrs).await?
            } else {
                ExternalOutboundDialer::dial_direct(target).await?
            };
            Ok(ResolvedDial::Stream(outbound, guard))
        }
        PolicyDecision::Endpoint {
            endpoint,
            matched_rule,
            ..
        } => {
            if endpoint.kind == OutboundKind::VelaNative {
                if let Some(dialer) = mesh_dialer {
                    let guard = router.open_connection(
                        protocol,
                        peer_addr.to_string(),
                        dst_host,
                        dst_ip_str,
                        target.port(),
                        matched_rule,
                        endpoint.id.clone(),
                        OutboundKind::VelaNative,
                    );
                    let started = Instant::now();
                    match dialer.dial_native(&endpoint.id, target).await {
                        Ok(outbound) => {
                            let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                            router.record_passive_outcome(&endpoint.id, Some(rtt_ms), true);
                            return Ok(ResolvedDial::Stream(outbound, guard));
                        }
                        Err(err) => {
                            router.record_passive_outcome(&endpoint.id, None, false);
                            return Err(err);
                        }
                    }
                }
            }
            if let Some(ext) = &endpoint.external {
                let guard = router.open_connection(
                    protocol,
                    peer_addr.to_string(),
                    dst_host,
                    dst_ip_str,
                    target.port(),
                    matched_rule,
                    endpoint.id.clone(),
                    OutboundKind::External,
                );
                let started = Instant::now();
                match ExternalOutboundDialer::dial_tcp(ext, target).await {
                    Ok(outbound) => {
                        let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        router.record_passive_outcome(&endpoint.id, Some(rtt_ms), true);
                        Ok(ResolvedDial::Stream(outbound, guard))
                    }
                    Err(err) => {
                        router.record_passive_outcome(&endpoint.id, None, false);
                        Err(err)
                    }
                }
            } else {
                // Local mixed inbound is scoped to the local proxy plane (External/Direct/Reject/Mesh).
                let owned_addrs;
                let dial_addrs: Option<&[SocketAddr]> = if let Some(addrs) = pre_resolved_direct {
                    Some(addrs)
                } else if matches!(target, TargetAddr::Domain(..)) {
                    owned_addrs = resolve_direct_addrs(target).await?;
                    if !validate_resolved_addrs(peer_addr, &owned_addrs, listen_ports, local_ip) {
                        return Ok(ResolvedDial::Reject);
                    }
                    Some(&owned_addrs)
                } else {
                    None
                };
                let display_ip = dial_addrs
                    .and_then(|a| a.first().map(|s| s.ip().to_string()))
                    .unwrap_or(dst_ip_str);
                let guard = router.open_connection(
                    protocol,
                    peer_addr.to_string(),
                    dst_host,
                    display_ip,
                    target.port(),
                    matched_rule,
                    "DIRECT",
                    OutboundKind::Direct,
                );
                let outbound = if let Some(addrs) = dial_addrs {
                    ExternalOutboundDialer::dial_direct_resolved(addrs).await?
                } else {
                    ExternalOutboundDialer::dial_direct(target).await?
                };
                Ok(ResolvedDial::Stream(outbound, guard))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn route_and_dial(
    protocol: &str,
    peer_addr: SocketAddr,
    target: &TargetAddr,
    inbound_user: Option<&str>,
    router: &PolicyRouter,
    dns: &DnsRouter,
    mesh_dialer: Option<&Arc<dyn MeshStreamDialer>>,
    listen_ports: &[u16],
    local_ip: Option<IpAddr>,
) -> anyhow::Result<ResolvedDial> {
    let (dst_ip, decision) = evaluate_route(peer_addr, target, inbound_user, router);
    dial_with_decision(
        protocol,
        peer_addr,
        target,
        dst_ip,
        decision,
        router,
        dns,
        mesh_dialer,
        listen_ports,
        local_ip,
        None,
    )
    .await
}

async fn relay_counted<A, B>(client: A, upstream: B, guard: ConnectionGuard) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_r, mut c_w) = tokio::io::split(client);
    let (mut u_r, mut u_w) = tokio::io::split(upstream);
    let guard_ref = &guard;

    let c2u = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = c_r.read(&mut buf).await?;
            if n == 0 {
                let _ = u_w.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            u_w.write_all(&buf[..n]).await?;
            guard_ref.add_tx(n as u64);
        }
    };
    let u2c = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = u_r.read(&mut buf).await?;
            if n == 0 {
                let _ = c_w.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            c_w.write_all(&buf[..n]).await?;
            guard_ref.add_rx(n as u64);
        }
    };

    let _ = tokio::try_join!(c2u, u2c);
    Ok(())
}

// ============================================================================
// SOCKS5 (RFC 1928 + RFC 1929 Username/Password Auth + UDP ASSOCIATE)
// ============================================================================

async fn handle_socks5(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<LocalInboundConfig>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    listen_ports: Arc<Vec<u16>>,
    mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
) -> anyhow::Result<()> {
    let need_auth = auth_required(&cfg);
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid socks5 version");
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        stream.read_exact(&mut methods).await?;

        if need_auth {
            if !methods.contains(&0x02) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                bail!("socks5 client does not support username/password auth");
            }
            stream.write_all(&[0x05, 0x02]).await?;
            let mut ver_ulen = [0u8; 2];
            stream.read_exact(&mut ver_ulen).await?;
            if ver_ulen[0] != 0x01 {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                bail!("invalid socks5 auth subnegotiation version");
            }
            let mut ubuf = vec![0u8; ver_ulen[1] as usize];
            stream.read_exact(&mut ubuf).await?;
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await?;
            let mut pbuf = vec![0u8; plen[0] as usize];
            stream.read_exact(&mut pbuf).await?;
            let user_ok = ubuf == cfg.auth_username.as_bytes();
            let pass_ok = pbuf == cfg.auth_password.as_bytes();
            if !user_ok || !pass_ok {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                bail!("socks5 authentication failed");
            }
            stream.write_all(&[0x01, 0x00]).await?;
        } else {
            if !methods.contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                bail!("socks5 client missing no-auth method");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("socks5 handshake timed out")??;
    let inbound_user = need_auth.then(|| cfg.auth_username.clone());

    // Parse SOCKS5 request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let (cmd, target) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await?;
        if req[0] != 0x05 {
            bail!("invalid socks5 request version");
        }
        let target = read_socks5_addr(&mut stream, req[3]).await?;
        Ok::<(u8, TargetAddr), anyhow::Error>((req[1], target))
    })
    .await
    .context("socks5 request read timed out")??;

    let local_ip = stream.local_addr().ok().map(|a| normalize_ip(a.ip()));
    match cmd {
        0x01 => {
            if is_target_forbidden(peer_addr, &target, &listen_ports, local_ip) {
                send_socks5_reply(
                    &mut stream,
                    0x02,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await?;
                return Ok(());
            }
            let (dst_ip, decision) =
                evaluate_route(peer_addr, &target, inbound_user.as_deref(), &router);
            let will_dial_direct = matches!(decision, PolicyDecision::Direct { .. })
                || matches!(&decision, PolicyDecision::Endpoint { endpoint, .. } if endpoint.external.is_none() && !(endpoint.kind == OutboundKind::VelaNative && mesh_dialer.is_some()));
            match decision {
                PolicyDecision::Reject { .. } => {
                    send_socks5_reply(
                        &mut stream,
                        0x02,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await?;
                }
                PolicyDecision::Mesh { .. } => {
                    match dial_with_decision(
                        "socks5",
                        peer_addr,
                        &target,
                        dst_ip,
                        decision,
                        &router,
                        &dns,
                        mesh_dialer.as_ref(),
                        &listen_ports,
                        local_ip,
                        None,
                    )
                    .await
                    {
                        Ok(ResolvedDial::Stream(upstream, guard)) => {
                            let bnd =
                                stream
                                    .local_addr()
                                    .map(normalize_peer_addr)
                                    .unwrap_or_else(|_| {
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                    });
                            send_socks5_reply(&mut stream, 0x00, bnd).await?;
                            let _ = relay_counted(stream, upstream, guard).await;
                        }
                        Ok(ResolvedDial::Reject) => {
                            send_socks5_reply(
                                &mut stream,
                                0x02,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            )
                            .await?;
                        }
                        Err(err) => {
                            let _ = send_socks5_reply(
                                &mut stream,
                                0x05,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            )
                            .await;
                            return Err(err);
                        }
                    }
                }
                PolicyDecision::Direct { .. } | PolicyDecision::Endpoint { .. } => {
                    let pre_resolved = if will_dial_direct
                        && matches!(target, TargetAddr::Domain(..))
                    {
                        let addrs = match resolve_direct_addrs(&target).await {
                            Ok(addrs) => addrs,
                            Err(err) => {
                                let _ = send_socks5_reply(
                                    &mut stream,
                                    0x04,
                                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                                )
                                .await;
                                return Err(err);
                            }
                        };
                        if !validate_resolved_addrs(peer_addr, &addrs, &listen_ports, local_ip) {
                            send_socks5_reply(
                                &mut stream,
                                0x02,
                                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            )
                            .await?;
                            return Ok(());
                        }
                        Some(addrs)
                    } else {
                        None
                    };
                    // Pipeline SOCKS5 success reply ahead of remote outbound handshake so the
                    // client's TLS ClientHello overlaps with remote dial and coalesces with
                    // the proxy protocol header into a single initial flight.
                    let bnd = stream
                        .local_addr()
                        .map(normalize_peer_addr)
                        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                    send_socks5_reply(&mut stream, 0x00, bnd).await?;
                    stream.flush().await?;
                    match dial_with_decision(
                        "socks5",
                        peer_addr,
                        &target,
                        dst_ip,
                        decision,
                        &router,
                        &dns,
                        mesh_dialer.as_ref(),
                        &listen_ports,
                        local_ip,
                        pre_resolved.as_deref(),
                    )
                    .await
                    {
                        Ok(ResolvedDial::Stream(upstream, guard)) => {
                            let _ = relay_counted(stream, upstream, guard).await;
                        }
                        Ok(ResolvedDial::Reject) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            Ok(())
        }
        0x03 => {
            handle_socks5_udp_associate(stream, peer_addr, inbound_user, router, dns, listen_ports)
                .await
        }
        _ => {
            send_socks5_reply(
                &mut stream,
                0x07,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await?;
            Ok(())
        }
    }
}

async fn handle_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer_addr: SocketAddr,
    inbound_user: Option<String>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    listen_ports: Arc<Vec<u16>>,
) -> anyhow::Result<()> {
    let local_ip = tcp_ctrl
        .local_addr()
        .map(|a| normalize_ip(a.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_sock = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        crate::transport::apply_outbound_bypass_mark(client_sock.as_raw_fd(), None);
    }
    let bnd_addr = normalize_peer_addr(client_sock.local_addr()?);
    send_socks5_reply(&mut tcp_ctrl, 0x00, bnd_addr).await?;

    let remote_v4 = UdpSocket::bind("0.0.0.0:0").await?;
    let remote_v6 = UdpSocket::bind("[::]:0").await.ok();
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        crate::transport::apply_outbound_bypass_mark(remote_v4.as_raw_fd(), None);
        if let Some(ref v6) = remote_v6 {
            crate::transport::apply_outbound_bypass_mark(v6.as_raw_fd(), None);
        }
    }

    let mut client_peer: Option<SocketAddr> = None;
    let mut cbuf = vec![0u8; 65535];
    let mut r4buf = vec![0u8; 65535];
    let mut r6buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 16];

    loop {
        let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
        tokio::pin!(idle);
        tokio::select! {
            _ = &mut idle => break,
            ctrl = tcp_ctrl.read(&mut ctrl_buf) => {
                if matches!(ctrl, Ok(0) | Err(_)) {
                    break;
                }
            }
            res = client_sock.recv_from(&mut cbuf) => {
                let Ok((n, from)) = res else { break; };
                if normalize_ip(from.ip()) != peer_addr.ip() {
                    continue;
                }
                client_peer = Some(from);
                if let Some((target, payload)) = decode_socks5_udp_packet(&cbuf[..n]) {
                    if is_target_forbidden(peer_addr, &target, &listen_ports, Some(local_ip)) {
                        continue;
                    }
                    let meta = ConnectionMeta {
                        proto: 17,
                        src_ip: Some(peer_addr.ip()),
                        dst_ip: match &target {
                            TargetAddr::Ip(ip, _) => Some(normalize_ip(*ip)),
                            _ => None,
                        },
                        src_port: from.port(),
                        dst_port: target.port(),
                        domain: match &target { TargetAddr::Domain(d, _) => Some(d.clone()), _ => None },
                        inbound: Some("mixed".to_owned()),
                        inbound_user: inbound_user.clone(),
                        ..Default::default()
                    };
                    let decision = router.route(&meta, None);
                    let is_mesh = match &decision {
                        PolicyDecision::Reject { .. } => continue,
                        PolicyDecision::Endpoint {
                            endpoint,
                            matched_rule,
                            ..
                        } => {
                            tracing::warn!(
                                %peer_addr,
                                target = %target.host_string(),
                                port = target.port(),
                                endpoint_id = %endpoint.id,
                                matched_rule = %matched_rule,
                                "dropping SOCKS5 UDP ASSOCIATE datagram routed to proxy endpoint: UDP proxy outbound relay unavailable"
                            );
                            continue;
                        }
                        PolicyDecision::Mesh { matched_rule } => {
                            if cfg!(target_os = "android") {
                                tracing::warn!(
                                    %peer_addr,
                                    target = %target.host_string(),
                                    port = target.port(),
                                    matched_rule = %matched_rule,
                                    "dropping SOCKS5 UDP ASSOCIATE datagram for MESH target on Android: in-process mesh UDP dialer unavailable"
                                );
                                continue;
                            }
                            true
                        }
                        PolicyDecision::Direct { .. } => false,
                    };
                    let resolved_addrs: Vec<SocketAddr> = match target {
                        TargetAddr::Ip(ip, p) => vec![SocketAddr::new(normalize_ip(ip), p)],
                        TargetAddr::Domain(d, p) => {
                            let mut ips = dns.resolve_real_ips(&d, false).await;
                            if ips.is_empty() {
                                ips = dns.resolve_real_ips(&d, true).await;
                            }
                            if !ips.is_empty() {
                                ips.into_iter()
                                    .map(|ip| SocketAddr::new(normalize_ip(ip), p))
                                    .collect()
                            } else if !is_mesh {
                                tokio::net::lookup_host((d.as_str(), p))
                                    .await
                                    .ok()
                                    .map(|it| {
                                        it.map(|a| SocketAddr::new(normalize_ip(a.ip()), a.port()))
                                            .collect()
                                    })
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            }
                        }
                    };
                    if resolved_addrs.is_empty()
                        || !validate_resolved_addrs(
                            peer_addr,
                            &resolved_addrs,
                            &listen_ports,
                            Some(local_ip),
                        )
                    {
                        continue;
                    }
                    let dst = resolved_addrs[0];
                    match dst {
                        SocketAddr::V4(_) => {
                            let _ = remote_v4.send_to(payload, dst).await;
                        }
                        SocketAddr::V6(_) => {
                            if let Some(r6) = &remote_v6 {
                                let _ = r6.send_to(payload, dst).await;
                            }
                        }
                    }
                }
            }
            res = remote_v4.recv_from(&mut r4buf) => {
                if let (Ok((n, from)), Some(cli)) = (res, client_peer) {
                    let pkt = encode_socks5_udp_packet(from, &r4buf[..n]);
                    let _ = client_sock.send_to(&pkt, cli).await;
                }
            }
            res = async {
                match &remote_v6 {
                    Some(r6) => r6.recv_from(&mut r6buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let (Ok((n, from)), Some(cli)) = (res, client_peer) {
                    let pkt = encode_socks5_udp_packet(from, &r6buf[..n]);
                    let _ = client_sock.send_to(&pkt, cli).await;
                }
            }
        }
    }
    Ok(())
}

async fn read_socks5_addr<R: AsyncRead + Unpin>(r: &mut R, atyp: u8) -> anyhow::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip).await?;
            r.read_exact(&mut port).await?;
            Ok(TargetAddr::Ip(
                IpAddr::V4(Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            let mut port = [0u8; 2];
            r.read_exact(&mut host).await?;
            r.read_exact(&mut port).await?;
            let domain = String::from_utf8(host).context("invalid utf-8 domain in socks5")?;
            Ok(TargetAddr::Domain(domain, u16::from_be_bytes(port)))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            r.read_exact(&mut ip).await?;
            r.read_exact(&mut port).await?;
            Ok(TargetAddr::Ip(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        other => bail!("unsupported socks5 atyp {other}"),
    }
}

async fn send_socks5_reply<W: AsyncWrite + Unpin>(
    w: &mut W,
    rep: u8,
    bnd: SocketAddr,
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[0x05, rep, 0x00]);
    match bnd {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    w.write_all(&out).await?;
    w.flush().await
}

fn decode_socks5_udp_packet(pkt: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if pkt.len() < 7 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    match pkt[3] {
        0x01 if pkt.len() >= 10 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((TargetAddr::Ip(IpAddr::V4(ip), port), &pkt[10..]))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&pkt[5..5 + dlen]).ok()?.to_owned();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Some((TargetAddr::Domain(domain, port), &pkt[7 + dlen..]))
        }
        0x04 if pkt.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((
                TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets)), port),
                &pkt[22..],
            ))
        }
        _ => None,
    }
}

fn encode_socks5_udp_packet(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match normalize_peer_addr(from) {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

// ============================================================================
// HTTP Proxy (`CONNECT` HTTPS tunnel + plain HTTP proxy forwarding)
// ============================================================================

async fn handle_http(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<LocalInboundConfig>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    listen_ports: Arc<Vec<u16>>,
    mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
) -> anyhow::Result<()> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, anyhow::Error>(pos);
            }
            if raw.len() >= MAX_HTTP_HEADER_BYTES {
                bail!("HTTP proxy header too large");
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                bail!("EOF before HTTP proxy header completed");
            }
            raw.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .context("HTTP proxy header read timed out")??;

    let head = std::str::from_utf8(&raw[..header_end]).context("HTTP proxy header not UTF-8")?;
    let leftover = &raw[header_end + 4..];

    let mut lines = head.split("\r\n");
    let req_line = lines.next().context("missing HTTP request line")?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().context("missing HTTP method")?;
    let uri = req_parts.next().context("missing HTTP request target")?;
    let version = req_parts.next().unwrap_or("HTTP/1.1");
    let header_lines: Vec<&str> = lines.collect();

    let need_auth = auth_required(&cfg);
    if need_auth && !verify_http_basic_auth(&header_lines, &cfg) {
        stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"Vela\"\r\n\
                  Content-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    }
    let inbound_user = need_auth.then(|| cfg.auth_username.clone());

    let local_ip = stream.local_addr().ok().map(|a| normalize_ip(a.ip()));

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port(uri, 443)?;
        if is_target_forbidden(peer_addr, &target, &listen_ports, local_ip) {
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
        let (dst_ip, decision) =
            evaluate_route(peer_addr, &target, inbound_user.as_deref(), &router);
        let will_dial_direct = matches!(decision, PolicyDecision::Direct { .. })
            || matches!(&decision, PolicyDecision::Endpoint { endpoint, .. } if endpoint.external.is_none() && !(endpoint.kind == OutboundKind::VelaNative && mesh_dialer.is_some()));
        match decision {
            PolicyDecision::Reject { .. } => {
                stream
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
            }
            PolicyDecision::Mesh { .. } => {
                match dial_with_decision(
                    "http-connect",
                    peer_addr,
                    &target,
                    dst_ip,
                    decision,
                    &router,
                    &dns,
                    mesh_dialer.as_ref(),
                    &listen_ports,
                    local_ip,
                    None,
                )
                .await
                {
                    Ok(ResolvedDial::Reject) => {
                        stream
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await?;
                    }
                    Ok(ResolvedDial::Stream(mut upstream, guard)) => {
                        stream
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await?;
                        stream.flush().await?;
                        if !leftover.is_empty() {
                            upstream.write_all(leftover).await?;
                            guard.add_tx(leftover.len() as u64);
                        }
                        let _ = relay_counted(stream, upstream, guard).await;
                    }
                    Err(err) => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return Err(err);
                    }
                }
            }
            PolicyDecision::Direct { .. } | PolicyDecision::Endpoint { .. } => {
                let pre_resolved = if will_dial_direct && matches!(target, TargetAddr::Domain(..)) {
                    let addrs = match resolve_direct_addrs(&target).await {
                        Ok(addrs) => addrs,
                        Err(err) => {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return Err(err);
                        }
                    };
                    if !validate_resolved_addrs(peer_addr, &addrs, &listen_ports, local_ip) {
                        stream
                            .write_all(
                                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await?;
                        return Ok(());
                    }
                    Some(addrs)
                } else {
                    None
                };
                // Pipeline `200 Connection Established` ahead of remote outbound dial so the
                // client generates & buffers its TLS ClientHello while the proxy TCP/TLS
                // handshake runs in parallel (matches Clash Meta / sing-box / TUN smoltcp).
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                stream.flush().await?;
                match dial_with_decision(
                    "http-connect",
                    peer_addr,
                    &target,
                    dst_ip,
                    decision,
                    &router,
                    &dns,
                    mesh_dialer.as_ref(),
                    &listen_ports,
                    local_ip,
                    pre_resolved.as_deref(),
                )
                .await
                {
                    Ok(ResolvedDial::Stream(mut upstream, guard)) => {
                        if !leftover.is_empty() {
                            upstream.write_all(leftover).await?;
                            guard.add_tx(leftover.len() as u64);
                        }
                        let _ = relay_counted(stream, upstream, guard).await;
                    }
                    Ok(ResolvedDial::Reject) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        return Ok(());
    }

    // Plain HTTP proxy request (`GET http://host[:port]/path HTTP/1.1`)
    let (target, origin_path, host_header_fallback) =
        if uri.starts_with("http://") || uri.starts_with("https://") {
            let parsed = url::Url::parse(uri).context("invalid absolute HTTP proxy URI")?;
            let host = parsed.host_str().context("HTTP proxy URI missing host")?;
            let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
            let port = parsed.port().unwrap_or(default_port);
            let mut path = parsed.path().to_owned();
            if path.is_empty() {
                path.push('/');
            }
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            let host_hdr = if port == default_port {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            };
            (parse_target_from_host(host, port), path, host_hdr)
        } else {
            let host_val = header_lines
                .iter()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
                })
                .context("HTTP proxy request missing Host header")?;
            (
                parse_host_port(host_val, 80)?,
                uri.to_owned(),
                host_val.to_owned(),
            )
        };

    if is_target_forbidden(peer_addr, &target, &listen_ports, local_ip) {
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }

    match route_and_dial(
        "http",
        peer_addr,
        &target,
        inbound_user.as_deref(),
        &router,
        &dns,
        mesh_dialer.as_ref(),
        &listen_ports,
        local_ip,
    )
    .await
    {
        Ok(ResolvedDial::Reject) => {
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
        }
        Ok(ResolvedDial::Stream(mut upstream, guard)) => {
            let mut forwarded = format!("{method} {origin_path} {version}\r\n");
            let mut saw_host = false;
            let mut req_has_te = false;
            let mut req_content_len: Option<u64> = None;
            let mut req_is_upgrade = false;
            for line in &header_lines {
                if let Some((k, v)) = line.split_once(':') {
                    let k_trim = k.trim();
                    if k_trim.eq_ignore_ascii_case("upgrade") && !v.trim().is_empty() {
                        req_is_upgrade = true;
                    }
                }
            }
            for line in header_lines {
                if let Some((k, v)) = line.split_once(':') {
                    let k_trim = k.trim();
                    if k_trim.eq_ignore_ascii_case("proxy-authorization")
                        || k_trim.eq_ignore_ascii_case("proxy-connection")
                        || k_trim.eq_ignore_ascii_case("keep-alive")
                        || (!req_is_upgrade && k_trim.eq_ignore_ascii_case("connection"))
                    {
                        continue;
                    }
                    if k_trim.eq_ignore_ascii_case("host") {
                        saw_host = true;
                    } else if k_trim.eq_ignore_ascii_case("transfer-encoding") {
                        req_has_te = true;
                    } else if k_trim.eq_ignore_ascii_case("content-length") {
                        req_content_len = v.trim().parse::<u64>().ok();
                    }
                }
                forwarded.push_str(line);
                forwarded.push_str("\r\n");
            }
            if !saw_host {
                forwarded.push_str(&format!("Host: {host_header_fallback}\r\n"));
            }
            if req_is_upgrade {
                forwarded.push_str("\r\n");
            } else {
                forwarded.push_str("Connection: close\r\n\r\n");
            }
            upstream.write_all(forwarded.as_bytes()).await?;
            guard.add_tx(forwarded.len() as u64);
            upstream.flush().await?;

            if req_is_upgrade {
                if !leftover.is_empty() {
                    upstream.write_all(leftover).await?;
                    guard.add_tx(leftover.len() as u64);
                }
                let _ = relay_counted(stream, upstream, guard).await;
                return Ok(());
            }

            let body_mode = if req_has_te {
                HttpReqBodyMode::Chunked
            } else if let Some(n) = req_content_len.filter(|&n| n > 0) {
                HttpReqBodyMode::ContentLength(n)
            } else {
                HttpReqBodyMode::None
            };
            let _ = relay_http_single_exchange(
                stream,
                upstream,
                method.eq_ignore_ascii_case("HEAD"),
                body_mode,
                leftover,
                guard,
            )
            .await;
        }
        Err(err) => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(err);
        }
    }
    Ok(())
}

enum HttpReqBodyMode {
    None,
    ContentLength(u64),
    Chunked,
}

/// Relay exactly ONE plain-HTTP proxy request/response exchange and enforce `Connection: close`
/// on both upstream and client so keep-alive / pipelined requests never reuse the first route.
async fn relay_http_single_exchange<A, B>(
    client: A,
    upstream: B,
    is_head: bool,
    req_body: HttpReqBodyMode,
    req_leftover: &[u8],
    guard: ConnectionGuard,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_r, mut c_w) = tokio::io::split(client);
    let (mut u_r, mut u_w) = tokio::io::split(upstream);
    let guard_ref = &guard;

    let c2u = async {
        match req_body {
            HttpReqBodyMode::None => {
                // Do not forward any pipelined bytes past a bodyless request, AND do not call
                // `u_w.shutdown()` before the response arrives: strict Nginx / CDN edges
                // (`proxy_ignore_client_abort off`) treat an early client TCP FIN as HTTP 499
                // client abort and drop the response with 0 bytes.
                Ok::<(), std::io::Error>(())
            }
            HttpReqBodyMode::ContentLength(mut remaining) => {
                if !req_leftover.is_empty() && remaining > 0 {
                    let take = (req_leftover.len() as u64).min(remaining) as usize;
                    u_w.write_all(&req_leftover[..take]).await?;
                    guard_ref.add_tx(take as u64);
                    remaining -= take as u64;
                }
                let mut buf = vec![0u8; 32 * 1024];
                while remaining > 0 {
                    let want = (buf.len() as u64).min(remaining) as usize;
                    let n = c_r.read(&mut buf[..want]).await?;
                    if n == 0 {
                        break;
                    }
                    u_w.write_all(&buf[..n]).await?;
                    guard_ref.add_tx(n as u64);
                    remaining -= n as u64;
                }
                u_w.flush().await?;
                Ok(())
            }
            HttpReqBodyMode::Chunked => {
                if !req_leftover.is_empty() {
                    u_w.write_all(req_leftover).await?;
                    guard_ref.add_tx(req_leftover.len() as u64);
                }
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    let n = c_r.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    u_w.write_all(&buf[..n]).await?;
                    guard_ref.add_tx(n as u64);
                }
            }
        }
    };

    let u2c = async {
        let mut resp_buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 4096];
        let (status, resp_has_te, resp_content_len, body_prefix) = loop {
            let header_end = loop {
                if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                if resp_buf.len() >= MAX_HTTP_HEADER_BYTES {
                    break None;
                }
                let n = u_r.read(&mut chunk).await?;
                if n == 0 {
                    break None;
                }
                resp_buf.extend_from_slice(&chunk[..n]);
            };

            let Some(end) = header_end else {
                if !resp_buf.is_empty() {
                    c_w.write_all(&resp_buf).await?;
                    guard_ref.add_rx(resp_buf.len() as u64);
                }
                let _ = c_w.shutdown().await;
                return Ok::<(), std::io::Error>(());
            };

            let head_raw = resp_buf[..end].to_vec();
            let trailing = resp_buf.split_off(end + 4);
            let head_str = String::from_utf8_lossy(&head_raw);
            let mut lines = head_str.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let status_code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);

            // Forward 1xx interim responses (e.g. 100 Continue) verbatim and read next header.
            if (100..200).contains(&status_code) && status_code != 101 {
                c_w.write_all(&head_raw).await?;
                c_w.write_all(b"\r\n\r\n").await?;
                guard_ref.add_rx((head_raw.len() + 4) as u64);
                c_w.flush().await?;
                resp_buf = trailing;
                continue;
            }

            let mut rewritten = String::with_capacity(head_raw.len() + 32);
            rewritten.push_str(status_line);
            rewritten.push_str("\r\n");
            let mut has_te = false;
            let mut content_len: Option<u64> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let kt = k.trim();
                    if kt.eq_ignore_ascii_case("connection")
                        || kt.eq_ignore_ascii_case("keep-alive")
                        || kt.eq_ignore_ascii_case("proxy-connection")
                    {
                        continue;
                    }
                    if kt.eq_ignore_ascii_case("transfer-encoding") {
                        has_te = true;
                    } else if kt.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse::<u64>().ok();
                    }
                }
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
            rewritten.push_str("Connection: close\r\n\r\n");
            c_w.write_all(rewritten.as_bytes()).await?;
            guard_ref.add_rx(rewritten.len() as u64);
            break (status_code, has_te, content_len, trailing);
        };

        let no_body = is_head || (100..200).contains(&status) || status == 204 || status == 304;
        if !no_body {
            if !resp_has_te {
                if let Some(mut rem) = resp_content_len {
                    if !body_prefix.is_empty() && rem > 0 {
                        let take = (body_prefix.len() as u64).min(rem) as usize;
                        c_w.write_all(&body_prefix[..take]).await?;
                        guard_ref.add_rx(take as u64);
                        rem -= take as u64;
                    }
                    let mut buf = vec![0u8; 32 * 1024];
                    while rem > 0 {
                        let want = (buf.len() as u64).min(rem) as usize;
                        let n = u_r.read(&mut buf[..want]).await?;
                        if n == 0 {
                            break;
                        }
                        c_w.write_all(&buf[..n]).await?;
                        guard_ref.add_rx(n as u64);
                        rem -= n as u64;
                    }
                } else {
                    if !body_prefix.is_empty() {
                        c_w.write_all(&body_prefix).await?;
                        guard_ref.add_rx(body_prefix.len() as u64);
                    }
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let n = u_r.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        c_w.write_all(&buf[..n]).await?;
                        guard_ref.add_rx(n as u64);
                    }
                }
            } else {
                if !body_prefix.is_empty() {
                    c_w.write_all(&body_prefix).await?;
                    guard_ref.add_rx(body_prefix.len() as u64);
                }
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    let n = u_r.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    c_w.write_all(&buf[..n]).await?;
                    guard_ref.add_rx(n as u64);
                }
            }
        }
        c_w.flush().await?;
        let _ = c_w.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    tokio::pin!(c2u);
    tokio::pin!(u2c);
    // Finish as soon as the single upstream response completes so an idle keep-alive client
    // never stalls waiting for a second request on this connection.
    tokio::select! {
        res = &mut u2c => res,
        _ = &mut c2u => u2c.await,
    }
}

fn verify_http_basic_auth(headers: &[&str], cfg: &LocalInboundConfig) -> bool {
    let expected = format!("{}:{}", cfg.auth_username, cfg.auth_password);
    for line in headers {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let val = v.trim();
        let Some(b64) = val
            .strip_prefix("Basic ")
            .or_else(|| val.strip_prefix("basic "))
        else {
            continue;
        };
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            if decoded == expected.as_bytes() {
                return true;
            }
        }
    }
    false
}

fn parse_target_from_host(host: &str, port: u16) -> TargetAddr {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        TargetAddr::Ip(ip, port)
    } else {
        TargetAddr::Domain(trimmed.to_owned(), port)
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> anyhow::Result<TargetAddr> {
    let s = authority.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').context("invalid IPv6 authority")?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok(parse_target_from_host(host, port));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return Ok(parse_target_from_host(host, port));
            }
        }
    }
    Ok(parse_target_from_host(s, default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vela_routing::ProxyPolicyBundle;

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn mixed_inbound_handles_http_connect_socks5_and_auth() {
        let echo_addr = spawn_echo_server().await;
        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        let dns = Arc::new(DnsRouter::new());

        let cfg = LocalInboundConfig {
            mixed_enabled: true,
            mixed_port: 0,
            allow_lan: false,
            auth_username: "vela".to_owned(),
            auth_password: "secret".to_owned(),
            system_http_proxy: None,
        };
        let srv = MixedInboundServer::start(cfg, router.clone(), dns)
            .await
            .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        // 1. HTTP CONNECT without auth -> 407
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(
                format!(
                    "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
                    echo_addr, echo_addr
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("407"));
        }

        // 2. HTTP CONNECT with valid Basic auth -> 200 + bidirectional echo
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            let token = base64::engine::general_purpose::STANDARD.encode("vela:secret");
            c.write_all(
                format!(
                    "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                    echo_addr, echo_addr, token
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
            c.write_all(b"hello-http-connect").await.unwrap();
            let mut echo = [0u8; 32];
            c.read_exact(&mut echo[..18]).await.unwrap();
            assert_eq!(&echo[..18], b"hello-http-connect");
        }

        // 3. SOCKS5 with RFC 1929 auth + IPv4 CONNECT -> bidirectional echo
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            // Auth: ver=1, ulen=4, "vela", plen=6, "secret"
            let mut auth_pkt = vec![0x01, 4];
            auth_pkt.extend_from_slice(b"vela");
            auth_pkt.push(6);
            auth_pkt.extend_from_slice(b"secret");
            c.write_all(&auth_pkt).await.unwrap();
            let mut ar = [0u8; 2];
            c.read_exact(&mut ar).await.unwrap();
            assert_eq!(ar, [0x01, 0x00]);
            // CONNECT 127.0.0.1:echo_port
            let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            req.extend_from_slice(&echo_addr.port().to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            c.write_all(b"hello-socks5").await.unwrap();
            let mut echo = [0u8; 12];
            c.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"hello-socks5");
        }

        srv.shutdown();
    }

    struct LoopbackMeshDialer {
        target_addr: SocketAddr,
        invoked: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl MeshStreamDialer for LoopbackMeshDialer {
        async fn dial_mesh(
            &self,
            _target: &TargetAddr,
            _resolved_ip: Option<IpAddr>,
        ) -> anyhow::Result<BoxedTransport> {
            self.invoked
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let s = TcpStream::connect(self.target_addr).await?;
            Ok(Box::new(s))
        }
    }

    #[tokio::test]
    async fn mixed_inbound_routes_mesh_via_dns_and_mesh_dialer() {
        let echo_addr = spawn_echo_server().await;
        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        router.update_bypass_context(vela_routing::BuiltinBypassContext {
            mesh_cidrs: vec!["10.126.126.0/24".parse().unwrap()],
            ..Default::default()
        });

        let dns = Arc::new(DnsRouter::new());
        let invoked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dialer: Arc<dyn MeshStreamDialer> = Arc::new(LoopbackMeshDialer {
            target_addr: echo_addr,
            invoked: invoked.clone(),
        });

        let cfg = LocalInboundConfig {
            mixed_enabled: true,
            mixed_port: 0,
            allow_lan: false,
            auth_username: String::new(),
            auth_password: String::new(),
            system_http_proxy: None,
        };
        let srv = MixedInboundServer::start_with_mesh_dialer(cfg, router, dns, Some(dialer))
            .await
            .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        let mut c = TcpStream::connect(listen_addr).await.unwrap();
        c.write_all(b"CONNECT 10.126.126.5:8080 HTTP/1.1\r\nHost: 10.126.126.5:8080\r\n\r\n")
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let n = c.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        c.write_all(b"mesh-ping").await.unwrap();
        let mut echo = [0u8; 9];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"mesh-ping");
        assert_eq!(invoked.load(std::sync::atomic::Ordering::SeqCst), 1);

        srv.shutdown();
    }

    #[tokio::test]
    async fn mixed_inbound_routes_magic_dns_ipv4_and_ipv6_domains_via_mesh_dialer() {
        use vela_routing::MagicDnsUpstream;
        use vela_routing::dns::{build_ip_response_from_query, parse_query_domain};

        struct DualStackMagicDns;
        #[async_trait::async_trait]
        impl MagicDnsUpstream for DualStackMagicDns {
            async fn resolve_wire(&self, wire_query: &[u8]) -> Option<Vec<u8>> {
                let (domain, is_a, is_aaaa) = parse_query_domain(wire_query)?;
                match (domain.as_str(), is_a, is_aaaa) {
                    ("nas.et.net", true, _) => build_ip_response_from_query(
                        wire_query,
                        &["10.144.144.9".parse().unwrap()],
                        30,
                    )
                    .ok(),
                    ("v6.et.net", _, true) => build_ip_response_from_query(
                        wire_query,
                        &["fd00:144::9".parse().unwrap()],
                        30,
                    )
                    .ok(),
                    _ => build_ip_response_from_query(wire_query, &[], 30).ok(),
                }
            }

            fn owns_domain(&self, domain: &str) -> bool {
                domain == "et.net" || domain.ends_with(".et.net")
            }
        }

        struct CapturingMeshDialer {
            echo_addr: SocketAddr,
            seen: Arc<parking_lot::Mutex<Vec<(String, Option<IpAddr>)>>>,
        }
        #[async_trait::async_trait]
        impl MeshStreamDialer for CapturingMeshDialer {
            async fn dial_mesh(
                &self,
                target: &TargetAddr,
                resolved_ip: Option<IpAddr>,
            ) -> anyhow::Result<BoxedTransport> {
                self.seen.lock().push((target.host_string(), resolved_ip));
                let s = TcpStream::connect(self.echo_addr).await?;
                Ok(Box::new(s))
            }
        }

        let echo_addr = spawn_echo_server().await;
        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        router.update_bypass_context(vela_routing::BuiltinBypassContext {
            magic_dns_zones: vec!["et.net".to_owned()],
            ..Default::default()
        });

        let dns = Arc::new(DnsRouter::new());
        dns.set_magic_dns_upstream(Some(Arc::new(DualStackMagicDns)));
        dns.update_magic_dns_zones(vec!["et.net".to_owned()]);

        let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let dialer: Arc<dyn MeshStreamDialer> = Arc::new(CapturingMeshDialer {
            echo_addr,
            seen: Arc::clone(&seen),
        });

        let cfg = LocalInboundConfig {
            mixed_enabled: true,
            mixed_port: 0,
            allow_lan: false,
            auth_username: String::new(),
            auth_password: String::new(),
            system_http_proxy: None,
        };
        let srv = MixedInboundServer::start_with_mesh_dialer(cfg, router, dns, Some(dialer))
            .await
            .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        // 1. IPv4 MagicDNS domain via HTTP CONNECT
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(b"CONNECT nas.et.net:8080 HTTP/1.1\r\nHost: nas.et.net:8080\r\n\r\n")
                .await
                .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
            c.write_all(b"v4-ok").await.unwrap();
            let mut echo = [0u8; 5];
            c.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"v4-ok");
        }

        // 2. IPv6-only MagicDNS domain via HTTP CONNECT
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(b"CONNECT v6.et.net:9090 HTTP/1.1\r\nHost: v6.et.net:9090\r\n\r\n")
                .await
                .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
            c.write_all(b"v6-ok").await.unwrap();
            let mut echo = [0u8; 5];
            c.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"v6-ok");
        }

        assert_eq!(
            *seen.lock(),
            vec![
                (
                    "nas.et.net".to_owned(),
                    Some("10.144.144.9".parse::<IpAddr>().unwrap())
                ),
                (
                    "v6.et.net".to_owned(),
                    Some("fd00:144::9".parse::<IpAddr>().unwrap())
                ),
            ]
        );

        srv.shutdown();
    }

    #[tokio::test]
    async fn mixed_inbound_blocks_ssrf_aliases_127_1_and_localhost_dot() {
        let lan_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();
        let lo_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let listen_ports = [7890u16];
        let local_lan = Some("192.168.1.10".parse::<IpAddr>().unwrap());

        // Trailing dot `localhost.` and `sub.localhost.` must be recognized as loopback.
        assert!(is_target_forbidden(
            lan_peer,
            &TargetAddr::Domain("localhost.".to_owned(), 80),
            &listen_ports,
            local_lan,
        ));
        assert!(is_target_forbidden(
            lan_peer,
            &TargetAddr::Domain("sub.LOCALHOST..".to_owned(), 80),
            &listen_ports,
            local_lan,
        ));
        assert!(is_target_forbidden(
            lo_peer,
            &TargetAddr::Domain("localhost.".to_owned(), 7890),
            &listen_ports,
            local_lan,
        ));
        // IPv4-mapped IPv6 loopback and own LAN IP + listen port must be rejected.
        assert!(is_ip_forbidden(
            lan_peer,
            "::ffff:127.0.0.1".parse().unwrap(),
            80,
            &listen_ports,
            local_lan,
        ));
        assert!(is_ip_forbidden(
            lan_peer,
            "192.168.1.10".parse().unwrap(),
            7890,
            &listen_ports,
            local_lan,
        ));

        // Resolved shorthand `127.1` must be rejected for non-loopback peer and self-loop port.
        let resolved_127_1 = resolve_direct_addrs(&TargetAddr::Domain("127.1".to_owned(), 80))
            .await
            .unwrap();
        assert!(!validate_resolved_addrs(
            lan_peer,
            &resolved_127_1,
            &listen_ports,
            local_lan,
        ));

        // Live server self-loop guard: HTTP CONNECT and SOCKS5 ATYP=3 targeting `127.1:<mixed_port>`
        // and `localhost.:<mixed_port>` must return 403 / 0x02 instead of self-looping.
        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        let dns = Arc::new(DnsRouter::new());
        let srv = MixedInboundServer::start(
            LocalInboundConfig {
                mixed_enabled: true,
                mixed_port: 0,
                allow_lan: false,
                auth_username: String::new(),
                auth_password: String::new(),
                system_http_proxy: None,
            },
            router,
            dns,
        )
        .await
        .unwrap();
        let listen_addr = srv.bound_addrs()[0];
        let port = listen_addr.port();

        for host in ["localhost.", "127.1"] {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(
                format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            let text = std::str::from_utf8(&resp[..n]).unwrap();
            assert!(
                text.starts_with("HTTP/1.1 403"),
                "expected 403 for CONNECT {host}:{port}, got {text:?}"
            );
        }

        // SOCKS5 ATYP=3 domain "127.1" targeting mixed_port -> 0x02 (not allowed by ruleset)
        {
            let mut c = TcpStream::connect(listen_addr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x00]);
            let mut req = vec![0x05, 0x01, 0x00, 0x03, 5];
            req.extend_from_slice(b"127.1");
            req.extend_from_slice(&port.to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x02, "SOCKS5 127.1:<mixed_port> must return 0x02");
        }

        srv.shutdown();
    }

    #[tokio::test]
    async fn mixed_inbound_plain_http_forces_connection_close_and_blocks_keepalive_route_reuse() {
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream_hits_c = Arc::clone(&upstream_hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let hits = Arc::clone(&upstream_hits_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let Ok(n) = s.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        assert!(
                            req.to_ascii_lowercase().contains("connection: close"),
                            "proxy must force Connection: close upstream, got: {req:?}"
                        );
                        // Even if upstream ignores Connection: close and sends keep-alive,
                        // proxy must rewrite response to Connection: close and close client socket.
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK",
                            )
                            .await;
                    }
                });
            }
        });

        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        let dns = Arc::new(DnsRouter::new());
        let srv = MixedInboundServer::start(
            LocalInboundConfig {
                mixed_enabled: true,
                mixed_port: 0,
                allow_lan: false,
                auth_username: String::new(),
                auth_password: String::new(),
                system_http_proxy: None,
            },
            router,
            dns,
        )
        .await
        .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        let mut c = TcpStream::connect(listen_addr).await.unwrap();
        // Pipeline TWO requests on one keep-alive connection: second targets a different host.
        let reqs = format!(
            "GET http://{up_addr}/first HTTP/1.1\r\nHost: {up_addr}\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\n\
             GET http://blocked.invalid/second HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n"
        );
        c.write_all(reqs.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp))
            .await
            .expect("client must observe EOF after single response")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"));
        assert!(
            resp_str.to_ascii_lowercase().contains("connection: close"),
            "response must rewrite Connection: close, got {resp_str:?}"
        );
        assert!(resp_str.ends_with("\r\n\r\nOK"));
        assert_eq!(
            upstream_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "second pipelined request must never reach first upstream"
        );

        srv.shutdown();
    }

    #[tokio::test]
    async fn mixed_inbound_plain_http_does_not_half_close_upstream_before_response() {
        // Mimic Nginx `proxy_ignore_client_abort off`: if the server sees TCP FIN (`read == 0`)
        // while generating the response, it aborts with 0 bytes (HTTP 499).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = vec![0u8; 2048];
                let n = s.read(&mut req).await.unwrap();
                assert!(n > 0);
                // Wait briefly while checking for premature client FIN (EPOLLRDHUP).
                let mut probe = [0u8; 1];
                let early_eof = matches!(
                    tokio::time::timeout(Duration::from_millis(40), s.read(&mut probe)).await,
                    Ok(Ok(0))
                );
                if early_eof {
                    // Simulate Nginx HTTP 499 abort (empty close).
                    return;
                }
                let _ = s
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: https://www.zhihu.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        let dns = Arc::new(DnsRouter::new());
        let srv = MixedInboundServer::start(
            LocalInboundConfig {
                mixed_enabled: true,
                mixed_port: 0,
                allow_lan: false,
                auth_username: String::new(),
                auth_password: String::new(),
                system_http_proxy: None,
            },
            router,
            dns,
        )
        .await
        .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        let mut c = TcpStream::connect(listen_addr).await.unwrap();
        c.write_all(
            format!("GET http://{up_addr}/ HTTP/1.1\r\nHost: {up_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 302 Found"),
            "plain HTTP proxy must not trigger Nginx HTTP 499 early FIN abort, got {resp_str:?}"
        );
        srv.shutdown();
    }

    #[tokio::test]
    async fn mixed_inbound_socks5_udp_drops_endpoint_routed_datagrams_instead_of_direct_leak() {
        use vela_routing::dns::build_ip_response_from_query;
        use vela_routing::{
            DnsServerSpec, DnsUpstreamResolver, OutboundEndpointSpec, PolicyGroupKind,
            PolicyGroupSpec, RoutingMode, RuleCondition, RuleSpec,
        };

        struct LocalhostMockDns;
        #[async_trait::async_trait]
        impl DnsUpstreamResolver for LocalhostMockDns {
            async fn exchange(
                &self,
                _server: &DnsServerSpec,
                wire_query: &[u8],
                _domain_resolver: Option<&DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                build_ip_response_from_query(wire_query, &["127.0.0.1".parse().unwrap()], 30)
            }
        }

        // Local UDP target that would receive leaked datagrams if Endpoint fell through to DIRECT.
        let udp_target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target_port = udp_target.local_addr().unwrap().port();

        let router = Arc::new(PolicyRouter::new());
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            endpoints: vec![OutboundEndpointSpec {
                id: "ep-proxy".to_owned(),
                name: "ProxyNode".to_owned(),
                kind: OutboundKind::External,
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
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["ep-proxy".to_owned()],
                filter: None,
                default_target: None,
                probe_url: vela_routing::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: Vec::new(),
            }],
            rules: vec![
                RuleSpec::legacy(
                    "r-direct",
                    "direct-udp",
                    RuleCondition::Domain {
                        values: vec!["direct-udp.test".to_owned()],
                    },
                    "DIRECT",
                ),
                RuleSpec::legacy(
                    "r-proxy",
                    "proxy-udp",
                    RuleCondition::Domain {
                        values: vec!["proxy-udp.test".to_owned()],
                    },
                    "PROXY",
                ),
            ],
            ..Default::default()
        };
        router.apply_bundle(bundle, &std::collections::HashMap::new());
        let dns = Arc::new(DnsRouter::new());
        dns.set_upstream_resolver(Some(Arc::new(LocalhostMockDns)));

        let srv = MixedInboundServer::start(
            LocalInboundConfig {
                mixed_enabled: true,
                mixed_port: 0,
                allow_lan: false,
                auth_username: String::new(),
                auth_password: String::new(),
                system_http_proxy: None,
            },
            router,
            dns,
        )
        .await
        .unwrap();
        let listen_addr = srv.bound_addrs()[0];

        // SOCKS5 no-auth + UDP ASSOCIATE
        let mut ctrl = TcpStream::connect(listen_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);

        let build_domain_udp = |domain: &str, port: u16, payload: &[u8]| {
            let mut out = vec![0x00, 0x00, 0x00, 0x03, domain.len() as u8];
            out.extend_from_slice(domain.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(payload);
            out
        };

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // 1. Proxy-routed domain must be dropped (not leaked DIRECT).
        let proxy_pkt = build_domain_udp("proxy-udp.test", udp_target_port, b"no-leak");
        cli_udp.send_to(&proxy_pkt, relay_addr).await.unwrap();

        let mut leak_buf = [0u8; 64];
        let recv_res = tokio::time::timeout(
            Duration::from_millis(250),
            udp_target.recv_from(&mut leak_buf),
        )
        .await;
        assert!(
            recv_res.is_err(),
            "SOCKS5 UDP datagram routed to Endpoint leaked DIRECT to target"
        );

        // 2. Direct-routed domain reaches udp_target normally (positive control).
        let direct_pkt = build_domain_udp("direct-udp.test", udp_target_port, b"direct-ok");
        cli_udp.send_to(&direct_pkt, relay_addr).await.unwrap();
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), udp_target.recv_from(&mut leak_buf))
                .await
                .expect("DIRECT UDP datagram should reach target")
                .unwrap();
        assert_eq!(&leak_buf[..n], b"direct-ok");

        drop(ctrl);
        srv.shutdown();
    }
}
