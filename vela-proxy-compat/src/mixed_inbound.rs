//! Single-port mixed HTTP proxy (`CONNECT` + plain HTTP forwarding) and SOCKS5 (`CONNECT` +
//! `UDP ASSOCIATE`) inbound listener for Vela local proxy & LAN sharing.
//!
//! Strictly gated inside `vela-proxy-compat` (`proxy-compat` feature), bound only to the local
//! proxy plane's `PolicyRouter` + `DnsRouter` + `ExternalOutboundDialer`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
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
                                    tokio::spawn(async move {
                                        if let Err(err) = handle_client(
                                            stream,
                                            normalize_peer_addr(peer_addr),
                                            cfg_h,
                                            router_h,
                                            dns_h,
                                            ports_h,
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

fn is_loopback_target(target: &TargetAddr) -> bool {
    match target {
        TargetAddr::Ip(ip, _) => {
            let norm = normalize_ip(*ip);
            norm.is_loopback() || norm.is_unspecified()
        }
        TargetAddr::Domain(host, _) => {
            let h = host.trim().to_ascii_lowercase();
            h == "localhost" || h.ends_with(".localhost")
        }
    }
}

fn is_target_forbidden(peer: SocketAddr, target: &TargetAddr, listen_ports: &[u16]) -> bool {
    let loopback_target = is_loopback_target(target);
    // Always prevent dialing our own listener port on loopback (self-loop).
    if loopback_target && listen_ports.contains(&target.port()) {
        return true;
    }
    // Prevent remote LAN clients from accessing device-local loopback services (SSRF guard).
    if !peer.ip().is_loopback() && loopback_target {
        return true;
    }
    false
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
) -> anyhow::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .context("mixed inbound peek timed out")??;
    if first[0] == 0x05 {
        handle_socks5(stream, peer_addr, cfg, router, dns, listen_ports).await
    } else {
        handle_http(stream, peer_addr, cfg, router, listen_ports).await
    }
}

enum ResolvedDial {
    Reject,
    Stream(BoxedTransport, ConnectionGuard),
}

async fn route_and_dial(
    protocol: &str,
    peer_addr: SocketAddr,
    target: &TargetAddr,
    router: &PolicyRouter,
) -> anyhow::Result<ResolvedDial> {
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
        process_name: None,
        app_package: None,
    };
    let decision = router.route(&meta, None);
    let dst_host = target.host_string();
    let dst_ip_str = dst_ip.map(|i| i.to_string()).unwrap_or_default();

    match decision {
        PolicyDecision::Reject { .. } => Ok(ResolvedDial::Reject),
        PolicyDecision::Direct { matched_rule } | PolicyDecision::Mesh { matched_rule } => {
            let guard = router.open_connection(
                protocol,
                peer_addr.to_string(),
                dst_host,
                dst_ip_str,
                target.port(),
                matched_rule,
                "DIRECT",
                OutboundKind::Direct,
            );
            let outbound = ExternalOutboundDialer::dial_direct(target).await?;
            Ok(ResolvedDial::Stream(outbound, guard))
        }
        PolicyDecision::Endpoint {
            endpoint,
            matched_rule,
            ..
        } => {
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
                let outbound = ExternalOutboundDialer::dial_tcp(ext, target).await?;
                Ok(ResolvedDial::Stream(outbound, guard))
            } else {
                // Local mixed inbound is scoped to the local proxy plane (External/Direct/Reject).
                let guard = router.open_connection(
                    protocol,
                    peer_addr.to_string(),
                    dst_host,
                    dst_ip_str,
                    target.port(),
                    matched_rule,
                    "DIRECT",
                    OutboundKind::Direct,
                );
                let outbound = ExternalOutboundDialer::dial_direct(target).await?;
                Ok(ResolvedDial::Stream(outbound, guard))
            }
        }
    }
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

    match cmd {
        0x01 => {
            if is_target_forbidden(peer_addr, &target, &listen_ports) {
                send_socks5_reply(
                    &mut stream,
                    0x02,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await?;
                return Ok(());
            }
            match route_and_dial("socks5", peer_addr, &target, &router).await {
                Ok(ResolvedDial::Reject) => {
                    send_socks5_reply(
                        &mut stream,
                        0x02,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await?;
                }
                Ok(ResolvedDial::Stream(upstream, guard)) => {
                    let bnd = stream
                        .local_addr()
                        .map(normalize_peer_addr)
                        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                    send_socks5_reply(&mut stream, 0x00, bnd).await?;
                    let _ = relay_counted(stream, upstream, guard).await;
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
            Ok(())
        }
        0x03 => handle_socks5_udp_associate(stream, peer_addr, router, dns, listen_ports).await,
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
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    listen_ports: Arc<Vec<u16>>,
) -> anyhow::Result<()> {
    let local_ip = tcp_ctrl
        .local_addr()
        .map(|a| normalize_ip(a.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_sock = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
    let bnd_addr = normalize_peer_addr(client_sock.local_addr()?);
    send_socks5_reply(&mut tcp_ctrl, 0x00, bnd_addr).await?;

    let remote_v4 = UdpSocket::bind("0.0.0.0:0").await?;
    let remote_v6 = UdpSocket::bind("[::]:0").await.ok();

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
                    if is_target_forbidden(peer_addr, &target, &listen_ports) {
                        continue;
                    }
                    let meta = ConnectionMeta {
                        proto: 17,
                        src_ip: Some(peer_addr.ip()),
                        dst_ip: match &target { TargetAddr::Ip(ip, _) => Some(*ip), _ => None },
                        src_port: from.port(),
                        dst_port: target.port(),
                        domain: match &target { TargetAddr::Domain(d, _) => Some(d.clone()), _ => None },
                        process_name: None,
                        app_package: None,
                    };
                    if matches!(router.route(&meta, None), PolicyDecision::Reject { .. }) {
                        continue;
                    }
                    let dst_sock = match target {
                        TargetAddr::Ip(ip, p) => Some(SocketAddr::new(ip, p)),
                        TargetAddr::Domain(d, p) => {
                            let ips = dns.resolve_real_ips(&d, false).await;
                            if let Some(ip) = ips.into_iter().next() {
                                Some(SocketAddr::new(ip, p))
                            } else {
                                tokio::net::lookup_host((d.as_str(), p))
                                    .await
                                    .ok()
                                    .and_then(|mut it| it.next())
                            }
                        }
                    };
                    if let Some(dst) = dst_sock {
                        match dst {
                            SocketAddr::V4(_) => { let _ = remote_v4.send_to(payload, dst).await; }
                            SocketAddr::V6(_) => {
                                if let Some(r6) = &remote_v6 {
                                    let _ = r6.send_to(payload, dst).await;
                                }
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
    listen_ports: Arc<Vec<u16>>,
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

    if auth_required(&cfg) && !verify_http_basic_auth(&header_lines, &cfg) {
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

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port(uri, 443)?;
        if is_target_forbidden(peer_addr, &target, &listen_ports) {
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
        match route_and_dial("http-connect", peer_addr, &target, &router).await {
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
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(err);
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

    if is_target_forbidden(peer_addr, &target, &listen_ports) {
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }

    match route_and_dial("http", peer_addr, &target, &router).await {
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
            for line in header_lines {
                if let Some((k, _)) = line.split_once(':') {
                    let k_trim = k.trim();
                    if k_trim.eq_ignore_ascii_case("proxy-authorization")
                        || k_trim.eq_ignore_ascii_case("proxy-connection")
                    {
                        continue;
                    }
                    if k_trim.eq_ignore_ascii_case("host") {
                        saw_host = true;
                    }
                }
                forwarded.push_str(line);
                forwarded.push_str("\r\n");
            }
            if !saw_host {
                forwarded.push_str(&format!("Host: {host_header_fallback}\r\n"));
            }
            forwarded.push_str("\r\n");
            upstream.write_all(forwarded.as_bytes()).await?;
            guard.add_tx(forwarded.len() as u64);
            if !leftover.is_empty() {
                upstream.write_all(leftover).await?;
                guard.add_tx(leftover.len() as u64);
            }
            upstream.flush().await?;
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
    Ok(())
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
}
