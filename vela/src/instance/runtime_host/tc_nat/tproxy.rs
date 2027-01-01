//! Linux `IP_TRANSPARENT` + `SO_REUSEPORT` + `SOCKHASH` Zero-Copy L4 Proxy Listener.
//!
//! Receives transit TCP connections transparently assigned by `tc/proxy_l4` (`bpf_sk_assign`)
//! with zero `iptables` / `nftables` / `nf_conntrack` and zero `smoltcp` overhead:
//! - Accepted socket `local_addr()` directly preserves the real original destination IP:port
//!   (including dynamic FakeIP pools such as `198.18.0.0/15` / `fc00:f853:ccd:e793::/64`).
//! - Resolves FakeIP -> real domain via `DnsRouter::lookup_domain_by_ip`, evaluates `PolicyRouter`,
//!   and dials external L4 proxies (when `proxy-compat` is enabled) or direct TCP.
//! - Supports optional 1:1 CPU core affinity (`sched_setaffinity` + `SO_INCOMING_CPU`) and
//!   registers raw direct TCP pairs into `LinuxBpfDataplane::register_sockhash_pair` for
//!   pure-kernel zero-copy `SOCKHASH` splicing.

#![allow(dead_code)]

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use nix::libc;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use vela_routing::{ConnectionMeta, DnsRouter, OutboundKind, PolicyDecision, PolicyRouter};

use super::dataplane::{LinuxBpfDataplane, VelaSockhashKey};

const IP_TRANSPARENT: libc::c_int = 19;
const IPV6_TRANSPARENT: libc::c_int = 75;
const SO_INCOMING_CPU: libc::c_int = 49;

/// Pin the current OS thread to a specific logical CPU core (optional 1:1 gateway affinity).
pub(crate) fn pin_current_thread_to_cpu(cpu: usize) -> io::Result<()> {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(cpu, &mut set);
        let rc = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Bind a dual-stack (`IP_TRANSPARENT` / `IPV6_TRANSPARENT`, `SO_REUSEPORT`) TCP listener for
/// `tc/proxy_l4` `bpf_sk_assign` transparent interception (zero `iptables` TPROXY rules needed).
pub(crate) fn bind_transparent_tcp_listener(
    addr: SocketAddr,
    incoming_cpu: Option<i32>,
) -> Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("create transparent TCP socket")?;
    sock.set_reuse_address(true)?;
    let one: libc::c_int = 1;
    unsafe {
        let _ = libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let (lvl, opt) = match addr {
            SocketAddr::V4(_) => (libc::SOL_IP, IP_TRANSPARENT),
            SocketAddr::V6(_) => {
                let _ = sock.set_only_v6(true);
                (libc::SOL_IPV6, IPV6_TRANSPARENT)
            }
        };
        let rc = libc::setsockopt(
            sock.as_raw_fd(),
            lvl,
            opt,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if rc != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("setsockopt(IP_TRANSPARENT) failed for {addr}"));
        }
        if let Some(cpu) = incoming_cpu {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_INCOMING_CPU,
                (&cpu as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())
        .with_context(|| format!("bind transparent TCP listener on {addr}"))?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener).context("convert transparent listener to tokio")
}

pub(crate) struct LinuxTransparentL4Server {
    port_v4: u16,
    port_v6: Option<u16>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl LinuxTransparentL4Server {
    pub(crate) fn start_dual_stack(
        port: u16,
        router: Arc<PolicyRouter>,
        dns: Arc<DnsRouter>,
        dataplane: Option<Arc<LinuxBpfDataplane>>,
        #[cfg(feature = "reality")] native_l3: Option<Arc<vela_reality::NativeL3ClientPool>>,
        fallback_direct_override: Option<SocketAddr>,
    ) -> Result<Self> {
        let v4_listener = bind_transparent_tcp_listener(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            None,
        )?;
        let port_v4 = v4_listener.local_addr()?.port();

        let v6_listener = bind_transparent_tcp_listener(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port_v4, 0, 0)),
            None,
        )
        .ok();
        let port_v6 = v6_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok().map(|a| a.port()));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        for listener in std::iter::once(v4_listener).chain(v6_listener) {
            let mut rx = shutdown_rx.clone();
            let r = Arc::clone(&router);
            let d = Arc::clone(&dns);
            let dp = dataplane.clone();
            #[cfg(feature = "reality")]
            let nl3 = native_l3.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = listener.accept() => {
                            let Ok((stream, peer_addr)) = res else { continue; };
                            let r2 = Arc::clone(&r);
                            let d2 = Arc::clone(&d);
                            let dp2 = dp.clone();
                            #[cfg(feature = "reality")]
                            let nl3_2 = nl3.clone();
                            tokio::spawn(async move {
                                let _ = handle_transparent_conn(
                                    stream,
                                    peer_addr,
                                    r2,
                                    d2,
                                    dp2,
                                    #[cfg(feature = "reality")]
                                    nl3_2,
                                    fallback_direct_override,
                                ).await;
                            });
                        }
                    }
                }
            }));
        }

        Ok(Self {
            port_v4,
            port_v6,
            shutdown_tx,
            tasks,
        })
    }

    pub(crate) fn port_v4(&self) -> u16 {
        self.port_v4
    }

    pub(crate) fn port_v6(&self) -> Option<u16> {
        self.port_v6
    }

    pub(crate) fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for t in self.tasks {
            t.abort();
        }
    }
}

fn sockhash_key_from_v4(local: SocketAddr, remote: SocketAddr) -> Option<VelaSockhashKey> {
    let (SocketAddr::V4(l), SocketAddr::V4(r)) = (local, remote) else {
        return None;
    };
    Some(VelaSockhashKey {
        sip4: u32::from_ne_bytes(l.ip().octets()),
        dip4: u32::from_ne_bytes(r.ip().octets()),
        sport: l.port().to_be(),
        dport: r.port().to_be(),
        family: libc::AF_INET as u8,
        _pad: [0; 3],
    })
}

/// Non-destructively peek up to 2048 bytes of the first TCP payload to extract TLS SNI or HTTP Host.
async fn peek_sniff_tcp_stream(stream: &TcpStream) -> (Option<String>, Option<String>) {
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_millis(120), stream.peek(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return (None, None),
    };
    let payload = &buf[..n];
    if let Some(sni) = vela_routing::sniffer::sniff_tls_client_hello(payload) {
        return (Some(sni), Some("tls".to_owned()));
    }
    if let Some(host) = vela_routing::sniffer::sniff_http_host(payload) {
        return (Some(host), Some("http".to_owned()));
    }
    (None, None)
}

struct SockhashPairGuard {
    dp: Arc<LinuxBpfDataplane>,
    a_key: VelaSockhashKey,
    b_key: VelaSockhashKey,
}

impl Drop for SockhashPairGuard {
    fn drop(&mut self) {
        self.dp.unregister_sockhash_pair(self.a_key, self.b_key);
    }
}

fn register_sockhash_pair_guarded(
    dataplane: &Option<Arc<LinuxBpfDataplane>>,
    client: &TcpStream,
    orig_dst: SocketAddr,
    peer_addr: SocketAddr,
    upstream: &TcpStream,
) -> Option<SockhashPairGuard> {
    let dp = dataplane.as_ref()?;
    if !dp.caps.sockhash_splice {
        return None;
    }
    let (Ok(u_local), Ok(u_peer)) = (upstream.local_addr(), upstream.peer_addr()) else {
        return None;
    };
    let (Some(k_c), Some(k_u)) = (
        sockhash_key_from_v4(orig_dst, peer_addr),
        sockhash_key_from_v4(u_local, u_peer),
    ) else {
        return None;
    };
    match dp.register_sockhash_pair(client.as_raw_fd(), k_c, upstream.as_raw_fd(), k_u) {
        Ok(()) => Some(SockhashPairGuard {
            dp: Arc::clone(dp),
            a_key: k_c,
            b_key: k_u,
        }),
        Err(err) => {
            tracing::debug!(?err, "SOCKHASH pair registration skipped");
            None
        }
    }
}

async fn handle_transparent_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    dataplane: Option<Arc<LinuxBpfDataplane>>,
    #[cfg(feature = "reality")] native_l3: Option<Arc<vela_reality::NativeL3ClientPool>>,
    direct_override: Option<SocketAddr>,
) -> Result<()> {
    let _ = client.set_nodelay(true);
    let orig_dst = client.local_addr().context("read transparent local_addr")?;
    let mut domain = dns.lookup_domain_by_ip(orig_dst.ip());
    let mut sniff_protocol = None;
    if domain.is_none() && router.sniffer_enabled() {
        let (sniffed_domain, sniffed_proto) = peek_sniff_tcp_stream(&client).await;
        if sniffed_domain.is_some() {
            domain = sniffed_domain;
            sniff_protocol = sniffed_proto;
        }
    }

    let meta = ConnectionMeta {
        proto: 6,
        src_ip: Some(peer_addr.ip()),
        dst_ip: Some(orig_dst.ip()),
        src_port: peer_addr.port(),
        dst_port: orig_dst.port(),
        domain: domain.clone(),
        inbound: Some("tproxy".to_owned()),
        sniff_protocol,
        ..Default::default()
    };

    if let Some(override_addr) = direct_override {
        let mut upstream = tokio::time::timeout(
            Duration::from_secs(5),
            super::connect_tcp_with_linux_bypass(override_addr),
        )
        .await??;
        let _ = upstream.set_nodelay(true);
        let guard = router.open_connection(
            "tproxy-l4",
            peer_addr.to_string(),
            domain.unwrap_or_else(|| orig_dst.ip().to_string()),
            orig_dst.ip().to_string(),
            orig_dst.port(),
            "bpf-tproxy",
            "PROXY-L4",
            OutboundKind::External,
        );
        // Optionally register paired sockets into SOCKHASH for kernel zero-copy splice;
        // RAII guard ensures sockhash_peer_map entries are always evicted on close.
        let _sockhash_guard =
            register_sockhash_pair_guarded(&dataplane, &client, orig_dst, peer_addr, &upstream);
        let (tx, rx) = copy_bidirectional(&mut client, &mut upstream).await?;
        guard.add_tx(tx);
        guard.add_rx(rx);
        return Ok(());
    }

    match router.route(&meta, None) {
        PolicyDecision::Reject { .. } => Ok(()),
        PolicyDecision::Endpoint {
            endpoint,
            matched_rule,
            ..
        } => {
            #[cfg(feature = "reality")]
            if endpoint.kind == OutboundKind::VelaNative
                && let Some(pool) = native_l3.as_ref()
                && pool.has_endpoint(&endpoint.id)
            {
                let target = match &domain {
                    Some(d) => vela_reality::NativeL4Target::Domain(d.clone(), orig_dst.port()),
                    None => vela_reality::NativeL4Target::Ip(orig_dst),
                };
                let started = std::time::Instant::now();
                match pool
                    .open_l4_stream(&endpoint.id, target, Duration::from_secs(10))
                    .await
                {
                    Ok(mut upstream) => {
                        let rtt = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        router.record_passive_outcome(&endpoint.id, Some(rtt), true);
                        let guard = router.open_connection(
                            "tproxy-l4",
                            peer_addr.to_string(),
                            domain.unwrap_or_else(|| orig_dst.ip().to_string()),
                            orig_dst.ip().to_string(),
                            orig_dst.port(),
                            matched_rule,
                            endpoint.id,
                            endpoint.kind,
                        );
                        let (tx, rx) = copy_bidirectional(&mut client, &mut upstream).await?;
                        guard.add_tx(tx);
                        guard.add_rx(rx);
                        return Ok(());
                    }
                    Err(err) => {
                        tracing::debug!(
                            endpoint = %endpoint.id,
                            ?err,
                            "tproxy VelaNative open_l4_stream failed"
                        );
                        router.record_passive_outcome(&endpoint.id, None, false);
                        return Ok(());
                    }
                }
            }

            #[cfg(feature = "proxy-compat")]
            if let Some(ext) = &endpoint.external {
                let target = match &domain {
                    Some(d) => vela_proxy_compat::TargetAddr::Domain(d.clone(), orig_dst.port()),
                    None => vela_proxy_compat::TargetAddr::Ip(orig_dst.ip(), orig_dst.port()),
                };
                let started = std::time::Instant::now();
                let dial_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    vela_proxy_compat::ExternalOutboundDialer::dial_tcp(ext, &target),
                )
                .await;
                match dial_res {
                    Ok(Ok(mut upstream)) => {
                        let rtt = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        router.record_passive_outcome(&endpoint.id, Some(rtt), true);
                        let guard = router.open_connection(
                            "tproxy-l4",
                            peer_addr.to_string(),
                            domain.unwrap_or_else(|| orig_dst.ip().to_string()),
                            orig_dst.ip().to_string(),
                            orig_dst.port(),
                            matched_rule,
                            endpoint.id,
                            endpoint.kind,
                        );
                        let (tx, rx) = copy_bidirectional(&mut client, &mut upstream).await?;
                        guard.add_tx(tx);
                        guard.add_rx(rx);
                        return Ok(());
                    }
                    _ => {
                        router.record_passive_outcome(&endpoint.id, None, false);
                        return Ok(());
                    }
                }
            }

            tracing::debug!(
                endpoint = %endpoint.id,
                kind = ?endpoint.kind,
                %orig_dst,
                "tproxy endpoint has no dialable L4 backend; closing connection"
            );
            Ok(())
        }
        PolicyDecision::Direct { matched_rule } | PolicyDecision::Mesh { matched_rule } => {
            let is_fakeip = dns
                .fakeip_pool()
                .is_some_and(|pool| pool.contains(orig_dst.ip()));
            let dial_ip = if is_fakeip && let Some(d) = &domain {
                dns.resolve_real_ips(d, matches!(orig_dst.ip(), IpAddr::V6(_)))
                    .await
                    .into_iter()
                    .next()
                    .unwrap_or(orig_dst.ip())
            } else {
                orig_dst.ip()
            };
            let mut upstream = tokio::time::timeout(
                Duration::from_secs(8),
                super::connect_tcp_with_linux_bypass(SocketAddr::new(dial_ip, orig_dst.port())),
            )
            .await??;
            let _ = upstream.set_nodelay(true);
            let guard = router.open_connection(
                "tproxy-direct",
                peer_addr.to_string(),
                domain.unwrap_or_else(|| dial_ip.to_string()),
                dial_ip.to_string(),
                orig_dst.port(),
                matched_rule,
                "DIRECT",
                OutboundKind::Direct,
            );
            let _sockhash_guard =
                register_sockhash_pair_guarded(&dataplane, &client, orig_dst, peer_addr, &upstream);
            let (tx, rx) = copy_bidirectional(&mut client, &mut upstream).await?;
            guard.add_tx(tx);
            guard.add_rx(rx);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn build_tls_client_hello(host: &str) -> Vec<u8> {
        let h = host.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&((h.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((h.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(h.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(h);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0u8; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = ch.len() as u32;
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[tokio::test]
    async fn peek_sniffs_tls_sni_and_http_host_non_destructively() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. TLS ClientHello SNI extraction preserves the entire record in the kernel buffer.
        let tls_payload = build_tls_client_hello("api.github.com");
        let tls_send = tls_payload.clone();
        let writer = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&tls_send).await.unwrap();
            client
        });
        let (mut server, _) = listener.accept().await.unwrap();
        let _client_guard = writer.await.unwrap();

        let (domain, proto) = peek_sniff_tcp_stream(&server).await;
        assert_eq!(domain.as_deref(), Some("api.github.com"));
        assert_eq!(proto.as_deref(), Some("tls"));

        let mut received = vec![0u8; tls_payload.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, tls_payload);

        // 2. Cleartext HTTP Host header extraction preserves the entire HTTP request.
        let http_payload = b"GET /v1/health HTTP/1.1\r\nHost: Example.ORG:8080\r\n\r\n".to_vec();
        let http_send = http_payload.clone();
        let writer2 = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&http_send).await.unwrap();
            client
        });
        let (mut server2, _) = listener.accept().await.unwrap();
        let _client_guard2 = writer2.await.unwrap();

        let (domain2, proto2) = peek_sniff_tcp_stream(&server2).await;
        assert_eq!(domain2.as_deref(), Some("example.org"));
        assert_eq!(proto2.as_deref(), Some("http"));

        let mut received2 = vec![0u8; http_payload.len()];
        server2.read_exact(&mut received2).await.unwrap();
        assert_eq!(received2, http_payload);

        // 3. Idle stream times out cleanly without blocking indefinitely.
        let writer3 = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server3, _) = listener.accept().await.unwrap();
        let _client_guard3 = writer3.await.unwrap();
        let (domain3, proto3) = peek_sniff_tcp_stream(&server3).await;
        assert_eq!(domain3, None);
        assert_eq!(proto3, None);
    }
}
