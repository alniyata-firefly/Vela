//! Native multi-transport DNS upstream resolver implementing `vela_routing::DnsUpstreamResolver`.
//!
//! Supports `Local` (dynamic OS nameserver discovery with IPv4/IPv6 dual-stack), `Udp` (pooled
//! sockets with TxID/source validation and RFC 1035 TC->TCP fallback), `Tls` (DoT RFC 7858),
//! `Https` (DoH RFC 8484 with Content-Length & chunked decoding), bootstrap `domain_resolver`
//! lookup, and `detour` tunneling through active proxy outbounds.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use async_trait::async_trait;
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use vela_routing::{
    DnsServerSpec, DnsUpstreamResolver, PolicyDecision, PolicyRouter,
    dns::{
        build_ip_response_from_query, build_query_wire, extract_response_ips, parse_query_domain,
    },
};

#[cfg(feature = "dns-tls")]
use once_cell::sync::Lazy;
#[cfg(feature = "dns-tls")]
use rustls::pki_types::ServerName;
#[cfg(feature = "dns-tls")]
use tokio_rustls::TlsConnector;

const DNS_IO_TIMEOUT: Duration = Duration::from_secs(4);
const SYSTEM_NS_CACHE_TTL: Duration = Duration::from_secs(30);
const BOOTSTRAP_IP_CACHE_TTL: Duration = Duration::from_secs(60);
const TLS_POOL_IDLE_TTL: Duration = Duration::from_secs(45);
const TLS_POOL_MAX_PER_KEY: usize = 4;
const MAX_DNS_TCP_FRAME: usize = 65_535;
const MAX_DOH_HEADER_BYTES: usize = 16 * 1024;

trait AsyncDnsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncDnsStream for T {}
type BoxedDnsStream = Box<dyn AsyncDnsStream>;

#[cfg(feature = "dns-tls")]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DnsTlsPoolKey {
    is_doh: bool,
    server: String,
    port: u16,
    detour_endpoint: String,
}

#[cfg(feature = "dns-tls")]
struct PooledTlsStream {
    stream: BoxedDnsStream,
    last_used: Instant,
}

#[cfg(feature = "dns-tls")]
static DNS_ROOT_CERTS: Lazy<Arc<rustls::RootCertStore>> = Lazy::new(|| {
    Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
});

#[cfg(feature = "dns-tls")]
static DNS_TLS_CONNECTORS: Lazy<DashMap<Vec<Vec<u8>>, Arc<TlsConnector>>> = Lazy::new(DashMap::new);

#[cfg(feature = "dns-tls")]
fn cached_dns_tls_connector(alpn: &[&[u8]]) -> anyhow::Result<Arc<TlsConnector>> {
    let key: Vec<Vec<u8>> = alpn.iter().map(|p| p.to_vec()).collect();
    if let Some(existing) = DNS_TLS_CONNECTORS.get(&key) {
        return Ok(existing.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(DNS_ROOT_CERTS.clone())
        .with_no_client_auth();
    cfg.alpn_protocols = key.clone();
    let connector = Arc::new(TlsConnector::from(Arc::new(cfg)));
    DNS_TLS_CONNECTORS.insert(key, connector.clone());
    Ok(connector)
}

static DNS_NETWORK_EPOCH: AtomicU64 = AtomicU64::new(0);

static PLATFORM_SYSTEM_NAMESERVERS: once_cell::sync::Lazy<Mutex<Vec<SocketAddr>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(Vec::new()));

/// Drop all pooled DoH/DoT TLS streams, UDP sockets, and bootstrap IP caches on next DNS query
/// (triggered on Android Wi-Fi <-> 5G physical network handoff).
pub(crate) fn invalidate_all_dns_pools() {
    DNS_NETWORK_EPOCH.fetch_add(1, Ordering::Release);
}

/// Update platform-reported physical upstream DNS servers (e.g. Android `LinkProperties.dnsServers`
/// from `NetworkCallback.onLinkPropertiesChanged`) so `Local` DNS upstreams resolve directly over
/// the active Wi-Fi/5G resolver without stale fallback.
pub(crate) fn set_platform_system_nameservers(servers: Vec<SocketAddr>) {
    let filtered: Vec<SocketAddr> = servers
        .into_iter()
        .filter(|a| !a.ip().is_unspecified() && !a.ip().is_loopback())
        .collect();
    let mut guard = PLATFORM_SYSTEM_NAMESERVERS.lock();
    if *guard != filtered {
        *guard = filtered;
        DNS_NETWORK_EPOCH.fetch_add(1, Ordering::Release);
    }
}

pub(crate) struct UnifiedDnsUpstreamResolver {
    router: Arc<PolicyRouter>,
    #[cfg(feature = "reality")]
    native_l3: Option<Arc<vela_reality::NativeL3ClientPool>>,
    v4_pool: Mutex<Vec<UdpSocket>>,
    v6_pool: Mutex<Vec<UdpSocket>>,
    #[cfg(feature = "dns-tls")]
    tls_pool: Mutex<std::collections::HashMap<DnsTlsPoolKey, Vec<PooledTlsStream>>>,
    system_ns_cache: Mutex<Option<(Vec<SocketAddr>, Instant)>>,
    bootstrap_ip_cache: DashMap<String, (Vec<IpAddr>, Instant)>,
    observed_epoch: AtomicU64,
    #[cfg(test)]
    local_servers_override: Option<Vec<SocketAddr>>,
    #[cfg(all(test, feature = "dns-tls"))]
    tls_connector_override: Option<Arc<TlsConnector>>,
}

impl UnifiedDnsUpstreamResolver {
    #[allow(dead_code)]
    pub(crate) fn new(router: Arc<PolicyRouter>) -> Self {
        Self {
            router,
            #[cfg(feature = "reality")]
            native_l3: None,
            v4_pool: Mutex::new(Vec::with_capacity(16)),
            v6_pool: Mutex::new(Vec::with_capacity(16)),
            #[cfg(feature = "dns-tls")]
            tls_pool: Mutex::new(std::collections::HashMap::new()),
            system_ns_cache: Mutex::new(None),
            bootstrap_ip_cache: DashMap::new(),
            observed_epoch: AtomicU64::new(DNS_NETWORK_EPOCH.load(Ordering::Acquire)),
            #[cfg(test)]
            local_servers_override: None,
            #[cfg(all(test, feature = "dns-tls"))]
            tls_connector_override: None,
        }
    }

    #[cfg(feature = "reality")]
    pub(crate) fn new_with_native(
        router: Arc<PolicyRouter>,
        native_l3: Option<Arc<vela_reality::NativeL3ClientPool>>,
    ) -> Self {
        let mut resolver = Self::new(router);
        resolver.native_l3 = native_l3;
        resolver
    }

    #[inline]
    fn maybe_flush_on_network_change(&self) {
        let global = DNS_NETWORK_EPOCH.load(Ordering::Acquire);
        if self.observed_epoch.load(Ordering::Relaxed) != global {
            self.observed_epoch.store(global, Ordering::Relaxed);
            self.v4_pool.lock().clear();
            self.v6_pool.lock().clear();
            #[cfg(feature = "dns-tls")]
            self.tls_pool.lock().clear();
            *self.system_ns_cache.lock() = None;
            self.bootstrap_ip_cache.clear();
        }
    }

    #[cfg(feature = "dns-tls")]
    fn resolve_detour_pool_tag(&self, detour: Option<&str>) -> String {
        let Some(tag) = detour.filter(|s| !s.trim().is_empty()) else {
            return String::new();
        };
        match self.router.resolve_group_or_endpoint(tag, None) {
            PolicyDecision::Endpoint { endpoint, .. } => endpoint.id,
            PolicyDecision::Direct { .. } => "DIRECT".to_owned(),
            PolicyDecision::Mesh { .. } => "MESH".to_owned(),
            PolicyDecision::Reject { .. } => "REJECT".to_owned(),
        }
    }

    #[cfg(feature = "dns-tls")]
    fn pop_pooled_tls(&self, key: &DnsTlsPoolKey) -> Option<BoxedDnsStream> {
        let now = Instant::now();
        let mut pool = self.tls_pool.lock();
        let entry = pool.get_mut(key)?;
        while let Some(item) = entry.pop() {
            if now.duration_since(item.last_used) < TLS_POOL_IDLE_TTL {
                return Some(item.stream);
            }
        }
        None
    }

    #[cfg(feature = "dns-tls")]
    fn return_pooled_tls(&self, key: DnsTlsPoolKey, stream: BoxedDnsStream) {
        let now = Instant::now();
        let mut pool = self.tls_pool.lock();
        let entry = pool.entry(key).or_default();
        entry.retain(|item| now.duration_since(item.last_used) < TLS_POOL_IDLE_TTL);
        if entry.len() < TLS_POOL_MAX_PER_KEY {
            entry.push(PooledTlsStream {
                stream,
                last_used: now,
            });
        }
    }

    async fn acquire_udp(&self, is_v6: bool) -> std::io::Result<UdpSocket> {
        let cached = if is_v6 {
            self.v6_pool.lock().pop()
        } else {
            self.v4_pool.lock().pop()
        };
        if let Some(sock) = cached {
            return Ok(sock);
        }
        let bind_addr = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
        super::tc_nat::bind_udp_with_linux_bypass(bind_addr).await
    }

    fn release_udp(&self, is_v6: bool, sock: UdpSocket) {
        let mut pool = if is_v6 {
            self.v6_pool.lock()
        } else {
            self.v4_pool.lock()
        };
        if pool.len() < 32 {
            pool.push(sock);
        }
    }

    fn system_nameservers(&self) -> Vec<SocketAddr> {
        #[cfg(test)]
        if let Some(override_ns) = &self.local_servers_override {
            return override_ns.clone();
        }

        let now = Instant::now();
        {
            let guard = self.system_ns_cache.lock();
            if let Some((cached, expires_at)) = guard.as_ref() {
                if *expires_at > now {
                    return cached.clone();
                }
            }
        }
        let discovered = discover_system_nameservers();
        *self.system_ns_cache.lock() = Some((discovered.clone(), now + SYSTEM_NS_CACHE_TTL));
        discovered
    }

    async fn exchange_udp_direct(
        &self,
        target: SocketAddr,
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let is_v6 = target.is_ipv6();
        let sock = self.acquire_udp(is_v6).await?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            super::tc_nat::apply_linux_proxy_bypass_mark_fd(sock.as_raw_fd(), Some(target.ip()));
        }
        #[cfg(all(target_os = "android", feature = "proxy-compat"))]
        {
            use std::os::fd::AsRawFd;
            vela_proxy_compat::transport::apply_outbound_bypass_mark(
                sock.as_raw_fd(),
                Some(target.ip()),
            );
        }
        let expected_txid = (wire_query.len() >= 2).then(|| [wire_query[0], wire_query[1]]);
        let res = tokio::time::timeout(DNS_IO_TIMEOUT, async {
            sock.send_to(wire_query, target).await?;
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await?;
                if from != target {
                    continue;
                }
                if let Some(txid) = expected_txid {
                    if n < 2 || buf[0] != txid[0] || buf[1] != txid[1] {
                        continue;
                    }
                }
                buf.truncate(n);
                return Ok::<Vec<u8>, anyhow::Error>(buf);
            }
        })
        .await;
        let resp = match res {
            Ok(inner) => inner,
            Err(elapsed) => Err(elapsed.into()),
        };
        if resp.is_ok() {
            self.release_udp(is_v6, sock);
        }
        let resp = resp?;

        // RFC 1035: if TC (truncated) bit is set in flags byte 2 (0x02), retry over TCP.
        if resp.len() >= 3 && (resp[2] & 0x02) != 0 {
            if let Ok(mut tcp) = tokio::time::timeout(
                DNS_IO_TIMEOUT,
                super::tc_nat::connect_tcp_with_linux_bypass(target),
            )
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r.map_err(anyhow::Error::from))
            {
                let _ = tcp.set_nodelay(true);
                if let Ok(tcp_resp) = exchange_dns_tcp_stream(&mut tcp, wire_query).await {
                    return Ok(tcp_resp);
                }
            }
        }
        Ok(resp)
    }

    async fn exchange_udp_race(
        &self,
        targets: &[SocketAddr],
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        if targets.is_empty() {
            bail!("no UDP DNS target addresses");
        }
        if targets.len() == 1 {
            return self.exchange_udp_direct(targets[0], wire_query).await;
        }
        let mut pending = FuturesUnordered::new();
        for &target in targets.iter().take(4) {
            pending.push(self.exchange_udp_direct(target, wire_query));
        }
        let mut last_resp: Option<Vec<u8>> = None;
        let mut last_err: Option<anyhow::Error> = None;
        while let Some(outcome) = pending.next().await {
            match outcome {
                Ok(resp) => {
                    // Return immediately on NOERROR (rcode == 0) or NXDOMAIN (rcode == 3);
                    // keep racing if a server returned SERVFAIL / REFUSED.
                    let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                    if rcode == 0 || rcode == 3 {
                        return Ok(resp);
                    }
                    last_resp = Some(resp);
                }
                Err(err) => last_err = Some(err),
            }
        }
        if let Some(resp) = last_resp {
            Ok(resp)
        } else {
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all UDP DNS targets failed")))
        }
    }

    async fn exchange_local(&self, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let nameservers = self.system_nameservers();
        let mut last_err = None;
        if !nameservers.is_empty() {
            match self.exchange_udp_race(&nameservers, wire_query).await {
                Ok(resp) => return Ok(resp),
                Err(err) => last_err = Some(err),
            }
        }

        // Fallback when no direct system nameservers are reachable (e.g., restricted container/mobile):
        // resolve A / AAAA natively through OS `getaddrinfo`, ONLY when local port-53 hijack is
        // NOT active (otherwise unmarked OS getaddrinfo loops right back into TUN port-53 hijack).
        if !self.router.hijack_port_53()
            && let Some((domain, is_a, is_aaaa)) = parse_query_domain(wire_query)
        {
            if is_a || is_aaaa {
                if let Ok(Ok(addrs)) = tokio::time::timeout(
                    DNS_IO_TIMEOUT,
                    tokio::net::lookup_host((domain.as_str(), 0)),
                )
                .await
                {
                    let ips: Vec<IpAddr> = addrs
                        .map(|a| a.ip())
                        .filter(|ip| (is_a && ip.is_ipv4()) || (is_aaaa && ip.is_ipv6()))
                        .collect();
                    return build_ip_response_from_query(wire_query, &ips, 60);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable local system DNS servers")))
    }

    async fn resolve_server_addrs(
        &self,
        server: &str,
        port: u16,
        domain_resolver: Option<&DnsServerSpec>,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let now = Instant::now();
        if let Some(entry) = self.bootstrap_ip_cache.get(trimmed) {
            if entry.1 > now && !entry.0.is_empty() {
                return Ok(entry
                    .0
                    .iter()
                    .copied()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }
        }

        // Non-recursive bootstrap via `domain_resolver` (Local or Udp) so DoT/DoH hostnames
        // resolve cleanly without triggering tunnel/DNS bootstrap loops.
        let mut ips = Vec::new();
        if let Some(boot) = domain_resolver {
            for want_v6 in [false, true] {
                if let Ok(q) = build_query_wire(trimmed, want_v6) {
                    let resp = match boot {
                        DnsServerSpec::Local { .. } => self.exchange_local(&q).await.ok(),
                        DnsServerSpec::Udp {
                            server: boot_srv,
                            server_port: boot_port,
                            ..
                        } => {
                            let b_trimmed = boot_srv
                                .trim()
                                .trim_start_matches('[')
                                .trim_end_matches(']');
                            if let Ok(ip) = b_trimmed.parse::<IpAddr>() {
                                self.exchange_udp_direct(SocketAddr::new(ip, *boot_port), &q)
                                    .await
                                    .ok()
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(wire) = resp {
                        for ip in extract_response_ips(&wire) {
                            if !ips.contains(&ip) {
                                ips.push(ip);
                            }
                        }
                    }
                }
            }
        }

        if ips.is_empty() {
            if let Ok(Ok(resolved)) =
                tokio::time::timeout(DNS_IO_TIMEOUT, tokio::net::lookup_host((trimmed, port))).await
            {
                for addr in resolved {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
            }
        }

        if ips.is_empty() {
            bail!("unable to resolve DNS upstream host {trimmed}");
        }

        if self.bootstrap_ip_cache.len() >= 1024 {
            self.bootstrap_ip_cache.retain(|_, v| v.1 > now);
        }
        self.bootstrap_ip_cache.insert(
            trimmed.to_owned(),
            (ips.clone(), now + BOOTSTRAP_IP_CACHE_TTL),
        );
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    async fn dial_tcp_with_detour(
        &self,
        server: &str,
        port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&DnsServerSpec>,
    ) -> anyhow::Result<BoxedDnsStream> {
        let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
        if let Some(detour_tag) = detour.filter(|s| !s.trim().is_empty()) {
            match self.router.resolve_group_or_endpoint(detour_tag, None) {
                PolicyDecision::Reject { .. } => {
                    bail!("DNS upstream detour '{detour_tag}' resolved to REJECT");
                }
                PolicyDecision::Endpoint { endpoint, .. } => {
                    #[cfg(feature = "reality")]
                    if endpoint.kind == vela_routing::OutboundKind::VelaNative {
                        if let Some(pool) = &self.native_l3 {
                            if pool.has_endpoint(&endpoint.id) {
                                let target = if let Ok(ip) = trimmed.parse::<IpAddr>() {
                                    vela_reality::NativeL4Target::Ip(SocketAddr::new(ip, port))
                                } else {
                                    vela_reality::NativeL4Target::Domain(trimmed.to_owned(), port)
                                };
                                let stream = pool
                                    .open_l4_stream(&endpoint.id, target, DNS_IO_TIMEOUT)
                                    .await
                                    .context("DNS detour dial via Native v2 failed")?;
                                return Ok(Box::new(stream));
                            }
                        }
                    }
                    #[cfg(feature = "proxy-compat")]
                    if let Some(ext) = endpoint.external.as_ref() {
                        let target = if let Ok(ip) = trimmed.parse::<IpAddr>() {
                            vela_proxy_compat::outbound::TargetAddr::Ip(ip, port)
                        } else {
                            vela_proxy_compat::outbound::TargetAddr::Domain(
                                trimmed.to_owned(),
                                port,
                            )
                        };
                        let stream = tokio::time::timeout(
                            DNS_IO_TIMEOUT,
                            vela_proxy_compat::outbound::ExternalOutboundDialer::dial_tcp(
                                ext, &target,
                            ),
                        )
                        .await
                        .context("DNS detour dial timed out")??;
                        return Ok(Box::new(stream));
                    }
                    // Never silently fall through to `connect_tcp_with_linux_bypass` when an
                    // explicit detour resolved to an undialable endpoint (would leak detoured DNS
                    // directly over the physical NIC).
                    bail!(
                        "DNS upstream detour '{detour_tag}' resolved to endpoint '{}' with no dialable L4 backend",
                        endpoint.id
                    );
                }
                PolicyDecision::Direct { .. } | PolicyDecision::Mesh { .. } => {}
            }
        }

        let addrs = self
            .resolve_server_addrs(trimmed, port, domain_resolver)
            .await?;
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(
                DNS_IO_TIMEOUT,
                super::tc_nat::connect_tcp_with_linux_bypass(addr),
            )
            .await
            {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    return Ok(Box::new(tcp));
                }
                Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
                Err(e) => last_err = Some(anyhow::Error::from(e)),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("TCP connect to DNS server {trimmed}:{port} failed")
        }))
    }

    #[cfg(feature = "dns-tls")]
    async fn wrap_tls(
        &self,
        stream: BoxedDnsStream,
        server: &str,
        alpn: &[&[u8]],
    ) -> anyhow::Result<BoxedDnsStream> {
        let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
        let sni = ServerName::try_from(trimmed.to_owned())
            .map_err(|_| anyhow::anyhow!("invalid TLS SNI / IP for DNS upstream '{trimmed}'"))?;
        #[cfg(test)]
        let connector = match &self.tls_connector_override {
            Some(custom) => custom.clone(),
            None => cached_dns_tls_connector(alpn)?,
        };
        #[cfg(not(test))]
        let connector = cached_dns_tls_connector(alpn)?;
        let tls = tokio::time::timeout(DNS_IO_TIMEOUT, connector.connect(sni, stream))
            .await
            .context("DNS TLS handshake timed out")?
            .context("DNS TLS handshake failed")?;
        Ok(Box::new(tls))
    }

    async fn exchange_dot(
        &self,
        server: &str,
        port: u16,
        detour: Option<&str>,
        domain_resolver: Option<&DnsServerSpec>,
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        #[cfg(not(feature = "dns-tls"))]
        {
            let _ = (server, port, detour, domain_resolver, wire_query);
            bail!("DoT (TLS) upstream requires building vela with the `dns-tls` feature");
        }
        #[cfg(feature = "dns-tls")]
        {
            let pool_key = DnsTlsPoolKey {
                is_doh: false,
                server: server.trim().to_ascii_lowercase(),
                port,
                detour_endpoint: self.resolve_detour_pool_tag(detour),
            };
            if let Some(mut pooled) = self.pop_pooled_tls(&pool_key) {
                if let Ok(resp) = exchange_dns_tcp_stream(&mut pooled, wire_query).await {
                    self.return_pooled_tls(pool_key, pooled);
                    return Ok(resp);
                }
            }
            let tcp = self
                .dial_tcp_with_detour(server, port, detour, domain_resolver)
                .await?;
            let mut tls = self.wrap_tls(tcp, server, &[b"dot"]).await?;
            let resp = exchange_dns_tcp_stream(&mut tls, wire_query).await?;
            self.return_pooled_tls(pool_key, tls);
            Ok(resp)
        }
    }

    async fn exchange_doh(
        &self,
        server: &str,
        port: u16,
        path: &str,
        detour: Option<&str>,
        domain_resolver: Option<&DnsServerSpec>,
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        #[cfg(not(feature = "dns-tls"))]
        {
            let _ = (server, port, path, detour, domain_resolver, wire_query);
            bail!("DoH (HTTPS) upstream requires building vela with the `dns-tls` feature");
        }
        #[cfg(feature = "dns-tls")]
        {
            let pool_key = DnsTlsPoolKey {
                is_doh: true,
                server: server.trim().to_ascii_lowercase(),
                port,
                detour_endpoint: self.resolve_detour_pool_tag(detour),
            };
            if let Some(mut pooled) = self.pop_pooled_tls(&pool_key) {
                if let Ok((resp, reusable)) =
                    exchange_doh_http1_stream(&mut pooled, server, port, path, wire_query).await
                {
                    if reusable {
                        self.return_pooled_tls(pool_key, pooled);
                    }
                    return Ok(resp);
                }
            }
            let tcp = self
                .dial_tcp_with_detour(server, port, detour, domain_resolver)
                .await?;
            let mut tls = self.wrap_tls(tcp, server, &[b"http/1.1"]).await?;
            let (resp, reusable) =
                exchange_doh_http1_stream(&mut tls, server, port, path, wire_query).await?;
            if reusable {
                self.return_pooled_tls(pool_key, tls);
            }
            Ok(resp)
        }
    }
}

#[async_trait]
impl DnsUpstreamResolver for UnifiedDnsUpstreamResolver {
    async fn exchange(
        &self,
        server: &DnsServerSpec,
        wire_query: &[u8],
        domain_resolver: Option<&DnsServerSpec>,
    ) -> anyhow::Result<Vec<u8>> {
        self.maybe_flush_on_network_change();
        match server {
            DnsServerSpec::Local { .. } => self.exchange_local(wire_query).await,
            DnsServerSpec::Udp {
                server,
                server_port,
                detour,
                ..
            } => {
                // When a UDP upstream is detoured through an external L4 proxy, upgrade to RFC 1035
                // DNS-over-TCP so it works reliably across all proxy protocols without UDP relay.
                if let Some(detour_tag) = detour.as_deref().filter(|s| !s.trim().is_empty()) {
                    match self.router.resolve_group_or_endpoint(detour_tag, None) {
                        PolicyDecision::Reject { .. } => {
                            bail!("DNS UDP upstream detour '{detour_tag}' resolved to REJECT");
                        }
                        PolicyDecision::Endpoint { endpoint, .. }
                            if endpoint.external.is_some() || {
                                #[cfg(feature = "reality")]
                                {
                                    endpoint.kind == vela_routing::OutboundKind::VelaNative
                                        && self
                                            .native_l3
                                            .as_ref()
                                            .is_some_and(|p| p.has_endpoint(&endpoint.id))
                                }
                                #[cfg(not(feature = "reality"))]
                                {
                                    false
                                }
                            } =>
                        {
                            let mut stream = self
                                .dial_tcp_with_detour(
                                    server,
                                    *server_port,
                                    Some(detour_tag),
                                    domain_resolver,
                                )
                                .await?;
                            return exchange_dns_tcp_stream(&mut stream, wire_query).await;
                        }
                        _ => {}
                    }
                }
                let addrs = self
                    .resolve_server_addrs(server, *server_port, domain_resolver)
                    .await?;
                self.exchange_udp_race(&addrs, wire_query).await
            }
            DnsServerSpec::Tls {
                server,
                server_port,
                detour,
                ..
            } => {
                self.exchange_dot(
                    server,
                    *server_port,
                    detour.as_deref(),
                    domain_resolver,
                    wire_query,
                )
                .await
            }
            DnsServerSpec::Https {
                server,
                server_port,
                path,
                detour,
                ..
            } => {
                self.exchange_doh(
                    server,
                    *server_port,
                    path,
                    detour.as_deref(),
                    domain_resolver,
                    wire_query,
                )
                .await
            }
            _ => bail!("unsupported upstream server variant for network exchange"),
        }
    }
}

/// RFC 1035 / RFC 7858 DNS-over-TCP / DoT 2-byte big-endian length-prefixed wire exchange.
async fn exchange_dns_tcp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire_query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if wire_query.len() > MAX_DNS_TCP_FRAME {
        bail!("DNS query exceeds 65535-byte TCP frame limit");
    }
    tokio::time::timeout(DNS_IO_TIMEOUT, async {
        let mut frame = Vec::with_capacity(2 + wire_query.len());
        frame.extend_from_slice(&(wire_query.len() as u16).to_be_bytes());
        frame.extend_from_slice(wire_query);
        stream.write_all(&frame).await?;
        stream.flush().await?;

        let mut len_hdr = [0u8; 2];
        stream.read_exact(&mut len_hdr).await?;
        let resp_len = u16::from_be_bytes(len_hdr) as usize;
        if resp_len == 0 {
            bail!("empty DNS TCP/DoT response");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, anyhow::Error>(resp)
    })
    .await
    .context("DNS TCP/DoT exchange timed out")?
}

/// RFC 8484 DoH HTTP/1.1 POST (`application/dns-message`) wire exchange with Keep-Alive reuse.
/// Returns `(dns_wire_response, stream_reusable)`.
#[cfg(feature = "dns-tls")]
async fn exchange_doh_http1_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server: &str,
    port: u16,
    path: &str,
    wire_query: &[u8],
) -> anyhow::Result<(Vec<u8>, bool)> {
    let trimmed = server.trim().trim_start_matches('[').trim_end_matches(']');
    let host_part = if trimmed.contains(':') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_owned()
    };
    let host_hdr = if port == 443 {
        host_part
    } else {
        format!("{host_part}:{port}")
    };
    let req_path = if path.trim().is_empty() {
        "/dns-query".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };

    tokio::time::timeout(DNS_IO_TIMEOUT, async {
        let header = format!(
            "POST {req_path} HTTP/1.1\r\n\
             Host: {host_hdr}\r\n\
             Content-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n\
             Content-Length: {}\r\n\
             User-Agent: Vela/3.0\r\n\
             Connection: keep-alive\r\n\r\n",
            wire_query.len()
        );
        let mut req_buf = Vec::with_capacity(header.len() + wire_query.len());
        req_buf.extend_from_slice(header.as_bytes());
        req_buf.extend_from_slice(wire_query);
        stream.write_all(&req_buf).await?;
        stream.flush().await?;

        // Read HTTP response headers up to `\r\n\r\n`.
        let mut raw = Vec::with_capacity(2048);
        let mut chunk = [0u8; 2048];
        let header_end = loop {
            if let Some(pos) = find_crlf_crlf(&raw) {
                break pos;
            }
            if raw.len() > MAX_DOH_HEADER_BYTES {
                bail!("DoH response headers exceed limit");
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                bail!("DoH upstream closed before HTTP response headers completed");
            }
            raw.extend_from_slice(&chunk[..n]);
        };

        let header_text = std::str::from_utf8(&raw[..header_end])
            .context("DoH response headers are not valid UTF-8")?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().context("missing DoH HTTP status line")?;
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .context("invalid DoH HTTP status line")?;
        if status_code != 200 {
            bail!("DoH upstream returned HTTP {status_code}");
        }

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut connection_close = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let name_lc = name.trim().to_ascii_lowercase();
                let val_trimmed = val.trim();
                if name_lc == "content-length" {
                    content_length = val_trimmed.parse::<usize>().ok();
                } else if name_lc == "transfer-encoding"
                    && val_trimmed.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if name_lc == "connection"
                    && val_trimmed.to_ascii_lowercase().contains("close")
                {
                    connection_close = true;
                }
            }
        }

        let mut body = raw.split_off(header_end + 4);
        if is_chunked {
            while body.len() <= MAX_DNS_TCP_FRAME * 2 {
                if let Some(decoded) = try_decode_chunked(&body)? {
                    return Ok((decoded, !connection_close));
                }
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            let decoded = try_decode_chunked(&body)?
                .ok_or_else(|| anyhow::anyhow!("incomplete chunked DoH response"))?;
            Ok((decoded, !connection_close))
        } else if let Some(cl) = content_length {
            if cl == 0 || cl > MAX_DNS_TCP_FRAME {
                bail!("invalid DoH Content-Length {cl}");
            }
            if body.len() < cl {
                let remaining = cl - body.len();
                let start = body.len();
                body.resize(cl, 0);
                stream
                    .read_exact(&mut body[start..start + remaining])
                    .await?;
            } else {
                body.truncate(cl);
            }
            Ok((body, !connection_close))
        } else {
            while body.len() < MAX_DNS_TCP_FRAME {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                let keep = n.min(MAX_DNS_TCP_FRAME - body.len());
                body.extend_from_slice(&chunk[..keep]);
            }
            if body.is_empty() {
                bail!("empty DoH response body");
            }
            Ok((body, false))
        }
    })
    .await
    .context("DoH HTTPS exchange timed out")?
}

#[cfg(feature = "dns-tls")]
fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(feature = "dns-tls")]
fn try_decode_chunked(buf: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line =
            std::str::from_utf8(&buf[pos..pos + rel_end]).context("invalid chunked size header")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(size_hex, 16).context("invalid hex chunk size in DoH body")?;
        pos += rel_end + 2;
        if chunk_size == 0 {
            if buf.len() >= pos + 2 && &buf[pos..pos + 2] == b"\r\n" {
                return Ok(Some(out));
            }
            // Wait for final CRLF (or trailing headers ending in CRLF CRLF).
            if buf[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out
            .len()
            .checked_add(chunk_size)
            .is_none_or(|n| n > MAX_DNS_TCP_FRAME)
        {
            bail!("chunked DoH payload exceeds 65535 bytes");
        }
        let Some(chunk_end) = pos.checked_add(chunk_size) else {
            bail!("chunked DoH chunk size overflow");
        };
        let Some(next_pos) = chunk_end.checked_add(2) else {
            bail!("chunked DoH chunk end overflow");
        };
        if buf.len() < next_pos {
            return Ok(None);
        }
        if &buf[chunk_end..next_pos] != b"\r\n" {
            bail!("malformed DoH chunk delimiter");
        }
        out.extend_from_slice(&buf[pos..chunk_end]);
        pos = next_pos;
    }
}

fn is_forbidden_local_dns_upstream(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if canonical.is_loopback() || canonical.is_unspecified() {
        return true;
    }
    match canonical {
        IpAddr::V4(v4) => v4 == std::net::Ipv4Addr::new(172, 19, 0, 2),
        IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
    }
}

/// Dynamically discover OS-configured local DNS servers (IPv4 & IPv6, zero hardcoding).
fn discover_system_nameservers() -> Vec<SocketAddr> {
    {
        let override_ns = PLATFORM_SYSTEM_NAMESERVERS.lock();
        if !override_ns.is_empty() {
            return override_ns.clone();
        }
    }

    let mut all = Vec::new();

    #[cfg(feature = "dns-resolver")]
    if let Ok((cfg, _)) = hickory_resolver::system_conf::read_system_conf() {
        for ns in cfg.name_servers() {
            let addr = ns.socket_addr;
            if !addr.ip().is_unspecified() && !all.contains(&addr) {
                all.push(addr);
            }
        }
    }

    #[cfg(unix)]
    if all.is_empty() {
        if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
            for addr in parse_resolv_conf_nameservers(&content) {
                if !all.contains(&addr) {
                    all.push(addr);
                }
            }
        }
    }

    // Exclude loopback and Vela's own virtual proxy DNS IPs so local port-53 hijacking
    // never loops back onto itself.
    let usable: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| !is_forbidden_local_dns_upstream(a.ip()))
        .collect();
    if !usable.is_empty() {
        return usable;
    }

    // On Linux hosts using systemd-resolved (`/etc/resolv.conf` points to 127.0.0.53),
    // read the real upstream DHCP/LAN DNS list from `/run/systemd/resolve/resolv.conf`.
    #[cfg(target_os = "linux")]
    if let Ok(content) = std::fs::read_to_string("/run/systemd/resolve/resolv.conf") {
        let real_upstream: Vec<SocketAddr> = parse_resolv_conf_nameservers(&content)
            .into_iter()
            .filter(|a| !is_forbidden_local_dns_upstream(a.ip()))
            .collect();
        if !real_upstream.is_empty() {
            return real_upstream;
        }
    }

    // Never fall back to loopback/virtual-proxy nameservers (causes self-loop).
    Vec::new()
}

fn parse_resolv_conf_nameservers(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(token) = parts.next() else {
            continue;
        };
        // Strip IPv6 zone index (`fe80::1%eth0`) before parsing.
        let ip_str = token.split('%').next().unwrap_or(token);
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if !ip.is_unspecified() {
                let addr = SocketAddr::new(ip, 53);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use vela_routing::{
        DnsConfigSpec, DnsMode, DnsRouter, OutboundEndpointSpec, OutboundKind, PolicyGroupKind,
        PolicyGroupSpec, ProxyPolicyBundle,
    };

    #[test]
    fn parses_resolv_conf_ipv4_and_ipv6_with_comments_and_dedup() {
        let sample = "\
            # comment line\n\
            nameserver 192.0.2.53\n\
            nameserver 2400:3200::1 ; inline comment\n\
            nameserver 192.0.2.53\n\
            nameserver 0.0.0.0\n\
            nameserver fe80::1%eth0\n\
        ";
        let got = parse_resolv_conf_nameservers(sample);
        assert_eq!(
            got,
            vec![
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "[2400:3200::1]:53".parse::<SocketAddr>().unwrap(),
                "[fe80::1]:53".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    async fn spawn_mock_udp_and_tcp_dns(
        bind_ip: IpAddr,
        reply_ip: IpAddr,
        set_tc_on_udp: bool,
    ) -> SocketAddr {
        let tcp_listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
            .await
            .unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let udp_sock = UdpSocket::bind(addr).await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp_sock.recv_from(&mut buf).await {
                let mut resp = build_ip_response_from_query(&buf[..n], &[reply_ip], 60).unwrap();
                if set_tc_on_udp && resp.len() >= 3 {
                    resp[2] |= 0x02; // Set TC=1 bit to trigger RFC 1035 TCP retry.
                }
                let _ = udp_sock.send_to(&resp, from).await;
            }
        });

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut len_hdr = [0u8; 2];
                    if stream.read_exact(&mut len_hdr).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_hdr) as usize;
                    let mut q = vec![0u8; qlen];
                    if stream.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    let resp = build_ip_response_from_query(&q, &[reply_ip], 120).unwrap();
                    let mut out = Vec::with_capacity(2 + resp.len());
                    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp);
                    let _ = stream.write_all(&out).await;
                    let _ = stream.flush().await;
                });
            }
        });

        addr
    }

    #[tokio::test]
    async fn udp_and_local_resolver_work_dual_stack_with_tc_tcp_fallback() {
        let v4_reply: IpAddr = "93.184.216.34".parse().unwrap();
        let v6_reply: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();

        let ns_v4 = spawn_mock_udp_and_tcp_dns("127.0.0.1".parse().unwrap(), v4_reply, true).await;
        let ns_v6 = spawn_mock_udp_and_tcp_dns("::1".parse().unwrap(), v6_reply, false).await;

        let policy_router = Arc::new(PolicyRouter::new());
        let mut resolver = UnifiedDnsUpstreamResolver::new(policy_router);
        resolver.local_servers_override = Some(vec![ns_v4]);

        // 1. Local resolver over IPv4 triggers TC=1 -> seamlessly retries over TCP!
        let q_v4 = build_query_wire("example.com", false).unwrap();
        let r_local = resolver
            .exchange(
                &DnsServerSpec::Local {
                    tag: "local".into(),
                },
                &q_v4,
                None,
            )
            .await
            .unwrap();
        assert_eq!(r_local[2] & 0x02, 0, "TCP fallback response must have TC=0");
        assert_eq!(extract_response_ips(&r_local), vec![v4_reply]);

        // 2. UDP resolver over IPv6 `[::1]`
        let q_v6 = build_query_wire("example.com", true).unwrap();
        let r_udp_v6 = resolver
            .exchange(
                &DnsServerSpec::Udp {
                    tag: "udp-v6".into(),
                    server: "::1".into(),
                    server_port: ns_v6.port(),
                    detour: None,
                },
                &q_v6,
                None,
            )
            .await
            .unwrap();
        assert_eq!(extract_response_ips(&r_udp_v6), vec![v6_reply]);
    }

    #[cfg(all(feature = "dns-tls", feature = "websocket"))]
    fn make_test_tls_pair(san: &[&str]) -> (Arc<tokio_rustls::TlsAcceptor>, Arc<TlsConnector>) {
        let cert = rcgen::generate_simple_self_signed(
            san.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::from(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"dot".to_vec(), b"http/1.1".to_vec()];

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"dot".to_vec(), b"http/1.1".to_vec()];

        (
            Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))),
            Arc::new(TlsConnector::from(Arc::new(client_cfg))),
        )
    }

    #[cfg(all(feature = "dns-tls", feature = "websocket"))]
    #[tokio::test]
    async fn dot_and_doh_work_dual_stack_with_bootstrap_and_chunked_encoding() {
        let (acceptor, client_connector) =
            make_test_tls_pair(&["dot.test.internal", "127.0.0.1", "::1"]);

        // 1. Mock DoT server on IPv4 (127.0.0.1)
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_port = dot_listener.local_addr().unwrap().port();
        let dot_reply: IpAddr = "1.1.1.1".parse().unwrap();
        let dot_acc = acceptor.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = dot_listener.accept().await {
                let acc = dot_acc.clone();
                tokio::spawn(async move {
                    let mut tls = acc.accept(tcp).await.unwrap();
                    let mut len_hdr = [0u8; 2];
                    tls.read_exact(&mut len_hdr).await.unwrap();
                    let mut q = vec![0u8; u16::from_be_bytes(len_hdr) as usize];
                    tls.read_exact(&mut q).await.unwrap();
                    let resp = build_ip_response_from_query(&q, &[dot_reply], 60).unwrap();
                    let mut out = Vec::with_capacity(2 + resp.len());
                    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp);
                    tls.write_all(&out).await.unwrap();
                    tls.flush().await.unwrap();
                });
            }
        });

        // 2. Mock bootstrap UDP DNS server resolving `dot.test.internal` -> `127.0.0.1`
        let boot_addr = spawn_mock_udp_and_tcp_dns(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .await;

        // 3. Mock DoH server on IPv6 (`[::1]`) returning `Transfer-Encoding: chunked`
        let doh_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let doh_port = doh_listener.local_addr().unwrap().port();
        let doh_reply: IpAddr = "2606:4700:4700::1001".parse().unwrap();
        let doh_acc = acceptor.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = doh_listener.accept().await {
                let acc = doh_acc.clone();
                tokio::spawn(async move {
                    let mut tls = acc.accept(tcp).await.unwrap();
                    let mut req = Vec::new();
                    let mut buf = [0u8; 2048];
                    let hdr_end = loop {
                        let n = tls.read(&mut buf).await.unwrap();
                        req.extend_from_slice(&buf[..n]);
                        if let Some(pos) = find_crlf_crlf(&req) {
                            break pos;
                        }
                    };
                    let hdr_str = std::str::from_utf8(&req[..hdr_end]).unwrap();
                    assert!(hdr_str.starts_with("POST /dns-query HTTP/1.1"));
                    let cl: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap();
                    let mut body = req.split_off(hdr_end + 4);
                    while body.len() < cl {
                        let n = tls.read(&mut buf).await.unwrap();
                        body.extend_from_slice(&buf[..n]);
                    }
                    let dns_resp =
                        build_ip_response_from_query(&body[..cl], &[doh_reply], 60).unwrap();
                    let split = dns_resp.len() / 2;
                    let mut http_resp = Vec::new();
                    http_resp.extend_from_slice(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n",
                    );
                    http_resp.extend_from_slice(format!("{:x}\r\n", split).as_bytes());
                    http_resp.extend_from_slice(&dns_resp[..split]);
                    http_resp.extend_from_slice(b"\r\n");
                    http_resp
                        .extend_from_slice(format!("{:x}\r\n", dns_resp.len() - split).as_bytes());
                    http_resp.extend_from_slice(&dns_resp[split..]);
                    http_resp.extend_from_slice(b"\r\n0\r\n\r\n");
                    tls.write_all(&http_resp).await.unwrap();
                    tls.flush().await.unwrap();
                });
            }
        });

        let policy_router = Arc::new(PolicyRouter::new());
        let mut resolver = UnifiedDnsUpstreamResolver::new(policy_router);
        resolver.tls_connector_override = Some(client_connector);

        let boot_spec = DnsServerSpec::Udp {
            tag: "boot".into(),
            server: "127.0.0.1".into(),
            server_port: boot_addr.port(),
            detour: None,
        };

        // Test DoT via bootstrap domain lookup (`dot.test.internal` -> `127.0.0.1`).
        let q_v4 = build_query_wire("cloudflare.com", false).unwrap();
        let r_dot = resolver
            .exchange(
                &DnsServerSpec::Tls {
                    tag: "dot-test".into(),
                    server: "dot.test.internal".into(),
                    server_port: dot_port,
                    detour: None,
                    domain_resolver: Some("boot".into()),
                },
                &q_v4,
                Some(&boot_spec),
            )
            .await
            .unwrap();
        assert_eq!(extract_response_ips(&r_dot), vec![dot_reply]);

        // Test DoH over IPv6 `[::1]` with chunked Transfer-Encoding!
        let q_v6 = build_query_wire("cloudflare.com", true).unwrap();
        let r_doh = resolver
            .exchange(
                &DnsServerSpec::Https {
                    tag: "doh-v6".into(),
                    server: "::1".into(),
                    server_port: doh_port,
                    path: "/dns-query".into(),
                    detour: None,
                    domain_resolver: None,
                },
                &q_v6,
                None,
            )
            .await
            .unwrap();
        assert_eq!(extract_response_ips(&r_doh), vec![doh_reply]);
    }

    #[cfg(feature = "proxy-compat")]
    #[tokio::test]
    async fn detour_tunnels_native_real_ip_dns_through_external_shadowsocks_outbound() {
        use vela_proxy_compat::outbound::ShadowsocksStream;
        use vela_routing::{ExternalOutboundConfig, ProtocolSpec, TransportSpec};

        // 1. Downstream TCP DNS server returning clean unpolluted IP.
        let clean_ip: IpAddr = "142.250.190.78".parse().unwrap();
        let dns_addr =
            spawn_mock_udp_and_tcp_dns("127.0.0.1".parse().unwrap(), clean_ip, false).await;

        // 2. Local Shadowsocks AEAD proxy server accepting client connection and forwarding to target.
        let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_port = ss_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = ss_listener.accept().await.unwrap();
            let mut ss =
                ShadowsocksStream::connect(Box::new(tcp), "aes-256-gcm", "test-detour-pass")
                    .unwrap();
            // Decode SOCKS5-style ATYP target header (0x01 IPv4 + 4B IP + 2B port).
            let mut atyp = [0u8; 1];
            ss.read_exact(&mut atyp).await.unwrap();
            assert_eq!(atyp[0], 0x01);
            let mut ip_port = [0u8; 6];
            ss.read_exact(&mut ip_port).await.unwrap();
            let dst = SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(
                    ip_port[0], ip_port[1], ip_port[2], ip_port[3],
                )),
                u16::from_be_bytes([ip_port[4], ip_port[5]]),
            );
            assert_eq!(dst, dns_addr);
            let mut upstream = tokio::net::TcpStream::connect(dst).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut ss, &mut upstream).await;
        });

        // 3. Wire PolicyRouter ("PROXY" -> local SS node) + DnsRouter (RealIP mode + detour="PROXY").
        let policy_router = Arc::new(PolicyRouter::new());
        let mut bundle = ProxyPolicyBundle::default();
        bundle.enabled = true;
        bundle.endpoints = vec![OutboundEndpointSpec {
            id: "ss-hk".into(),
            name: "SS HK".into(),
            kind: OutboundKind::External,
            region: "HK".into(),
            tags: Vec::new(),
            native_peer_ip: None,
            native_member_id: None,
            source_network_id: None,
            source_network_name: None,
            native_l3: None,
            external: Some(ExternalOutboundConfig {
                server: "127.0.0.1".into(),
                port: ss_port,
                transport: TransportSpec::default(),
                protocol: ProtocolSpec::Shadowsocks {
                    method: "aes-256-gcm".into(),
                    password: "test-detour-pass".into(),
                },
                udp: false,
            }),
            weight: 1,
            enabled: true,
        }];
        bundle.groups = vec![PolicyGroupSpec {
            name: "PROXY".into(),
            kind: PolicyGroupKind::Select,
            candidates: vec!["ss-hk".into()],
            filter: None,
            default_target: Some("ss-hk".into()),
            probe_url: vela_routing::default_probe_url(),
            probe_interval_secs: 300,
            latency_threshold_ms: 200,
            tolerance_ms: 0,
            region_priority: Vec::new(),
        }];
        policy_router.apply_bundle(bundle, &std::collections::HashMap::new());

        let dns_router = DnsRouter::new();
        dns_router.set_upstream_resolver(Some(Arc::new(UnifiedDnsUpstreamResolver::new(
            policy_router,
        ))));
        let mut dns_cfg = DnsConfigSpec::default();
        dns_cfg.mode = DnsMode::RealIp;
        dns_cfg.servers = vec![DnsServerSpec::Udp {
            tag: "proxy-dns".into(),
            server: "127.0.0.1".into(),
            server_port: dns_addr.port(),
            detour: Some("PROXY".into()),
        }];
        dns_cfg.rules.clear();
        dns_cfg.final_server = "proxy-dns".into();
        dns_router.apply_config(dns_cfg, &std::collections::HashMap::new(), &[]);

        let q = build_query_wire("www.youtube.com", false).unwrap();
        let resp = dns_router.handle_wire_query(&q).await.unwrap();
        assert_eq!(extract_response_ips(&resp), vec![clean_ip]);
        assert_eq!(
            dns_router.lookup_domain_by_ip(clean_ip).as_deref(),
            Some("www.youtube.com")
        );
    }

    #[cfg(feature = "dns-tls")]
    #[tokio::test]
    async fn doh_pool_reuses_keepalive_tls_connection_across_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut cli_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client_connector = Arc::new(TlsConnector::from(Arc::new(cli_cfg)));

        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let doh_reply: IpAddr = "8.8.4.4".parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        // Serve multiple sequential Keep-Alive HTTP/1.1 DoH POSTs on the same TLS stream.
                        let header_end = loop {
                            if let Some(pos) = find_crlf_crlf(&buf) {
                                break pos;
                            }
                            let Ok(n) = tls.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let hdr_str = std::str::from_utf8(&buf[..header_end]).unwrap();
                        let cl: usize = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = header_end + 4;
                        while buf.len() < body_start + cl {
                            let Ok(n) = tls.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let wire_q = buf[body_start..body_start + cl].to_vec();
                        buf.drain(..body_start + cl);
                        let dns_resp =
                            build_ip_response_from_query(&wire_q, &[doh_reply], 60).unwrap();
                        let mut resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            dns_resp.len()
                        )
                        .into_bytes();
                        resp.extend_from_slice(&dns_resp);
                        if tls.write_all(&resp).await.is_err() || tls.flush().await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let policy_router = Arc::new(PolicyRouter::new());
        let mut resolver = UnifiedDnsUpstreamResolver::new(policy_router);
        resolver.tls_connector_override = Some(client_connector);

        let spec = DnsServerSpec::Https {
            tag: "doh-keepalive".into(),
            server: "127.0.0.1".into(),
            server_port: doh_port,
            path: "/dns-query".into(),
            detour: None,
            domain_resolver: None,
        };
        for domain in ["one.example.com", "two.example.com", "three.example.com"] {
            let q = build_query_wire(domain, false).unwrap();
            let r = resolver.exchange(&spec, &q, None).await.unwrap();
            assert_eq!(extract_response_ips(&r), vec![doh_reply]);
        }
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "expected all 3 DoH queries to reuse a single Keep-Alive TLS connection"
        );
    }

    #[cfg(feature = "dns-tls")]
    #[test]
    fn doh_chunked_decoder_rejects_usize_max_overflow_without_panic() {
        let crafted = format!("1\r\nA\r\n{:x}\r\n", usize::MAX);
        let res = try_decode_chunked(crafted.as_bytes());
        assert!(res.is_err(), "expected overflow error, got {res:?}");
    }

    #[test]
    fn forbidden_local_dns_upstreams_exclude_loopback_and_proxy_virtual_dns() {
        assert!(is_forbidden_local_dns_upstream(
            "127.0.0.1".parse().unwrap()
        ));
        assert!(is_forbidden_local_dns_upstream(
            "127.0.0.53".parse().unwrap()
        ));
        assert!(is_forbidden_local_dns_upstream("::1".parse().unwrap()));
        assert!(is_forbidden_local_dns_upstream(
            "172.19.0.2".parse().unwrap()
        ));
        assert!(is_forbidden_local_dns_upstream(
            "fdfe:dcba:9876::2".parse().unwrap()
        ));
        assert!(!is_forbidden_local_dns_upstream(
            "223.5.5.5".parse().unwrap()
        ));
        assert!(!is_forbidden_local_dns_upstream(
            "2400:3200::1".parse().unwrap()
        ));
    }
}
