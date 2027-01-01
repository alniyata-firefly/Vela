//! Unified sing-box 1.12+ style `DnsRouter` supporting `MagicDns`, `Local`, `Udp`, `Tls`,
//! `Https`, `FakeIp`, `Reject`, `Predefined`, `reverse_mapping`, and response-IP anti-poisoning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use wildmatch::WildMatch;

use crate::dns::fakeip::FakeIpPool;
use crate::model::{
    DnsAction, DnsConfigSpec, DnsGroupStrategy, DnsMode, DnsRuleSpec, DnsServerSpec,
};
use crate::rules::matcher::{CompiledRuleSet, DomainMatcher, IpCidrMatcher};
use crate::rules::srs::{RuleSetData, normalize_domain};

/// Hook into Vela's existing MagicDNS authority (`*.et.net` / custom `tld_dns_zone`).
#[async_trait]
pub trait MagicDnsUpstream: Send + Sync + 'static {
    async fn resolve_wire(&self, wire_query: &[u8]) -> Option<Vec<u8>>;
    fn owns_domain(&self, domain: &str) -> bool;
}

/// Platform-provided upstream DNS resolver supporting `detour` (direct, mesh, or proxy group).
#[async_trait]
pub trait DnsUpstreamResolver: Send + Sync + 'static {
    async fn exchange(
        &self,
        server: &DnsServerSpec,
        wire_query: &[u8],
        domain_resolver: Option<&DnsServerSpec>,
    ) -> anyhow::Result<Vec<u8>>;
}

struct FakeIpFilterMatcher {
    domains: DomainMatcher,
    wildcards: Vec<WildMatch>,
}

impl FakeIpFilterMatcher {
    fn from_patterns(patterns: &[String]) -> Self {
        let mut domains = DomainMatcher::default();
        let mut wildcards = Vec::new();
        for raw in patterns {
            let p = raw.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(suffix) = p.strip_prefix("+.").or_else(|| p.strip_prefix('.')) {
                if suffix.contains('*') || suffix.contains('?') {
                    wildcards.push(WildMatch::new(&suffix.to_ascii_lowercase()));
                } else {
                    domains.add_suffix(suffix);
                }
            } else if p.contains('*') || p.contains('?') {
                wildcards.push(WildMatch::new(&p.to_ascii_lowercase()));
            } else {
                domains.add_exact(p);
            }
        }
        domains.finalize();
        Self { domains, wildcards }
    }

    fn matches(&self, qname: &str) -> bool {
        if self.domains.matches(qname) {
            return true;
        }
        if self.wildcards.is_empty() {
            return false;
        }
        let norm = normalize_domain(qname);
        self.wildcards.iter().any(|wm| wm.matches(&norm))
    }
}

struct CompiledDnsRule {
    domains: DomainMatcher,
    rule_sets: Vec<String>,
    query_types: Vec<RecordType>,
    invert: bool,
    has_domain_constraint: bool,
    action: DnsAction,
    server: Option<String>,
    has_expect_ips: bool,
    expect_ips: IpCidrMatcher,
    expect_rule_sets: Vec<String>,
}

struct CompiledDnsConfig {
    spec: DnsConfigSpec,
    servers: HashMap<String, DnsServerSpec>,
    rules: Vec<CompiledDnsRule>,
    rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
    fakeip: Option<Arc<FakeIpPool>>,
    fakeip_v4_cfg: Option<Ipv4Cidr>,
    fakeip_v6_cfg: Option<Ipv6Cidr>,
    fake_ip_filter: FakeIpFilterMatcher,
    magic_dns_tag: Option<String>,
    bootstrap_domains: DomainMatcher,
}

struct CachedDnsEntry {
    wire: Vec<u8>,
    expires_at: Instant,
}

struct InFlightDnsQuery {
    notify: tokio::sync::Notify,
    result: parking_lot::Mutex<Option<Result<Vec<u8>, String>>>,
}

struct InFlightGuard<'a> {
    map: &'a DashMap<(String, RecordType), Arc<InFlightDnsQuery>>,
    key: (String, RecordType),
    entry: Arc<InFlightDnsQuery>,
    completed: bool,
}

impl<'a> InFlightGuard<'a> {
    fn finish(mut self, res: Result<Vec<u8>, String>) {
        *self.entry.result.lock() = Some(res);
        self.map.remove(&self.key);
        self.entry.notify.notify_waiters();
        self.completed = true;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            *self.entry.result.lock() = Some(Err("DNS singleflight leader cancelled".to_owned()));
            self.map.remove(&self.key);
            self.entry.notify.notify_waiters();
        }
    }
}

const DNS_CACHE_MAX_ENTRIES: usize = 16_384;

static DNS_CACHE_NETWORK_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Invalidate wire-response caches across all `DnsRouter` instances (e.g., on Wi-Fi <-> 5G switch).
pub fn invalidate_all_dns_router_caches() {
    DNS_CACHE_NETWORK_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Release);
}

pub struct DnsRouter {
    compiled: ArcSwap<CompiledDnsConfig>,
    magic_dns: ArcSwap<Option<Arc<dyn MagicDnsUpstream>>>,
    extra_magic_zones: ArcSwap<Vec<String>>,
    upstream: ArcSwap<Option<Arc<dyn DnsUpstreamResolver>>>,
    /// RealIP -> Domain reverse mapping (sing-box `reverse_mapping`).
    reverse_map: DashMap<IpAddr, String>,
    /// TTL-bounded positive/negative wire-response cache for real upstream DNS queries.
    response_cache: DashMap<(String, RecordType), CachedDnsEntry>,
    /// Separate cache exclusively for `resolve_real_ips` so L3 NAT / SOCKS5 real-IP lookups
    /// never poison `handle_wire_query` responses (e.g. overriding FakeIP or DNS rules).
    real_ip_cache: DashMap<(String, RecordType), CachedDnsEntry>,
    /// Singleflight deduplication map for concurrent identical `(qname, qtype)` upstream queries.
    in_flight: DashMap<(String, RecordType), Arc<InFlightDnsQuery>>,
    observed_network_epoch: std::sync::atomic::AtomicU64,
}

impl Default for DnsRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsRouter {
    pub fn new() -> Self {
        let compiled =
            compile_dns_config_shared(DnsConfigSpec::default(), &HashMap::new(), &[], None);
        Self {
            compiled: ArcSwap::from_pointee(compiled),
            magic_dns: ArcSwap::from_pointee(None),
            extra_magic_zones: ArcSwap::from_pointee(Vec::new()),
            upstream: ArcSwap::from_pointee(None),
            reverse_map: DashMap::new(),
            response_cache: DashMap::new(),
            real_ip_cache: DashMap::new(),
            in_flight: DashMap::new(),
            observed_network_epoch: std::sync::atomic::AtomicU64::new(
                DNS_CACHE_NETWORK_EPOCH.load(std::sync::atomic::Ordering::Acquire),
            ),
        }
    }

    #[inline]
    fn maybe_flush_on_network_change(&self) {
        let global = DNS_CACHE_NETWORK_EPOCH.load(std::sync::atomic::Ordering::Acquire);
        if self
            .observed_network_epoch
            .load(std::sync::atomic::Ordering::Relaxed)
            != global
        {
            self.observed_network_epoch
                .store(global, std::sync::atomic::Ordering::Relaxed);
            self.response_cache.clear();
            self.real_ip_cache.clear();
        }
    }

    pub fn set_magic_dns_upstream(&self, upstream: Option<Arc<dyn MagicDnsUpstream>>) {
        self.magic_dns.store(Arc::new(upstream));
    }

    /// Hot-update active Mesh MagicDNS zones discovered from `MeshTopologyBridge`.
    /// Domains under these zones ALWAYS take priority over proxy rules and NEVER receive FakeIP.
    pub fn update_magic_dns_zones(&self, zones: Vec<String>) {
        let normalized: Vec<String> = zones
            .into_iter()
            .map(|z| z.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|z| !z.is_empty())
            .collect();
        let prev = self.extra_magic_zones.load();
        if **prev != normalized {
            self.extra_magic_zones.store(Arc::new(normalized));
            self.response_cache.clear();
            self.real_ip_cache.clear();
        }
    }

    fn matches_extra_magic_zone(&self, qname: &str) -> bool {
        let zones = self.extra_magic_zones.load();
        zones.iter().any(|zone| {
            qname == zone.as_str()
                || (qname.len() > zone.len()
                    && qname.ends_with(zone.as_str())
                    && qname.as_bytes()[qname.len() - zone.len() - 1] == b'.')
        })
    }

    pub fn set_upstream_resolver(&self, resolver: Option<Arc<dyn DnsUpstreamResolver>>) {
        self.upstream.store(Arc::new(resolver));
    }

    pub fn apply_config(
        &self,
        spec: DnsConfigSpec,
        rule_sets: &HashMap<String, RuleSetData>,
        bootstrap_domains: &[String],
    ) {
        let mut shared = HashMap::with_capacity(rule_sets.len());
        for (tag, data) in rule_sets {
            shared.insert(tag.clone(), Arc::new(CompiledRuleSet::from_data(data)));
        }
        self.apply_config_compiled(spec, &shared, bootstrap_domains);
    }

    pub fn apply_config_compiled(
        &self,
        spec: DnsConfigSpec,
        compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
        bootstrap_domains: &[String],
    ) {
        let prev_fakeip = self.compiled.load().fakeip.clone();
        let compiled = compile_dns_config_shared(
            spec,
            compiled_rule_sets,
            bootstrap_domains,
            prev_fakeip.as_ref(),
        );
        self.compiled.store(Arc::new(compiled));
        self.response_cache.clear();
        self.real_ip_cache.clear();
    }

    pub fn mode(&self) -> DnsMode {
        self.compiled.load().spec.mode
    }

    pub fn fakeip_pool(&self) -> Option<Arc<FakeIpPool>> {
        self.compiled.load().fakeip.clone()
    }

    /// Return the configured FakeIP IPv4/IPv6 CIDR ranges (from active pool or DNS server spec).
    pub fn fakeip_ranges(&self) -> (Option<Ipv4Cidr>, Option<Ipv6Cidr>) {
        let compiled = self.compiled.load();
        if let Some(pool) = &compiled.fakeip {
            return (Some(pool.inet4_cidr()), Some(pool.inet6_cidr()));
        }
        (compiled.fakeip_v4_cfg, compiled.fakeip_v6_cfg)
    }

    /// Resolve real IPv4 or IPv6 addresses via configured non-FakeIP upstream servers
    /// (bypassing FakeIP rules, used by native L3 NAT and direct host resolution).
    pub async fn resolve_real_ips(&self, domain: &str, want_ipv6: bool) -> Vec<IpAddr> {
        let qname = normalize_domain(domain);
        let qtype = if want_ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        };
        let Ok(name) = Name::from_utf8(format!("{qname}.")) else {
            return Vec::new();
        };
        let mut request = Message::new();
        request.set_id(0x5645);
        request.set_recursion_desired(true);
        request.add_query(Query::query(name, qtype));
        let Ok(wire_query) = request.to_vec() else {
            return Vec::new();
        };

        // MagicDNS always takes priority for internal Mesh domains and must never leak to
        // public upstream resolvers on NXDOMAIN / empty answers.
        let is_extra_magic = self.matches_extra_magic_zone(&qname);
        if let Some(magic) = self.magic_dns.load().as_ref() {
            if magic.owns_domain(&qname) || is_extra_magic {
                if let Some(resp) = magic.resolve_wire(&wire_query).await {
                    if let Ok(msg) = Message::from_vec(&resp) {
                        let ips = extract_answer_ips(&msg);
                        if !ips.is_empty() {
                            return ips;
                        }
                    }
                }
                return Vec::new();
            }
        }

        self.maybe_flush_on_network_change();
        let now = Instant::now();
        if let Some(cached) = self.real_ip_cache.get(&(qname.clone(), qtype)) {
            if cached.expires_at > now {
                if let Ok(msg) = Message::from_vec(&cached.wire) {
                    return extract_answer_ips(&msg);
                }
            }
        }

        let compiled = self.compiled.load();
        let Some(server) = select_real_upstream(&compiled) else {
            return Vec::new();
        };
        let Ok(resp) = self
            .execute_server(
                &compiled,
                server,
                &request,
                &qname,
                qtype,
                &wire_query,
                None,
            )
            .await
        else {
            return Vec::new();
        };
        self.record_reverse_mapping(&compiled, &qname, &resp);
        self.maybe_cache_entry(&self.real_ip_cache, &compiled, server, &qname, qtype, &resp);
        Message::from_vec(&resp)
            .map(|msg| extract_answer_ips(&msg))
            .unwrap_or_default()
    }

    /// Lookup already-cached IPv4 or IPv6 addresses in memory without issuing any upstream query.
    /// Prefers `response_cache` (populated by rule-routed `handle_wire_query`, e.g. `direct-dns`
    /// for domestic domains) before `real_ip_cache`.
    pub fn lookup_cached_ips(&self, domain: &str, want_ipv6: bool) -> Vec<IpAddr> {
        self.maybe_flush_on_network_change();
        let qname = normalize_domain(domain);
        if qname.is_empty() {
            return Vec::new();
        }
        let qtype = if want_ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        };
        let key = (qname, qtype);
        let now = Instant::now();
        for cache in [&self.response_cache, &self.real_ip_cache] {
            if let Some(cached) = cache.get(&key) {
                if cached.expires_at > now {
                    if let Ok(msg) = Message::from_vec(&cached.wire) {
                        let ips: Vec<IpAddr> = extract_answer_ips(&msg)
                            .into_iter()
                            .filter(|ip| ip.is_ipv6() == want_ipv6)
                            .collect();
                        if !ips.is_empty() {
                            return ips;
                        }
                    }
                }
            }
        }
        Vec::new()
    }

    /// Resolve a domain from either FakeIP pool or `reverse_mapping`.
    pub fn lookup_domain_by_ip(&self, ip: IpAddr) -> Option<String> {
        let compiled = self.compiled.load();
        if let Some(pool) = &compiled.fakeip {
            if let Some(d) = pool.lookup_domain(ip) {
                return Some(d);
            }
        }
        if compiled.spec.reverse_mapping {
            if let Some(entry) = self.reverse_map.get(&ip) {
                return Some(entry.value().clone());
            }
        }
        None
    }

    /// Handle a raw DNS wire query through the unified sing-box-style pipeline.
    pub async fn handle_wire_query(&self, wire_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.maybe_flush_on_network_change();
        let request = Message::from_vec(wire_query)?;
        let Some(query) = request.queries().first() else {
            return Ok(build_error_response(&request, ResponseCode::FormErr)?);
        };
        let qname = normalize_domain(&query.name().to_utf8());
        let qtype = query.query_type();

        // 0. Fast-path wire response cache hit for previously resolved upstream queries.
        let cache_key = (qname.clone(), qtype);
        if wire_query.len() >= 2 {
            let now = Instant::now();
            if let Some(cached) = self.response_cache.get(&cache_key) {
                if cached.expires_at > now && cached.wire.len() >= 2 {
                    let mut resp = cached.wire.clone();
                    resp[0] = wire_query[0];
                    resp[1] = wire_query[1];
                    return Ok(resp);
                }
            }
        }

        // 0.5. Singleflight: coalesce concurrent identical `(qname, qtype)` queries so parallel
        // page/app lookups do not fan out duplicate DoH/DoT/UDP upstream exchanges.
        let (is_leader, shared_entry) = match self.in_flight.entry(cache_key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(occ) => (false, Arc::clone(occ.get())),
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let entry = Arc::new(InFlightDnsQuery {
                    notify: tokio::sync::Notify::new(),
                    result: parking_lot::Mutex::new(None),
                });
                vac.insert(Arc::clone(&entry));
                (true, entry)
            }
        };

        if !is_leader {
            let notified = shared_entry.notify.notified();
            let ready = shared_entry.result.lock().clone();
            let outcome = match ready {
                Some(r) => r,
                None => {
                    notified.await;
                    shared_entry
                        .result
                        .lock()
                        .clone()
                        .unwrap_or_else(|| Err("DNS singleflight wait aborted".to_owned()))
                }
            };
            let mut resp = outcome.map_err(|e| anyhow::anyhow!(e))?;
            if wire_query.len() >= 2 && resp.len() >= 2 {
                resp[0] = wire_query[0];
                resp[1] = wire_query[1];
            }
            return Ok(resp);
        }

        let guard = InFlightGuard {
            map: &self.in_flight,
            key: cache_key,
            entry: shared_entry,
            completed: false,
        };
        let res = self
            .resolve_wire_uncached(&request, &qname, qtype, wire_query)
            .await;
        match &res {
            Ok(resp) => guard.finish(Ok(resp.clone())),
            Err(err) => guard.finish(Err(err.to_string())),
        }
        res
    }

    async fn resolve_wire_uncached(
        &self,
        request: &Message,
        qname: &str,
        qtype: RecordType,
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let compiled = self.compiled.load();

        // 1. MagicDNS always has highest priority for internal mesh domains (never allocated FakeIP).
        //    Only resolve/blackhole extra MagicDNS zones when a MagicDNS upstream is installed so
        //    pure-proxy mode without an active Mesh never returns bogus NXDOMAIN for `*.et.net`/`*.vela`.
        let is_extra_magic = self.matches_extra_magic_zone(qname);
        if let Some(magic) = self.magic_dns.load().as_ref() {
            if magic.owns_domain(qname) || is_extra_magic {
                if let Some(resp) = magic.resolve_wire(wire_query).await {
                    return Ok(resp);
                }
                return Ok(build_error_response(request, ResponseCode::NXDomain)?);
            }
        }

        // 2. Bootstrap domains (controller, proxy_exit endpoints, encrypted DNS hostnames)
        // ALWAYS resolve via `default_domain_resolver` to prevent tunnel/DNS bootstrap loops.
        if compiled.bootstrap_domains.matches(qname) {
            if let Some(server) = compiled.servers.get(&compiled.spec.default_domain_resolver) {
                let resp = self
                    .execute_server(
                        &compiled,
                        server,
                        request,
                        qname,
                        qtype,
                        wire_query,
                        Some(qname),
                    )
                    .await?;
                self.maybe_cache_response(&compiled, server, qname, qtype, &resp);
                return Ok(resp);
            }
        }

        // 3. Evaluate `dns.rules[]` top-to-bottom.
        for rule in &compiled.rules {
            if !rule_matches(&compiled, rule, qname, qtype) {
                continue;
            }
            if rule.action == DnsAction::Reject {
                return Ok(build_error_response(request, ResponseCode::NXDomain)?);
            }
            let Some(server_tag) = rule.server.as_deref() else {
                continue;
            };
            let Some(server) = compiled.servers.get(server_tag) else {
                continue;
            };
            // In native RealIP mode, OR when domain hits `fake_ip_filter`, skip rules targeting
            // FakeIP pools so queries resolve to real IPs via direct/remote upstream DNS.
            if matches!(server, DnsServerSpec::FakeIp { .. })
                && (compiled.spec.mode == DnsMode::RealIp || compiled.fake_ip_filter.matches(qname))
            {
                continue;
            }
            let resp = self
                .execute_server(&compiled, server, request, qname, qtype, wire_query, None)
                .await?;

            // Anti-poisoning response validation (sing-box `match_response` / `evaluate`):
            // if rule expects response IPs in specific CIDRs/rule-sets and response fails, fall through.
            if !rule.expect_rule_sets.is_empty() || rule.has_expect_ips {
                if let Ok(parsed) = Message::from_vec(&resp) {
                    let ips = extract_answer_ips(&parsed);
                    if !ips.is_empty()
                        && !ips.iter().all(|&ip| ip_matches_expect(&compiled, rule, ip))
                    {
                        continue;
                    }
                }
            }
            self.record_reverse_mapping(&compiled, qname, &resp);
            self.maybe_cache_response(&compiled, server, qname, qtype, &resp);
            return Ok(resp);
        }

        // 4. Final fallback server (never routes to FakeIp when in RealIp mode or matched by fake_ip_filter).
        let allow_fakeip_final =
            compiled.spec.mode == DnsMode::FakeIp && !compiled.fake_ip_filter.matches(qname);
        let final_server = compiled
            .servers
            .get(&compiled.spec.final_server)
            .filter(|srv| allow_fakeip_final || !matches!(srv, DnsServerSpec::FakeIp { .. }))
            .or_else(|| select_real_upstream(&compiled))
            .or_else(|| {
                compiled
                    .magic_dns_tag
                    .as_deref()
                    .and_then(|tag| compiled.servers.get(tag))
            });
        if let Some(server) = final_server {
            let resp = self
                .execute_server(&compiled, server, request, qname, qtype, wire_query, None)
                .await?;
            self.record_reverse_mapping(&compiled, qname, &resp);
            self.maybe_cache_response(&compiled, server, qname, qtype, &resp);
            return Ok(resp);
        }

        Ok(build_error_response(request, ResponseCode::ServFail)?)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_server(
        &self,
        compiled: &CompiledDnsConfig,
        server: &DnsServerSpec,
        request: &Message,
        qname: &str,
        qtype: RecordType,
        wire_query: &[u8],
        bootstrap_qname: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        let DnsServerSpec::Group {
            servers: member_tags,
            strategy,
            ..
        } = server
        else {
            return self
                .execute_single_server(compiled, server, request, qname, qtype, wire_query)
                .await;
        };

        let mut members: Vec<&DnsServerSpec> = member_tags
            .iter()
            .filter_map(|tag| compiled.servers.get(tag))
            .filter(|srv| !matches!(srv, DnsServerSpec::Group { .. }))
            .filter(|srv| {
                if compiled.spec.mode == DnsMode::RealIp
                    && matches!(srv, DnsServerSpec::FakeIp { .. })
                {
                    return false;
                }
                if let Some(boot_q) = bootstrap_qname {
                    match srv {
                        DnsServerSpec::Tls { server: host, .. }
                        | DnsServerSpec::Https { server: host, .. } => {
                            normalize_domain(host) != boot_q
                        }
                        _ => true,
                    }
                } else {
                    true
                }
            })
            .collect();

        if bootstrap_qname.is_some() {
            let non_domain_members: Vec<&DnsServerSpec> = members
                .iter()
                .copied()
                .filter(|srv| is_bootstrap_safe_server(srv))
                .collect();
            if !non_domain_members.is_empty() {
                members = non_domain_members;
            }
        }

        if members.is_empty() {
            return Ok(build_error_response(request, ResponseCode::ServFail)?);
        }
        if members.len() == 1 {
            return self
                .execute_single_server(compiled, members[0], request, qname, qtype, wire_query)
                .await;
        }

        match strategy {
            DnsGroupStrategy::Fallback => {
                let mut last_resp: Option<Vec<u8>> = None;
                let mut last_err: Option<anyhow::Error> = None;
                for member in members {
                    match self
                        .execute_single_server(compiled, member, request, qname, qtype, wire_query)
                        .await
                    {
                        Ok(resp) if is_valid_dns_answer(&resp) => return Ok(resp),
                        Ok(resp) => last_resp = Some(resp),
                        Err(err) => last_err = Some(err),
                    }
                }
                if let Some(resp) = last_resp {
                    Ok(resp)
                } else if let Some(err) = last_err {
                    Err(err)
                } else {
                    Ok(build_error_response(request, ResponseCode::ServFail)?)
                }
            }
            DnsGroupStrategy::Race => {
                let mut pending = FuturesUnordered::new();
                for member in members {
                    pending.push(self.execute_single_server(
                        compiled, member, request, qname, qtype, wire_query,
                    ));
                }
                let mut last_resp: Option<Vec<u8>> = None;
                let mut last_err: Option<anyhow::Error> = None;
                while let Some(outcome) = pending.next().await {
                    match outcome {
                        Ok(resp) if is_valid_dns_answer(&resp) => return Ok(resp),
                        Ok(resp) => last_resp = Some(resp),
                        Err(err) => last_err = Some(err),
                    }
                }
                if let Some(resp) = last_resp {
                    Ok(resp)
                } else if let Some(err) = last_err {
                    Err(err)
                } else {
                    Ok(build_error_response(request, ResponseCode::ServFail)?)
                }
            }
        }
    }

    async fn execute_single_server(
        &self,
        compiled: &CompiledDnsConfig,
        server: &DnsServerSpec,
        request: &Message,
        qname: &str,
        qtype: RecordType,
        wire_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        match server {
            DnsServerSpec::Reject { .. } => {
                Ok(build_error_response(request, ResponseCode::NXDomain)?)
            }
            DnsServerSpec::MagicDns { .. } => {
                if let Some(magic) = self.magic_dns.load().as_ref() {
                    if let Some(resp) = magic.resolve_wire(wire_query).await {
                        return Ok(resp);
                    }
                }
                Ok(build_error_response(request, ResponseCode::NXDomain)?)
            }
            DnsServerSpec::FakeIp { .. } => {
                let Some(pool) = &compiled.fakeip else {
                    return Ok(build_error_response(request, ResponseCode::ServFail)?);
                };
                match qtype {
                    RecordType::A => {
                        let ip = pool.allocate_v4(qname);
                        build_ip_response(request, &[IpAddr::V4(ip)], pool.ttl_secs())
                    }
                    RecordType::AAAA => {
                        let ip = pool.allocate_v6(qname);
                        build_ip_response(request, &[IpAddr::V6(ip)], pool.ttl_secs())
                    }
                    _ => build_ip_response(request, &[], pool.ttl_secs()),
                }
            }
            DnsServerSpec::Predefined { records, .. } => {
                let ips = records
                    .get(qname)
                    .map(|list| {
                        list.iter()
                            .copied()
                            .filter(|ip| match qtype {
                                RecordType::A => ip.is_ipv4(),
                                RecordType::AAAA => ip.is_ipv6(),
                                _ => true,
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                build_ip_response(request, &ips, 60)
            }
            DnsServerSpec::Local { .. }
            | DnsServerSpec::Udp { .. }
            | DnsServerSpec::Tls { .. }
            | DnsServerSpec::Https { .. } => {
                let domain_resolver_tag = match server {
                    DnsServerSpec::Tls {
                        domain_resolver, ..
                    }
                    | DnsServerSpec::Https {
                        domain_resolver, ..
                    } => domain_resolver
                        .as_deref()
                        .unwrap_or(compiled.spec.default_domain_resolver.as_str()),
                    _ => compiled.spec.default_domain_resolver.as_str(),
                };
                let bootstrap = resolve_bootstrap_server(compiled, domain_resolver_tag);
                if let Some(resolver) = self.upstream.load().as_ref() {
                    resolver.exchange(server, wire_query, bootstrap).await
                } else {
                    Ok(build_error_response(request, ResponseCode::ServFail)?)
                }
            }
            DnsServerSpec::Group { .. } => {
                Ok(build_error_response(request, ResponseCode::ServFail)?)
            }
        }
    }

    fn maybe_cache_response(
        &self,
        compiled: &CompiledDnsConfig,
        server: &DnsServerSpec,
        qname: &str,
        qtype: RecordType,
        resp_wire: &[u8],
    ) {
        self.maybe_cache_entry(
            &self.response_cache,
            compiled,
            server,
            qname,
            qtype,
            resp_wire,
        );
    }

    fn maybe_cache_entry(
        &self,
        cache: &DashMap<(String, RecordType), CachedDnsEntry>,
        compiled: &CompiledDnsConfig,
        server: &DnsServerSpec,
        qname: &str,
        qtype: RecordType,
        resp_wire: &[u8],
    ) {
        if !is_cacheable_server(compiled, server) {
            return;
        }
        let Ok(msg) = Message::from_vec(resp_wire) else {
            return;
        };
        if let Some(pool) = &compiled.fakeip {
            if extract_answer_ips(&msg).iter().any(|&ip| pool.contains(ip)) {
                return;
            }
        }
        let ttl_secs = match msg.response_code() {
            ResponseCode::NoError => msg
                .answers()
                .iter()
                .map(|r| r.ttl())
                .min()
                .unwrap_or(30)
                .clamp(5, 3600),
            ResponseCode::NXDomain => 30,
            _ => return,
        };
        let now = Instant::now();
        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(
            (qname.to_owned(), qtype),
            CachedDnsEntry {
                wire: resp_wire.to_vec(),
                expires_at: now + Duration::from_secs(u64::from(ttl_secs)),
            },
        );
    }

    fn record_reverse_mapping(&self, compiled: &CompiledDnsConfig, qname: &str, resp_wire: &[u8]) {
        if !compiled.spec.reverse_mapping {
            return;
        }
        let Ok(msg) = Message::from_vec(resp_wire) else {
            return;
        };
        for ip in extract_answer_ips(&msg) {
            if compiled
                .fakeip
                .as_ref()
                .is_some_and(|pool| pool.contains(ip))
            {
                continue;
            }
            if self.reverse_map.len() >= 16_384 && !self.reverse_map.contains_key(&ip) {
                self.reverse_map.clear();
            }
            self.reverse_map.insert(ip, qname.to_owned());
        }
    }
}

fn compile_dns_config_shared(
    spec: DnsConfigSpec,
    compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    bootstrap_domains: &[String],
    prev_fakeip: Option<&Arc<FakeIpPool>>,
) -> CompiledDnsConfig {
    let mut servers = HashMap::with_capacity(spec.servers.len());
    let mut fakeip = None;
    let mut fakeip_v4_cfg = None;
    let mut fakeip_v6_cfg = None;
    let mut magic_dns_tag = None;
    let mut bootstrap = DomainMatcher::default();
    for d in bootstrap_domains {
        bootstrap.add_exact(d);
    }

    for srv in &spec.servers {
        match srv {
            DnsServerSpec::MagicDns { tag, .. } => {
                magic_dns_tag = Some(tag.clone());
            }
            DnsServerSpec::FakeIp {
                inet4_range,
                inet6_range,
                ttl_secs,
                ..
            } => {
                let parsed_v4 = inet4_range.parse::<Ipv4Cidr>().ok();
                let parsed_v6 = inet6_range.parse::<Ipv6Cidr>().ok();
                if fakeip_v4_cfg.is_none() {
                    fakeip_v4_cfg = parsed_v4;
                }
                if fakeip_v6_cfg.is_none() {
                    fakeip_v6_cfg = parsed_v6;
                }
                if spec.mode == DnsMode::FakeIp {
                    if let (Some(v4), Some(v6)) = (parsed_v4, parsed_v6) {
                        if let Some(prev) = prev_fakeip {
                            if prev.inet4_cidr() == v4 && prev.inet6_cidr() == v6 {
                                fakeip = Some(Arc::clone(prev));
                            }
                        }
                        if fakeip.is_none() {
                            if let Ok(pool) = FakeIpPool::new(v4, v6, *ttl_secs) {
                                fakeip = Some(Arc::new(pool));
                            }
                        }
                    }
                }
            }
            DnsServerSpec::Tls { server, .. } | DnsServerSpec::Https { server, .. } => {
                if server.parse::<IpAddr>().is_err() {
                    bootstrap.add_exact(server);
                }
            }
            _ => {}
        }
        servers.insert(srv.tag().to_owned(), srv.clone());
    }
    bootstrap.finalize();

    let fake_ip_filter = FakeIpFilterMatcher::from_patterns(&spec.fake_ip_filter);
    let rules = spec.rules.iter().map(compile_dns_rule).collect();

    CompiledDnsConfig {
        spec,
        servers,
        rules,
        rule_sets: compiled_rule_sets.clone(),
        fakeip,
        fakeip_v4_cfg,
        fakeip_v6_cfg,
        fake_ip_filter,
        magic_dns_tag,
        bootstrap_domains: bootstrap,
    }
}

fn compile_dns_rule(rule: &DnsRuleSpec) -> CompiledDnsRule {
    let mut domains = DomainMatcher::default();
    for d in &rule.domains {
        domains.add_exact(d);
    }
    for s in &rule.domain_suffixes {
        domains.add_suffix(s);
    }
    for k in &rule.domain_keywords {
        domains.add_keyword(k);
    }
    for r in &rule.domain_regexes {
        domains.add_regex(r);
    }
    domains.finalize();
    let has_domain_constraint = !rule.domains.is_empty()
        || !rule.domain_suffixes.is_empty()
        || !rule.domain_keywords.is_empty()
        || !rule.domain_regexes.is_empty()
        || !rule.rule_sets.is_empty();
    let query_types = rule
        .query_types
        .iter()
        .filter_map(|qt| match qt.trim().to_ascii_uppercase().as_str() {
            "A" => Some(RecordType::A),
            "AAAA" => Some(RecordType::AAAA),
            "CNAME" => Some(RecordType::CNAME),
            "TXT" => Some(RecordType::TXT),
            "HTTPS" => Some(RecordType::HTTPS),
            "SVCB" => Some(RecordType::SVCB),
            "SRV" => Some(RecordType::SRV),
            "MX" => Some(RecordType::MX),
            "PTR" => Some(RecordType::PTR),
            _ => None,
        })
        .collect();
    let mut has_expect_ips = false;
    let mut expect_ips = IpCidrMatcher::default();
    for c in &rule.expect_response_cidrs {
        if let Ok(cidr) = c.parse::<IpCidr>() {
            expect_ips.insert(cidr);
            has_expect_ips = true;
        }
    }
    expect_ips.finalize();
    CompiledDnsRule {
        domains,
        rule_sets: rule.rule_sets.clone(),
        query_types,
        invert: rule.invert,
        has_domain_constraint,
        action: rule.action,
        server: rule.server.clone(),
        has_expect_ips,
        expect_ips,
        expect_rule_sets: rule.expect_response_rule_sets.clone(),
    }
}

fn rule_matches(
    compiled: &CompiledDnsConfig,
    rule: &CompiledDnsRule,
    qname: &str,
    qtype: RecordType,
) -> bool {
    let qtype_ok = rule.query_types.is_empty() || rule.query_types.contains(&qtype);
    let domain_ok = if !rule.has_domain_constraint {
        true
    } else {
        rule.domains.matches(qname)
            || rule.rule_sets.iter().any(|tag| {
                compiled
                    .rule_sets
                    .get(tag)
                    .is_some_and(|rs| rs.matches_domain(qname))
            })
    };
    let hit = qtype_ok && domain_ok;
    if rule.invert { !hit } else { hit }
}

fn is_valid_dns_answer(wire: &[u8]) -> bool {
    Message::from_vec(wire)
        .map(|msg| {
            matches!(
                msg.response_code(),
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        })
        .unwrap_or(false)
}

fn is_bootstrap_safe_server(srv: &DnsServerSpec) -> bool {
    match srv {
        DnsServerSpec::Local { .. } => true,
        DnsServerSpec::Udp { server, .. } => server
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok(),
        _ => false,
    }
}

fn resolve_bootstrap_server<'a>(
    compiled: &'a CompiledDnsConfig,
    tag: &str,
) -> Option<&'a DnsServerSpec> {
    let srv = compiled.servers.get(tag)?;
    if is_bootstrap_safe_server(srv) {
        return Some(srv);
    }
    if let DnsServerSpec::Group { servers, .. } = srv {
        let mut local_fallback = None;
        for member_tag in servers {
            let Some(member) = compiled.servers.get(member_tag) else {
                continue;
            };
            match member {
                DnsServerSpec::Udp { .. } if is_bootstrap_safe_server(member) => {
                    return Some(member);
                }
                DnsServerSpec::Local { .. } if local_fallback.is_none() => {
                    local_fallback = Some(member);
                }
                _ => {}
            }
        }
        return local_fallback;
    }
    None
}

fn is_real_leaf_upstream(srv: &DnsServerSpec) -> bool {
    matches!(
        srv,
        DnsServerSpec::Https { .. }
            | DnsServerSpec::Tls { .. }
            | DnsServerSpec::Udp { .. }
            | DnsServerSpec::Local { .. }
    )
}

fn is_cacheable_server(compiled: &CompiledDnsConfig, srv: &DnsServerSpec) -> bool {
    if is_real_leaf_upstream(srv) {
        return true;
    }
    if let DnsServerSpec::Group { servers, .. } = srv {
        return servers
            .iter()
            .filter_map(|tag| compiled.servers.get(tag))
            .any(is_real_leaf_upstream);
    }
    false
}

fn select_real_upstream(compiled: &CompiledDnsConfig) -> Option<&DnsServerSpec> {
    let is_real = |srv: &&DnsServerSpec| is_cacheable_server(compiled, srv);
    compiled
        .servers
        .get(&compiled.spec.final_server)
        .filter(is_real)
        .or_else(|| {
            compiled
                .servers
                .get(&compiled.spec.default_domain_resolver)
                .filter(is_real)
        })
        .or_else(|| compiled.servers.values().find(is_real))
}

fn ip_matches_expect(compiled: &CompiledDnsConfig, rule: &CompiledDnsRule, ip: IpAddr) -> bool {
    if rule.expect_ips.matches(ip) {
        return true;
    }
    rule.expect_rule_sets.iter().any(|tag| {
        compiled
            .rule_sets
            .get(tag)
            .is_some_and(|rs| rs.matches_ip(ip))
    })
}

fn extract_answer_ips(msg: &Message) -> Vec<IpAddr> {
    msg.answers()
        .iter()
        .filter_map(|rec| match rec.data() {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        })
        .collect()
}

fn build_error_response(request: &Message, code: ResponseCode) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(request.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(request.op_code());
    resp.set_recursion_desired(request.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(code);
    for q in request.queries() {
        resp.add_query(q.clone());
    }
    Ok(resp.to_vec()?)
}

/// Build a minimal RFC 1035 wire query for `domain` (`A` or `AAAA`).
pub fn build_query_wire(domain: &str, want_ipv6: bool) -> anyhow::Result<Vec<u8>> {
    let normalized = normalize_domain(domain);
    let name = Name::from_utf8(format!("{normalized}."))?;
    let mut req = Message::new();
    req.set_id(0x5645);
    req.set_recursion_desired(true);
    req.add_query(Query::query(
        name,
        if want_ipv6 {
            RecordType::AAAA
        } else {
            RecordType::A
        },
    ));
    Ok(req.to_vec()?)
}

/// Extract all `A` and `AAAA` answer IPs from a raw DNS wire response.
pub fn extract_response_ips(wire: &[u8]) -> Vec<IpAddr> {
    Message::from_vec(wire)
        .map(|msg| extract_answer_ips(&msg))
        .unwrap_or_default()
}

/// Parse the first question of a raw DNS wire query: `(normalized_domain, is_a, is_aaaa)`.
pub fn parse_query_domain(wire_query: &[u8]) -> Option<(String, bool, bool)> {
    let req = Message::from_vec(wire_query).ok()?;
    let q = req.queries().first()?;
    let qtype = q.query_type();
    Some((
        normalize_domain(&q.name().to_utf8()),
        qtype == RecordType::A,
        qtype == RecordType::AAAA,
    ))
}

/// Build an RFC 1035 response containing `ips` matching the question & TxID of `wire_query`.
pub fn build_ip_response_from_query(
    wire_query: &[u8],
    ips: &[IpAddr],
    ttl: u32,
) -> anyhow::Result<Vec<u8>> {
    let req = Message::from_vec(wire_query)?;
    build_ip_response(&req, ips, ttl)
}

fn build_ip_response(request: &Message, ips: &[IpAddr], ttl: u32) -> anyhow::Result<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(request.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(request.op_code());
    resp.set_recursion_desired(request.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    for q in request.queries() {
        resp.add_query(q.clone());
    }
    if let Some(q) = request.queries().first() {
        let name: Name = q.name().clone();
        for &ip in ips {
            let rdata = match ip {
                IpAddr::V4(v4) => RData::A(hickory_proto::rr::rdata::A(v4)),
                IpAddr::V6(v6) => RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)),
            };
            resp.add_answer(Record::from_rdata(name.clone(), ttl, rdata));
        }
    }
    Ok(resp.to_vec()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use std::str::FromStr;

    struct MockMagicDns;
    #[async_trait]
    impl MagicDnsUpstream for MockMagicDns {
        async fn resolve_wire(&self, wire_query: &[u8]) -> Option<Vec<u8>> {
            let req = Message::from_vec(wire_query).ok()?;
            build_ip_response(&req, &["10.144.144.9".parse().unwrap()], 30).ok()
        }
        fn owns_domain(&self, domain: &str) -> bool {
            domain.ends_with(".et.net") || domain == "et.net"
        }
    }

    struct MockUpstream;
    #[async_trait]
    impl DnsUpstreamResolver for MockUpstream {
        async fn exchange(
            &self,
            server: &DnsServerSpec,
            wire_query: &[u8],
            _bootstrap: Option<&DnsServerSpec>,
        ) -> anyhow::Result<Vec<u8>> {
            let req = Message::from_vec(wire_query)?;
            let qtype = req
                .queries()
                .first()
                .map(|q| q.query_type())
                .unwrap_or(RecordType::A);
            let qname = req
                .queries()
                .first()
                .map(|q| normalize_domain(&q.name().to_utf8()))
                .unwrap_or_default();
            let ip: IpAddr = match (server.tag(), qtype, qname.as_str()) {
                ("direct-dns", RecordType::A, "poisoned.example") => "1.2.3.4".parse().unwrap(),
                ("direct-dns", RecordType::A, _) => "110.242.68.66".parse().unwrap(),
                ("direct-dns", RecordType::AAAA, _) => "240e:ff:e020:9ae::1".parse().unwrap(),
                (_, RecordType::AAAA, _) => "2606:4700:4700::1111".parse().unwrap(),
                _ => "8.8.4.4".parse().unwrap(),
            };
            build_ip_response(&req, &[ip], 60)
        }
    }

    fn make_query(domain: &str, qtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_str(domain).unwrap(), qtype));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn native_real_ip_mode_skips_fakeip_rules_records_reverse_mapping_and_validates_expect_cidrs()
     {
        let router = DnsRouter::new();
        router.set_magic_dns_upstream(Some(Arc::new(MockMagicDns)));
        router.set_upstream_resolver(Some(Arc::new(MockUpstream)));

        let mut cfg = DnsConfigSpec::default();
        assert_eq!(cfg.mode, DnsMode::RealIp);
        cfg.rules.insert(
            0,
            DnsRuleSpec {
                id: "anti-poison-check".to_owned(),
                domains: vec!["poisoned.example".to_owned()],
                query_types: vec!["A".to_owned()],
                action: DnsAction::Route,
                server: Some("direct-dns".to_owned()),
                expect_response_cidrs: vec!["110.242.0.0/16".to_owned()],
                ..Default::default()
            },
        );
        router.apply_config(cfg, &HashMap::new(), &[]);
        assert!(router.fakeip_pool().is_none());

        // 1. Overseas IPv4 skips builtin-overseas-fakeip -> hits remote-dns real IP + reverse_mapping.
        let r_v4 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        let real_v4: IpAddr = "8.8.4.4".parse().unwrap();
        assert_eq!(extract_answer_ips(&r_v4), vec![real_v4]);
        assert_eq!(
            router.lookup_domain_by_ip(real_v4).as_deref(),
            Some("www.google.com")
        );

        // 2. Overseas IPv6 returns real AAAA + records reverse_mapping.
        let r_v6 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::AAAA))
                .await
                .unwrap(),
        )
        .unwrap();
        let real_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(extract_answer_ips(&r_v6), vec![real_v6]);
        assert_eq!(
            router.lookup_domain_by_ip(real_v6).as_deref(),
            Some("www.google.com")
        );

        // 3. Anti-poisoning: direct-dns returns 1.2.3.4 (outside 110.242.0.0/16) -> falls through to remote-dns (8.8.4.4).
        let r_clean = Message::from_vec(
            &router
                .handle_wire_query(&make_query("poisoned.example.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(extract_answer_ips(&r_clean), vec![real_v4]);

        // 4. resolve_real_ips resolves both v4 and v6 directly through real upstream.
        assert_eq!(
            router.resolve_real_ips("openai.com", false).await,
            vec![real_v4]
        );
        assert_eq!(
            router.resolve_real_ips("openai.com", true).await,
            vec![real_v6]
        );
    }

    #[tokio::test]
    async fn unified_dns_router_splits_magicdns_cn_direct_ad_reject_and_fakeip() {
        let router = DnsRouter::new();
        router.set_magic_dns_upstream(Some(Arc::new(MockMagicDns)));
        router.set_upstream_resolver(Some(Arc::new(MockUpstream)));

        let mut sets = HashMap::new();
        sets.insert(
            "geosite-cn".to_owned(),
            RuleSetData {
                domain_suffixes: vec!["baidu.com".to_owned()],
                ..Default::default()
            },
        );
        sets.insert(
            "ad-reject".to_owned(),
            RuleSetData {
                domain_suffixes: vec!["ads.bad.example".to_owned()],
                ..Default::default()
            },
        );
        let mut fakeip_cfg = DnsConfigSpec::default();
        fakeip_cfg.mode = DnsMode::FakeIp;
        router.apply_config(fakeip_cfg, &sets, &["controller.example.com".to_owned()]);

        // 1. MagicDNS -> virtual mesh IP (never FakeIP)
        let r1 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("nas.et.net.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&r1),
            vec!["10.144.144.9".parse::<IpAddr>().unwrap()]
        );

        // 2. CN domain -> direct-dns real IP + reverse_mapping recorded
        let r2 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.baidu.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        let cn_ip: IpAddr = "110.242.68.66".parse().unwrap();
        assert_eq!(extract_answer_ips(&r2), vec![cn_ip]);
        assert_eq!(
            router.lookup_domain_by_ip(cn_ip).as_deref(),
            Some("www.baidu.com")
        );

        // 3. Ad domain -> NXDOMAIN
        let r3 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("track.ads.bad.example.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r3.response_code(), ResponseCode::NXDomain);

        // 4. Bootstrap controller domain -> direct-dns (anti-loop, never FakeIP!)
        let r4 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("controller.example.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(extract_answer_ips(&r4), vec![cn_ip]);

        // 5. Overseas domain -> FakeIP (IPv4 & IPv6)
        let r5 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        let fake_v4 = extract_answer_ips(&r5)[0];
        assert!(router.fakeip_pool().unwrap().contains(fake_v4));
        assert_eq!(
            router.lookup_domain_by_ip(fake_v4).as_deref(),
            Some("www.google.com")
        );

        let r6 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::AAAA))
                .await
                .unwrap(),
        )
        .unwrap();
        let fake_v6 = extract_answer_ips(&r6)[0];
        assert!(router.fakeip_pool().unwrap().contains(fake_v6));
        assert_eq!(
            router.lookup_domain_by_ip(fake_v6).as_deref(),
            Some("www.google.com")
        );
    }

    #[tokio::test]
    async fn singleflight_deduplicates_concurrent_identical_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingUpstream {
            calls: Arc<AtomicUsize>,
            reply: IpAddr,
        }

        #[async_trait]
        impl DnsUpstreamResolver for CountingUpstream {
            async fn exchange(
                &self,
                _server: &DnsServerSpec,
                wire_query: &[u8],
                _domain_resolver: Option<&DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                let req = Message::from_vec(wire_query)?;
                build_ip_response(&req, &[self.reply], 60)
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let router = Arc::new(DnsRouter::new());
        let reply_ip: IpAddr = "93.184.216.34".parse().unwrap();
        router.set_upstream_resolver(Some(Arc::new(CountingUpstream {
            calls: calls.clone(),
            reply: reply_ip,
        })));
        let mut cfg = DnsConfigSpec::default();
        cfg.mode = DnsMode::RealIp;
        router.apply_config(cfg, &HashMap::new(), &[]);

        let mut futs = Vec::new();
        for txid in 0x2000u16..0x2008u16 {
            let r = router.clone();
            let mut q = make_query("singleflight.example.com.", RecordType::A);
            q[0] = (txid >> 8) as u8;
            q[1] = (txid & 0xff) as u8;
            futs.push(tokio::spawn(async move {
                let resp = r.handle_wire_query(&q).await.unwrap();
                (txid, resp)
            }));
        }

        for fut in futs {
            let (txid, resp) = fut.await.unwrap();
            assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), txid);
            let parsed = Message::from_vec(&resp).unwrap();
            assert_eq!(extract_answer_ips(&parsed), vec![reply_ip]);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn multi_upstream_group_race_returns_fastest_healthy_and_skips_servfail() {
        struct RaceMockUpstream;

        #[async_trait]
        impl DnsUpstreamResolver for RaceMockUpstream {
            async fn exchange(
                &self,
                server: &DnsServerSpec,
                wire_query: &[u8],
                _domain_resolver: Option<&DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                let req = Message::from_vec(wire_query)?;
                match server.tag() {
                    "u-servfail" => build_error_response(&req, ResponseCode::ServFail),
                    "u-slow" => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        build_ip_response(&req, &["198.51.100.1".parse().unwrap()], 60)
                    }
                    "u-fast" => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        build_ip_response(&req, &["203.0.113.88".parse().unwrap()], 60)
                    }
                    _ => anyhow::bail!("unexpected upstream"),
                }
            }
        }

        let router = DnsRouter::new();
        router.set_upstream_resolver(Some(Arc::new(RaceMockUpstream)));
        let cfg = DnsConfigSpec {
            mode: DnsMode::RealIp,
            servers: vec![
                DnsServerSpec::Udp {
                    tag: "u-servfail".to_owned(),
                    server: "192.0.2.1".to_owned(),
                    server_port: 53,
                    detour: None,
                },
                DnsServerSpec::Udp {
                    tag: "u-slow".to_owned(),
                    server: "192.0.2.2".to_owned(),
                    server_port: 53,
                    detour: None,
                },
                DnsServerSpec::Udp {
                    tag: "u-fast".to_owned(),
                    server: "192.0.2.3".to_owned(),
                    server_port: 53,
                    detour: None,
                },
                DnsServerSpec::Group {
                    tag: "remote-dns".to_owned(),
                    servers: vec![
                        "u-servfail".to_owned(),
                        "u-slow".to_owned(),
                        "u-fast".to_owned(),
                    ],
                    strategy: DnsGroupStrategy::Race,
                },
            ],
            rules: Vec::new(),
            final_server: "remote-dns".to_owned(),
            default_domain_resolver: "remote-dns".to_owned(),
            ..DnsConfigSpec::default()
        };
        router.apply_config(cfg, &HashMap::new(), &[]);

        let started = Instant::now();
        let resp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("race.example.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&resp),
            vec!["203.0.113.88".parse::<IpAddr>().unwrap()]
        );
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[tokio::test]
    async fn multi_upstream_group_fallback_and_bootstrap_unwrapping() {
        use std::sync::Mutex;

        struct RecordingUpstream {
            order: Arc<Mutex<Vec<String>>>,
            observed_bootstrap: Arc<Mutex<Option<String>>>,
        }

        #[async_trait]
        impl DnsUpstreamResolver for RecordingUpstream {
            async fn exchange(
                &self,
                server: &DnsServerSpec,
                wire_query: &[u8],
                domain_resolver: Option<&DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                self.order.lock().unwrap().push(server.tag().to_owned());
                if let Some(boot) = domain_resolver {
                    *self.observed_bootstrap.lock().unwrap() = Some(boot.tag().to_owned());
                }
                let req = Message::from_vec(wire_query)?;
                match server.tag() {
                    "direct-0" => anyhow::bail!("primary timed out"),
                    "direct-1" => build_ip_response(&req, &["203.0.113.10".parse().unwrap()], 60),
                    "remote-doh" => build_ip_response(&req, &["203.0.113.20".parse().unwrap()], 60),
                    _ => build_error_response(&req, ResponseCode::ServFail),
                }
            }
        }

        let order = Arc::new(Mutex::new(Vec::new()));
        let observed_bootstrap = Arc::new(Mutex::new(None));
        let router = DnsRouter::new();
        router.set_upstream_resolver(Some(Arc::new(RecordingUpstream {
            order: order.clone(),
            observed_bootstrap: observed_bootstrap.clone(),
        })));
        let cfg = DnsConfigSpec {
            mode: DnsMode::RealIp,
            servers: vec![
                DnsServerSpec::Udp {
                    tag: "direct-0".to_owned(),
                    server: "192.0.2.53".to_owned(),
                    server_port: 53,
                    detour: None,
                },
                DnsServerSpec::Udp {
                    tag: "direct-1".to_owned(),
                    server: "192.0.2.54".to_owned(),
                    server_port: 53,
                    detour: None,
                },
                DnsServerSpec::Https {
                    tag: "direct-2".to_owned(),
                    server: "dns.alidns.com".to_owned(),
                    server_port: 443,
                    path: "/dns-query".to_owned(),
                    detour: None,
                    domain_resolver: Some("direct-dns".to_owned()),
                },
                DnsServerSpec::Group {
                    tag: "direct-dns".to_owned(),
                    servers: vec![
                        "direct-0".to_owned(),
                        "direct-1".to_owned(),
                        "direct-2".to_owned(),
                    ],
                    strategy: DnsGroupStrategy::Fallback,
                },
                DnsServerSpec::Https {
                    tag: "remote-doh".to_owned(),
                    server: "dns.google".to_owned(),
                    server_port: 443,
                    path: "/dns-query".to_owned(),
                    detour: None,
                    domain_resolver: Some("direct-dns".to_owned()),
                },
            ],
            rules: Vec::new(),
            final_server: "remote-doh".to_owned(),
            default_domain_resolver: "direct-dns".to_owned(),
            ..DnsConfigSpec::default()
        };
        router.apply_config(cfg, &HashMap::new(), &[]);

        // 1. Bootstrap domain dns.alidns.com uses only non-domain direct-0 -> fails over to direct-1.
        let boot_resp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("dns.alidns.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&boot_resp),
            vec!["203.0.113.10".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            *order.lock().unwrap(),
            vec!["direct-0".to_owned(), "direct-1".to_owned()]
        );

        // 2. Remote DoH unwraps `direct-dns` group to its IP-literal UDP bootstrap server (`direct-0`).
        let remote_resp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("remote.example.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&remote_resp),
            vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            observed_bootstrap.lock().unwrap().as_deref(),
            Some("direct-0")
        );
    }

    #[tokio::test]
    async fn resolve_real_ips_resolves_magic_dns_and_never_leaks_nxdomain() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RichMagicDns;
        #[async_trait]
        impl MagicDnsUpstream for RichMagicDns {
            async fn resolve_wire(&self, wire_query: &[u8]) -> Option<Vec<u8>> {
                let req = Message::from_vec(wire_query).ok()?;
                let q = req.queries().first()?;
                let qname = normalize_domain(&q.name().to_utf8());
                match (qname.as_str(), q.query_type()) {
                    ("nas.et.net", RecordType::A) => {
                        build_ip_response(&req, &["10.144.144.9".parse().unwrap()], 30).ok()
                    }
                    ("nas.et.net", RecordType::AAAA) => build_ip_response(&req, &[], 30).ok(),
                    ("v6node.home.mesh", RecordType::AAAA) => {
                        build_ip_response(&req, &["fd12::9".parse().unwrap()], 30).ok()
                    }
                    ("missing.et.net", _) => {
                        build_error_response(&req, ResponseCode::NXDomain).ok()
                    }
                    _ => None,
                }
            }

            fn owns_domain(&self, domain: &str) -> bool {
                domain == "et.net" || domain.ends_with(".et.net")
            }
        }

        struct CountingPublicUpstream {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl DnsUpstreamResolver for CountingPublicUpstream {
            async fn exchange(
                &self,
                _server: &DnsServerSpec,
                wire_query: &[u8],
                _bootstrap: Option<&DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(wire_query)?;
                build_ip_response(&req, &["93.184.216.34".parse().unwrap()], 60)
            }
        }

        let public_calls = Arc::new(AtomicUsize::new(0));
        let router = DnsRouter::new();
        router.set_magic_dns_upstream(Some(Arc::new(RichMagicDns)));
        router.update_magic_dns_zones(vec!["home.mesh".to_owned()]);
        router.set_upstream_resolver(Some(Arc::new(CountingPublicUpstream {
            calls: public_calls.clone(),
        })));
        router.apply_config(DnsConfigSpec::default(), &HashMap::new(), &[]);

        // Owned MagicDNS IPv4 resolves directly without touching public upstream.
        assert_eq!(
            router.resolve_real_ips("nas.et.net", false).await,
            vec!["10.144.144.9".parse::<IpAddr>().unwrap()]
        );
        // Empty AAAA for IPv4-only MagicDNS node returns empty without leaking upstream.
        assert!(router.resolve_real_ips("nas.et.net", true).await.is_empty());
        // Extra configured custom MagicDNS zone resolves IPv6 directly without leaking upstream.
        assert_eq!(
            router.resolve_real_ips("v6node.home.mesh", true).await,
            vec!["fd12::9".parse::<IpAddr>().unwrap()]
        );
        // NXDOMAIN / None on MagicDNS domains NEVER leaks to public upstream.
        assert!(
            router
                .resolve_real_ips("missing.et.net", false)
                .await
                .is_empty()
        );
        assert!(
            router
                .resolve_real_ips("missing.home.mesh", false)
                .await
                .is_empty()
        );
        assert_eq!(public_calls.load(Ordering::SeqCst), 0);

        // Regular public domain still resolves via public upstream.
        assert_eq!(
            router.resolve_real_ips("example.com", false).await,
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(public_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_wire_does_not_nxdomain_default_mesh_zones_without_active_magic_dns() {
        let router = DnsRouter::new();
        router.set_upstream_resolver(Some(Arc::new(MockUpstream)));
        router.apply_config(DnsConfigSpec::default(), &HashMap::new(), &[]);

        // Even if extra zones were populated while no MagicDNS upstream is installed,
        // queries must fall through to regular upstreams instead of returning NXDOMAIN.
        router.update_magic_dns_zones(vec!["et.net".to_owned(), "vela".to_owned()]);
        let r_et = Message::from_vec(
            &router
                .handle_wire_query(&make_query("site.et.net.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_et.response_code(), ResponseCode::NoError);
        assert_eq!(
            extract_answer_ips(&r_et),
            vec!["8.8.4.4".parse::<IpAddr>().unwrap()]
        );

        let r_vela = Message::from_vec(
            &router
                .handle_wire_query(&make_query("site.vela.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_vela.response_code(), ResponseCode::NoError);
        assert_eq!(
            extract_answer_ips(&r_vela),
            vec!["8.8.4.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn fake_ip_filter_bypasses_fakeip_and_exposes_dynamic_ranges() {
        let router = DnsRouter::new();
        router.set_upstream_resolver(Some(Arc::new(MockUpstream)));

        let mut cfg = DnsConfigSpec::default();
        cfg.mode = DnsMode::FakeIp;
        cfg.fake_ip_filter.push("+.corp.internal".to_owned());
        router.apply_config(cfg, &HashMap::new(), &[]);

        let (v4_range, v6_range) = router.fakeip_ranges();
        assert_eq!(v4_range, Some("198.18.0.0/15".parse().unwrap()));
        assert_eq!(v6_range, Some("fc00:f853:ccd:e793::/64".parse().unwrap()));

        // Regular overseas domain allocates FakeIP.
        let r_google = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        let google_ips = extract_answer_ips(&r_google);
        assert_eq!(google_ips.len(), 1);
        assert!(router.fakeip_pool().unwrap().contains(google_ips[0]));

        // NTP domain hits default `fake_ip_filter` (`time.*.*`) -> resolves to real IP.
        let r_ntp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("time.windows.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&r_ntp),
            vec!["8.8.4.4".parse::<IpAddr>().unwrap()]
        );

        // Custom `+.corp.internal` suffix filter -> resolves to real IP, not FakeIP.
        let r_corp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("git.corp.internal.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            extract_answer_ips(&r_corp),
            vec!["8.8.4.4".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn resolve_real_ips_does_not_poison_wire_query_fakeip_or_cn_rules() {
        let router = DnsRouter::new();
        router.set_upstream_resolver(Some(Arc::new(MockUpstream)));

        let mut cfg = DnsConfigSpec::default();
        cfg.mode = DnsMode::FakeIp;
        router.apply_config(cfg, &HashMap::new(), &[]);

        // resolve_real_ips resolves a real IP and caches it in real_ip_cache.
        let real = router.resolve_real_ips("www.google.com", false).await;
        assert_eq!(real, vec!["8.8.4.4".parse::<IpAddr>().unwrap()]);

        // handle_wire_query must still return a FakeIP (NOT the cached real IP).
        let wire_resp = Message::from_vec(
            &router
                .handle_wire_query(&make_query("www.google.com.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        let wire_ips = extract_answer_ips(&wire_resp);
        assert_eq!(wire_ips.len(), 1);
        assert!(router.fakeip_pool().unwrap().contains(wire_ips[0]));

        // Global network-change invalidation clears both caches.
        invalidate_all_dns_router_caches();
        router.maybe_flush_on_network_change();
        assert!(router.real_ip_cache.is_empty());
        assert!(router.response_cache.is_empty());
    }

    #[test]
    fn fakeip_pool_is_preserved_across_reload_when_ranges_match_and_reset_on_change() {
        let router = DnsRouter::new();
        let mut cfg = DnsConfigSpec::default();
        cfg.mode = DnsMode::FakeIp;
        router.apply_config(cfg.clone(), &HashMap::new(), &[]);

        let pool1 = router.fakeip_pool().unwrap();
        let fake_ip = pool1.allocate_v4("keep.example");

        // Reload with identical FakeIP ranges -> same Arc<FakeIpPool> and mapping intact.
        router.apply_config(cfg.clone(), &HashMap::new(), &[]);
        let pool2 = router.fakeip_pool().unwrap();
        assert!(Arc::ptr_eq(&pool1, &pool2));
        assert_eq!(
            pool2.lookup_domain(IpAddr::V4(fake_ip)).as_deref(),
            Some("keep.example")
        );

        // Reload with changed IPv4 FakeIP range -> new pool instance.
        for srv in &mut cfg.servers {
            if let DnsServerSpec::FakeIp { inet4_range, .. } = srv {
                *inet4_range = "198.20.0.0/16".to_owned();
            }
        }
        router.apply_config(cfg, &HashMap::new(), &[]);
        let pool3 = router.fakeip_pool().unwrap();
        assert!(!Arc::ptr_eq(&pool1, &pool3));
        assert_eq!(pool3.inet4_cidr(), "198.20.0.0/16".parse().unwrap());
    }
}
