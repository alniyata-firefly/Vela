//! Unified sing-box 1.12+ style `DnsRouter` supporting `MagicDns`, `Local`, `Udp`, `Tls`,
//! `Https`, `FakeIp`, `Reject`, `Predefined`, `reverse_mapping`, and response-IP anti-poisoning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use cidr::IpCidr;
use dashmap::DashMap;
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};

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

struct CompiledDnsRule {
    domains: DomainMatcher,
    rule_sets: Vec<String>,
    query_types: Vec<RecordType>,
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
    upstream: ArcSwap<Option<Arc<dyn DnsUpstreamResolver>>>,
    /// RealIP -> Domain reverse mapping (sing-box `reverse_mapping`).
    reverse_map: DashMap<IpAddr, String>,
    /// TTL-bounded positive/negative wire-response cache for real upstream DNS queries.
    response_cache: DashMap<(String, RecordType), CachedDnsEntry>,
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
        let compiled = compile_dns_config_shared(DnsConfigSpec::default(), &HashMap::new(), &[]);
        Self {
            compiled: ArcSwap::from_pointee(compiled),
            magic_dns: ArcSwap::from_pointee(None),
            upstream: ArcSwap::from_pointee(None),
            reverse_map: DashMap::new(),
            response_cache: DashMap::new(),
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
        }
    }

    pub fn set_magic_dns_upstream(&self, upstream: Option<Arc<dyn MagicDnsUpstream>>) {
        self.magic_dns.store(Arc::new(upstream));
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
        let compiled = compile_dns_config_shared(spec, compiled_rule_sets, bootstrap_domains);
        self.compiled.store(Arc::new(compiled));
        self.response_cache.clear();
    }

    pub fn mode(&self) -> DnsMode {
        self.compiled.load().spec.mode
    }

    pub fn fakeip_pool(&self) -> Option<Arc<FakeIpPool>> {
        self.compiled.load().fakeip.clone()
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

        self.maybe_flush_on_network_change();
        let now = Instant::now();
        if let Some(cached) = self.response_cache.get(&(qname.clone(), qtype)) {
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
        self.maybe_cache_response(&compiled, server, &qname, qtype, &resp);
        Message::from_vec(&resp)
            .map(|msg| extract_answer_ips(&msg))
            .unwrap_or_default()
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

        // 1. MagicDNS always has highest priority for internal mesh domains.
        if let Some(magic) = self.magic_dns.load().as_ref() {
            if magic.owns_domain(qname) {
                if let Some(resp) = magic.resolve_wire(wire_query).await {
                    return Ok(resp);
                }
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
            // In native RealIP mode, skip rules targeting FakeIP pools so queries fall through
            // to native upstream DNS servers (Clash `redir-host` / sing-box real-IP behavior).
            if compiled.spec.mode == DnsMode::RealIp
                && matches!(server, DnsServerSpec::FakeIp { .. })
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

        // 4. Final fallback server (never routes to FakeIp when in RealIp mode).
        let final_server = compiled
            .servers
            .get(&compiled.spec.final_server)
            .filter(|srv| {
                compiled.spec.mode == DnsMode::FakeIp
                    || !matches!(srv, DnsServerSpec::FakeIp { .. })
            })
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
        if self.response_cache.len() >= DNS_CACHE_MAX_ENTRIES {
            self.response_cache.retain(|_, v| v.expires_at > now);
            if self.response_cache.len() >= DNS_CACHE_MAX_ENTRIES {
                self.response_cache.clear();
            }
        }
        self.response_cache.insert(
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
) -> CompiledDnsConfig {
    let mut servers = HashMap::with_capacity(spec.servers.len());
    let mut fakeip = None;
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
                if spec.mode == DnsMode::FakeIp {
                    if let (Ok(v4), Ok(v6)) = (inet4_range.parse(), inet6_range.parse()) {
                        if let Ok(pool) = FakeIpPool::new(v4, v6, *ttl_secs) {
                            fakeip = Some(Arc::new(pool));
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

    let rules = spec.rules.iter().map(compile_dns_rule).collect();

    CompiledDnsConfig {
        spec,
        servers,
        rules,
        rule_sets: compiled_rule_sets.clone(),
        fakeip,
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
    CompiledDnsRule {
        domains,
        rule_sets: rule.rule_sets.clone(),
        query_types,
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
    if !rule.query_types.is_empty() && !rule.query_types.contains(&qtype) {
        return false;
    }
    let has_domain_cond = !rule.rule_sets.is_empty() || !compiled.spec.rules.is_empty();
    let domain_hit = rule.domains.matches(qname)
        || rule.rule_sets.iter().any(|tag| {
            compiled
                .rule_sets
                .get(tag)
                .is_some_and(|rs| rs.matches_domain(qname))
        });

    // If a rule specifies only query_types (like catch-all fakeip for A/AAAA), match all domains.
    if rule.rule_sets.is_empty() && is_rule_domain_empty(compiled, rule) {
        return has_domain_cond;
    }
    domain_hit
}

fn is_rule_domain_empty(compiled: &CompiledDnsConfig, rule: &CompiledDnsRule) -> bool {
    // Check whether the original rule had no domain constraints at all.
    let idx = compiled.rules.iter().position(|r| std::ptr::eq(r, rule));
    idx.and_then(|i| compiled.spec.rules.get(i))
        .is_some_and(|raw| {
            raw.domains.is_empty()
                && raw.domain_suffixes.is_empty()
                && raw.domain_keywords.is_empty()
                && raw.rule_sets.is_empty()
        })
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
                domain_suffixes: Vec::new(),
                domain_keywords: Vec::new(),
                rule_sets: Vec::new(),
                query_types: vec!["A".to_owned()],
                action: DnsAction::Route,
                server: Some("direct-dns".to_owned()),
                expect_response_cidrs: vec!["110.242.0.0/16".to_owned()],
                expect_response_rule_sets: Vec::new(),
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
}
