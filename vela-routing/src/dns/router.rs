//! Unified sing-box 1.12+ style `DnsRouter` supporting `MagicDns`, `Local`, `Udp`, `Tls`,
//! `Https`, `FakeIp`, `Reject`, `Predefined`, `reverse_mapping`, and response-IP anti-poisoning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use cidr::IpCidr;
use dashmap::DashMap;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::dns::fakeip::FakeIpPool;
use crate::model::{DnsAction, DnsConfigSpec, DnsRuleSpec, DnsServerSpec};
use crate::rules::matcher::{DomainMatcher, IpCidrMatcher};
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
    expect_ips: IpCidrMatcher,
    expect_rule_sets: Vec<String>,
}

struct CompiledDnsConfig {
    spec: DnsConfigSpec,
    servers: HashMap<String, DnsServerSpec>,
    rules: Vec<CompiledDnsRule>,
    rule_set_domains: HashMap<String, DomainMatcher>,
    rule_set_ips: HashMap<String, IpCidrMatcher>,
    fakeip: Option<Arc<FakeIpPool>>,
    magic_dns_tag: Option<String>,
    bootstrap_domains: DomainMatcher,
}

pub struct DnsRouter {
    compiled: ArcSwap<CompiledDnsConfig>,
    magic_dns: ArcSwap<Option<Arc<dyn MagicDnsUpstream>>>,
    upstream: ArcSwap<Option<Arc<dyn DnsUpstreamResolver>>>,
    /// RealIP -> Domain reverse mapping (sing-box `reverse_mapping`).
    reverse_map: DashMap<IpAddr, String>,
}

impl Default for DnsRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsRouter {
    pub fn new() -> Self {
        let compiled = compile_dns_config(DnsConfigSpec::default(), &HashMap::new(), &[]);
        Self {
            compiled: ArcSwap::from_pointee(compiled),
            magic_dns: ArcSwap::from_pointee(None),
            upstream: ArcSwap::from_pointee(None),
            reverse_map: DashMap::new(),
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
        let compiled = compile_dns_config(spec, rule_sets, bootstrap_domains);
        self.compiled.store(Arc::new(compiled));
    }

    pub fn fakeip_pool(&self) -> Option<Arc<FakeIpPool>> {
        self.compiled.load().fakeip.clone()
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
        let request = Message::from_vec(wire_query)?;
        let Some(query) = request.queries().first() else {
            return Ok(build_error_response(&request, ResponseCode::FormErr)?);
        };
        let qname = normalize_domain(&query.name().to_utf8());
        let qtype = query.query_type();
        let compiled = self.compiled.load();

        // 1. MagicDNS always has highest priority for internal mesh domains.
        if let Some(magic) = self.magic_dns.load().as_ref() {
            if magic.owns_domain(&qname) {
                if let Some(resp) = magic.resolve_wire(wire_query).await {
                    return Ok(resp);
                }
            }
        }

        // 2. Bootstrap domains (controller, proxy_exit endpoints, encrypted DNS hostnames)
        // ALWAYS resolve via `default_domain_resolver` to prevent tunnel/DNS bootstrap loops.
        if compiled.bootstrap_domains.matches(&qname) {
            if let Some(server) = compiled.servers.get(&compiled.spec.default_domain_resolver) {
                return self
                    .execute_server(&compiled, server, &request, &qname, qtype, wire_query)
                    .await;
            }
        }

        // 3. Evaluate `dns.rules[]` top-to-bottom.
        for rule in &compiled.rules {
            if !rule_matches(&compiled, rule, &qname, qtype) {
                continue;
            }
            if rule.action == DnsAction::Reject {
                return Ok(build_error_response(&request, ResponseCode::NXDomain)?);
            }
            let Some(server_tag) = rule.server.as_deref() else {
                continue;
            };
            let Some(server) = compiled.servers.get(server_tag) else {
                continue;
            };
            let resp = self
                .execute_server(&compiled, server, &request, &qname, qtype, wire_query)
                .await?;

            // Anti-poisoning response validation (sing-box `match_response` / `evaluate`):
            // if rule expects response IPs in specific CIDRs/rule-sets and response fails, fall through.
            if !rule.expect_rule_sets.is_empty() || !rule_has_empty_expect_ips(rule) {
                if let Ok(parsed) = Message::from_vec(&resp) {
                    let ips = extract_answer_ips(&parsed);
                    if !ips.is_empty() && !ips.iter().all(|&ip| ip_matches_expect(&compiled, rule, ip))
                    {
                        continue;
                    }
                }
            }
            self.record_reverse_mapping(&compiled, &qname, &resp);
            return Ok(resp);
        }

        // 4. Final fallback server.
        let final_server = compiled
            .servers
            .get(&compiled.spec.final_server)
            .or_else(|| {
                compiled
                    .magic_dns_tag
                    .as_deref()
                    .and_then(|tag| compiled.servers.get(tag))
            });
        if let Some(server) = final_server {
            let resp = self
                .execute_server(&compiled, server, &request, &qname, qtype, wire_query)
                .await?;
            self.record_reverse_mapping(&compiled, &qname, &resp);
            return Ok(resp);
        }

        Ok(build_error_response(&request, ResponseCode::ServFail)?)
    }

    async fn execute_server(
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
                    DnsServerSpec::Tls { domain_resolver, .. }
                    | DnsServerSpec::Https { domain_resolver, .. } => domain_resolver
                        .as_deref()
                        .unwrap_or(compiled.spec.default_domain_resolver.as_str()),
                    _ => compiled.spec.default_domain_resolver.as_str(),
                };
                let bootstrap = compiled.servers.get(domain_resolver_tag);
                if let Some(resolver) = self.upstream.load().as_ref() {
                    resolver.exchange(server, wire_query, bootstrap).await
                } else {
                    Ok(build_error_response(request, ResponseCode::ServFail)?)
                }
            }
        }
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

fn compile_dns_config(
    spec: DnsConfigSpec,
    rule_sets: &HashMap<String, RuleSetData>,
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
                if let (Ok(v4), Ok(v6)) = (inet4_range.parse(), inet6_range.parse()) {
                    if let Ok(pool) = FakeIpPool::new(v4, v6, *ttl_secs) {
                        fakeip = Some(Arc::new(pool));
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

    let mut rule_set_domains = HashMap::new();
    let mut rule_set_ips = HashMap::new();
    for (tag, data) in rule_sets {
        let mut dm = DomainMatcher::default();
        for d in &data.domains {
            dm.add_exact(d);
        }
        for s in &data.domain_suffixes {
            dm.add_suffix(s);
        }
        for k in &data.domain_keywords {
            dm.add_keyword(k);
        }
        for r in &data.domain_regexes {
            dm.add_regex(r);
        }
        rule_set_domains.insert(tag.clone(), dm);

        let mut im = IpCidrMatcher::default();
        for c in &data.ip_cidrs {
            im.insert(*c);
        }
        rule_set_ips.insert(tag.clone(), im);
    }

    let rules = spec
        .rules
        .iter()
        .map(compile_dns_rule)
        .collect();

    CompiledDnsConfig {
        spec,
        servers,
        rules,
        rule_set_domains,
        rule_set_ips,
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
    let mut expect_ips = IpCidrMatcher::default();
    for c in &rule.expect_response_cidrs {
        if let Ok(cidr) = c.parse::<IpCidr>() {
            expect_ips.insert(cidr);
        }
    }
    CompiledDnsRule {
        domains,
        rule_sets: rule.rule_sets.clone(),
        query_types,
        action: rule.action,
        server: rule.server.clone(),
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
    let has_domain_cond = !rule.rule_sets.is_empty()
        || !compiled.spec.rules.is_empty();
    let domain_hit = rule.domains.matches(qname)
        || rule.rule_sets.iter().any(|tag| {
            compiled
                .rule_set_domains
                .get(tag)
                .is_some_and(|dm| dm.matches(qname))
        });

    // If a rule specifies only query_types (like catch-all fakeip for A/AAAA), match all domains.
    if rule.rule_sets.is_empty() && is_rule_domain_empty(compiled, rule) {
        return has_domain_cond;
    }
    domain_hit
}

fn is_rule_domain_empty(compiled: &CompiledDnsConfig, rule: &CompiledDnsRule) -> bool {
    // Check whether the original rule had no domain constraints at all.
    let idx = compiled
        .rules
        .iter()
        .position(|r| std::ptr::eq(r, rule));
    idx.and_then(|i| compiled.spec.rules.get(i)).is_some_and(|raw| {
        raw.domains.is_empty()
            && raw.domain_suffixes.is_empty()
            && raw.domain_keywords.is_empty()
            && raw.rule_sets.is_empty()
    })
}

fn rule_has_empty_expect_ips(rule: &CompiledDnsRule) -> bool {
    !rule.expect_ips.matches("0.0.0.0".parse().unwrap())
        && !rule.expect_ips.matches("1.1.1.1".parse().unwrap())
        && rule.expect_rule_sets.is_empty()
}

fn ip_matches_expect(compiled: &CompiledDnsConfig, rule: &CompiledDnsRule, ip: IpAddr) -> bool {
    if rule.expect_ips.matches(ip) {
        return true;
    }
    rule.expect_rule_sets.iter().any(|tag| {
        compiled
            .rule_set_ips
            .get(tag)
            .is_some_and(|im| im.matches(ip))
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
            let ip = match server.tag() {
                "direct-dns" => "110.242.68.66".parse().unwrap(),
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
        router.apply_config(DnsConfigSpec::default(), &sets, &["easytier.zfgh.top".to_owned()]);

        // 1. MagicDNS -> virtual mesh IP (never FakeIP)
        let r1 = Message::from_vec(
            &router
                .handle_wire_query(&make_query("nas.et.net.", RecordType::A))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(extract_answer_ips(&r1), vec!["10.144.144.9".parse::<IpAddr>().unwrap()]);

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
                .handle_wire_query(&make_query("easytier.zfgh.top.", RecordType::A))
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
}
