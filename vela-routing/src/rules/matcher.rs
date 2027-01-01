//! Compiled high-speed rule matching engine with built-in anti-loop rules,
//! reversed-label domain suffix trie, PoptrieV4 / prefix-trie IPv4/IPv6 CIDR matching,
//! multi-field AND / nested logical (`any`/`all`/`invert`) evaluation, sub-rules,
//! non-terminal actions (`sniff`/`resolve`/`route_options`), and strictly-adjacent compaction.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use prefix_trie::PrefixSet;
use regex::{Regex, RegexSet};
use wildmatch::WildMatch;

use crate::model::{ConnectionMeta, RuleAction, RuleMatch, RuleRouteOptions, RuleSpec};
use crate::rules::binary_fuse::{BinaryFuse16, hash_str_64};
use crate::rules::poptrie::PoptrieV4;
use crate::rules::srs::{RuleSetData, normalize_domain};

const MAX_SUB_RULE_DEPTH: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct BuiltinBypassContext {
    /// Local Vela mesh virtual CIDRs + advertised `proxy_cidrs`.
    pub mesh_cidrs: Vec<IpCidr>,
    /// Underlay IPs (controller, proxy_exit public endpoints, active external server IPs).
    pub underlay_ips: Vec<IpAddr>,
    /// Underlay hostnames (always DIRECT to prevent tunnel bootstrap loops).
    pub underlay_domains: Vec<String>,
    /// MagicDNS zone suffixes (e.g. "et.net", "vela").
    pub magic_dns_zones: Vec<String>,
    /// Active configured FakeIP IPv4 CIDR (excluded from private/LAN bypass).
    pub fakeip_v4: Option<Ipv4Cidr>,
    /// Active configured FakeIP IPv6 CIDR (excluded from private/LAN bypass).
    pub fakeip_v6: Option<Ipv6Cidr>,
    /// Whether RFC1918/ULA/link-local private IPs should be bypassed directly.
    pub bypass_lan: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteEvalOptions {
    pub sniff_requested: bool,
    pub resolve_requested: bool,
    pub sniff_override_destination: Option<bool>,
    pub sniff_timeout_ms: Option<u32>,
    pub domain_strategy: Option<String>,
    pub udp_disable_domain_unmapping: Option<bool>,
}

impl RouteEvalOptions {
    fn merge_from(&mut self, opts: &RuleRouteOptions) {
        if let Some(v) = opts.sniff_override_destination {
            self.sniff_override_destination = Some(v);
        }
        if let Some(v) = opts.sniff_timeout_ms {
            self.sniff_timeout_ms = Some(v);
        }
        if let Some(v) = &opts.domain_strategy {
            self.domain_strategy = Some(v.clone());
        }
        if let Some(v) = opts.udp_disable_domain_unmapping {
            self.udp_disable_domain_unmapping = Some(v);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleMatchResult {
    Mesh(String),
    Direct(String),
    Reject(String),
    RejectDrop(String),
    HijackDns(String),
    Target { target: String, rule: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpOffloadRule {
    pub cidr: IpCidr,
    /// `"DIRECT"`, `"REJECT"`, `"MESH"`, or a policy group / endpoint target.
    pub target: String,
    pub is_override: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BpfIpPolicyPlan {
    pub final_target: String,
    pub ip_rules: Vec<IpOffloadRule>,
    pub has_domain_or_l4_rules: bool,
}

#[derive(Default)]
struct DomainTrieNode {
    terminal: bool,
    children: HashMap<String, DomainTrieNode>,
}

#[derive(Default)]
pub struct DomainMatcher {
    exact: HashSet<String>,
    exact_filter: Option<BinaryFuse16>,
    suffix_trie: DomainTrieNode,
    keywords: Vec<String>,
    regex_sources: Vec<String>,
    regexes: Vec<Regex>,
    pattern_set: Option<RegexSet>,
    has_any: bool,
}

impl DomainMatcher {
    pub fn is_empty(&self) -> bool {
        !self.has_any
    }

    pub fn add_exact(&mut self, domain: &str) {
        let d = normalize_domain(domain);
        if !d.is_empty() {
            self.exact.insert(d);
            self.exact_filter = None;
            self.has_any = true;
        }
    }

    pub fn add_suffix(&mut self, suffix: &str) {
        let s = normalize_domain(suffix);
        if s.is_empty() {
            return;
        }
        let mut node = &mut self.suffix_trie;
        for label in s.rsplit('.') {
            node = node.children.entry(label.to_owned()).or_default();
        }
        node.terminal = true;
        self.has_any = true;
    }

    pub fn add_keyword(&mut self, keyword: &str) {
        let k = keyword.trim().to_ascii_lowercase();
        if !k.is_empty() {
            self.keywords.push(k);
            self.pattern_set = None;
            self.has_any = true;
        }
    }

    pub fn add_regex(&mut self, pattern: &str) {
        if let Ok(re) = Regex::new(pattern) {
            self.regex_sources.push(pattern.to_owned());
            self.regexes.push(re);
            self.pattern_set = None;
            self.has_any = true;
        }
    }

    /// Compile compact L2-cache pre-filter (`BinaryFuse16`) and unified multi-pattern `RegexSet`.
    pub fn finalize(&mut self) {
        if self.exact.len() >= 64 {
            let mut hashes: Vec<u64> = self.exact.iter().map(|s| hash_str_64(s)).collect();
            hashes.sort_unstable();
            hashes.dedup();
            self.exact_filter = BinaryFuse16::build(&hashes);
        } else {
            self.exact_filter = None;
        }

        if !self.keywords.is_empty() || !self.regex_sources.is_empty() {
            let mut patterns = Vec::with_capacity(self.keywords.len() + self.regex_sources.len());
            for k in &self.keywords {
                patterns.push(regex::escape(k));
            }
            for r in &self.regex_sources {
                patterns.push(r.clone());
            }
            if let Ok(set) = RegexSet::new(&patterns) {
                self.pattern_set = Some(set);
                self.keywords.clear();
                self.regexes.clear();
            }
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        if !self.has_any {
            return false;
        }
        let trimmed = domain.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let norm_cow: std::borrow::Cow<'_, str> =
            if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
                std::borrow::Cow::Borrowed(trimmed)
            } else {
                std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
            };
        let norm = norm_cow.as_ref();
        if !self.exact.is_empty() {
            let may_contain = match &self.exact_filter {
                Some(filter) => filter.contains_hash(hash_str_64(norm)),
                None => true,
            };
            if may_contain && self.exact.contains(norm) {
                return true;
            }
        }
        let mut node = &self.suffix_trie;
        for label in norm.rsplit('.') {
            let Some(next) = node.children.get(label) else {
                break;
            };
            if next.terminal {
                return true;
            }
            node = next;
        }
        if let Some(set) = &self.pattern_set {
            if set.is_match(norm) {
                return true;
            }
        } else {
            if self.keywords.iter().any(|k| norm.contains(k.as_str())) {
                return true;
            }
            if self.regexes.iter().any(|re| re.is_match(norm)) {
                return true;
            }
        }
        false
    }
}

#[derive(Default)]
pub struct IpCidrMatcher {
    v4: PrefixSet<Ipv4Cidr>,
    v4_raw: Vec<Ipv4Cidr>,
    v4_fast: Option<PoptrieV4>,
    v6: PrefixSet<Ipv6Cidr>,
    has_any: bool,
}

impl IpCidrMatcher {
    pub fn is_empty(&self) -> bool {
        !self.has_any
    }

    pub fn insert(&mut self, cidr: IpCidr) {
        self.has_any = true;
        match cidr {
            IpCidr::V4(c) => {
                self.v4.insert(c);
                self.v4_raw.push(c);
                self.v4_fast = None;
            }
            IpCidr::V6(c) => {
                self.v6.insert(c);
            }
        }
    }

    pub fn insert_ip(&mut self, ip: IpAddr) {
        self.insert(IpCidr::new_host(ip));
    }

    /// Freeze IPv4 prefixes into an O(1) bitmap-compressed `PoptrieV4` when beneficial.
    pub fn finalize(&mut self) {
        if self.v4_raw.len() >= 8 {
            let entries: Vec<(Ipv4Cidr, u16)> = self.v4_raw.iter().map(|&c| (c, 1u16)).collect();
            self.v4_fast = Some(PoptrieV4::build(&entries));
        } else {
            self.v4_fast = None;
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        if !self.has_any {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => match &self.v4_fast {
                Some(fast) => fast.matches(v4),
                None => self.v4.get_lpm(&Ipv4Cidr::new_host(v4)).is_some(),
            },
            IpAddr::V6(v6) => self.v6.get_lpm(&Ipv6Cidr::new_host(v6)).is_some(),
        }
    }
}

#[derive(Default)]
struct PortMatcher {
    exact: HashSet<u16>,
    ranges: Vec<(u16, u16)>,
}

impl PortMatcher {
    fn from_specs(specs: &[String]) -> Option<Self> {
        let mut exact = HashSet::new();
        let mut ranges = Vec::new();
        for p in specs {
            for part in p.split('/') {
                let t = part.trim();
                if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
                    if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        ranges.push((s.min(e), s.max(e)));
                    }
                } else if let Ok(n) = t.parse::<u16>() {
                    exact.insert(n);
                }
            }
        }
        if exact.is_empty() && ranges.is_empty() {
            None
        } else {
            Some(Self { exact, ranges })
        }
    }

    fn matches(&self, port: u16) -> bool {
        port > 0
            && (self.exact.contains(&port)
                || self.ranges.iter().any(|&(s, e)| port >= s && port <= e))
    }
}

pub struct CompiledRuleSet {
    domains: DomainMatcher,
    ips: IpCidrMatcher,
    raw_ip_cidrs: Vec<IpCidr>,
    src_ips: IpCidrMatcher,
    ports: HashSet<u16>,
    port_ranges: Vec<(u16, u16)>,
    src_ports: HashSet<u16>,
    src_port_ranges: Vec<(u16, u16)>,
    process_names: HashSet<String>,
    process_paths: Vec<WildMatch>,
    networks: HashSet<u8>,
}

impl CompiledRuleSet {
    pub fn from_data(data: &RuleSetData) -> Self {
        let mut domains = DomainMatcher::default();
        for d in &data.domains {
            domains.add_exact(d);
        }
        for s in &data.domain_suffixes {
            domains.add_suffix(s);
        }
        for k in &data.domain_keywords {
            domains.add_keyword(k);
        }
        for r in &data.domain_regexes {
            domains.add_regex(r);
        }
        domains.finalize();

        let mut ips = IpCidrMatcher::default();
        for c in &data.ip_cidrs {
            ips.insert(*c);
        }
        ips.finalize();

        let mut src_ips = IpCidrMatcher::default();
        for c in &data.src_ip_cidrs {
            src_ips.insert(*c);
        }
        src_ips.finalize();

        let process_names = data
            .process_names
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let process_paths = data
            .process_paths
            .iter()
            .map(|s| WildMatch::new(&s.trim().to_ascii_lowercase()))
            .collect();
        let networks = parse_network_protos(&data.networks);

        Self {
            domains,
            ips,
            raw_ip_cidrs: data.ip_cidrs.clone(),
            src_ips,
            ports: data.ports.iter().copied().collect(),
            port_ranges: data.port_ranges.clone(),
            src_ports: data.src_ports.iter().copied().collect(),
            src_port_ranges: data.src_port_ranges.clone(),
            process_names,
            process_paths,
            networks,
        }
    }

    pub fn ip_cidrs(&self) -> &[IpCidr] {
        &self.raw_ip_cidrs
    }

    pub fn has_domain_rules(&self) -> bool {
        !self.domains.is_empty()
    }

    pub fn is_pure_ip_set(&self) -> bool {
        !self.raw_ip_cidrs.is_empty()
            && self.domains.is_empty()
            && self.src_ips.is_empty()
            && self.ports.is_empty()
            && self.port_ranges.is_empty()
            && self.src_ports.is_empty()
            && self.src_port_ranges.is_empty()
            && self.process_names.is_empty()
            && self.process_paths.is_empty()
            && self.networks.is_empty()
    }

    fn matches(
        &self,
        meta: &ConnectionMeta,
        fakeip_v4: Option<Ipv4Cidr>,
        fakeip_v6: Option<Ipv6Cidr>,
    ) -> bool {
        if let Some(domain) = &meta.domain {
            if self.domains.matches(domain) {
                return true;
            }
        }
        if let Some(ip) = meta.dst_ip {
            if !is_fakeip_addr(ip, fakeip_v4, fakeip_v6) && self.ips.matches(ip) {
                return true;
            }
        }
        if let Some(ip) = meta.src_ip {
            if self.src_ips.matches(ip) {
                return true;
            }
        }
        if meta.dst_port > 0
            && (self.ports.contains(&meta.dst_port)
                || self
                    .port_ranges
                    .iter()
                    .any(|&(s, e)| meta.dst_port >= s && meta.dst_port <= e))
        {
            return true;
        }
        if meta.src_port > 0
            && (self.src_ports.contains(&meta.src_port)
                || self
                    .src_port_ranges
                    .iter()
                    .any(|&(s, e)| meta.src_port >= s && meta.src_port <= e))
        {
            return true;
        }
        if !self.process_names.is_empty() {
            if meta
                .process_name
                .as_deref()
                .is_some_and(|p| self.process_names.contains(&p.to_ascii_lowercase()))
            {
                return true;
            }
        }
        if !self.process_paths.is_empty() {
            if let Some(path) = meta.process_path.as_deref() {
                let lower = path.to_ascii_lowercase();
                if self.process_paths.iter().any(|wm| wm.matches(&lower)) {
                    return true;
                }
            }
        }
        if !self.networks.is_empty() && self.networks.contains(&meta.proto) {
            return true;
        }
        false
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains.matches(domain)
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.ips.matches(ip)
    }
}

struct CompiledMatcher {
    network: Option<HashSet<u8>>,
    sniff_protocol: Option<HashSet<String>>,
    inbound: Option<HashSet<String>>,
    inbound_user: Option<HashSet<String>>,
    domains: Option<DomainMatcher>,
    ip_cidr: Option<IpCidrMatcher>,
    src_ip_cidr: Option<IpCidrMatcher>,
    ip_is_private: Option<bool>,
    src_ip_is_private: Option<bool>,
    dst_port: Option<PortMatcher>,
    src_port: Option<PortMatcher>,
    rule_set: Vec<String>,
    process_name: Option<HashSet<String>>,
    process_path: Vec<WildMatch>,
    app_package: Option<HashSet<String>>,
    uid: Option<HashSet<u32>>,
    dscp: Option<HashSet<u8>>,
    wifi_ssid: Option<HashSet<String>>,
    network_type: Option<HashSet<String>>,
    mesh_network: Option<HashSet<String>>,
    member_group: Option<HashSet<String>>,
    any: Vec<CompiledMatcher>,
    all: Vec<CompiledMatcher>,
    invert: bool,
    #[allow(dead_code)]
    no_resolve: bool,
}

impl CompiledMatcher {
    fn from_spec(m: &RuleMatch) -> Self {
        let network = {
            let s = parse_network_protos(&m.network);
            if s.is_empty() { None } else { Some(s) }
        };
        let sniff_protocol = non_empty_lower_set(&m.sniff_protocol);
        let inbound = non_empty_lower_set(&m.inbound);
        let inbound_user = non_empty_exact_set(&m.inbound_user);

        let domains = if !m.domain.is_empty()
            || !m.domain_suffix.is_empty()
            || !m.domain_keyword.is_empty()
            || !m.domain_regex.is_empty()
        {
            let mut dm = DomainMatcher::default();
            for v in &m.domain {
                dm.add_exact(v);
            }
            for v in &m.domain_suffix {
                dm.add_suffix(v);
            }
            for v in &m.domain_keyword {
                dm.add_keyword(v);
            }
            for v in &m.domain_regex {
                dm.add_regex(v);
            }
            dm.finalize();
            Some(dm)
        } else {
            None
        };

        let ip_cidr = compile_ip_matcher(&m.ip_cidr);
        let src_ip_cidr = compile_ip_matcher(&m.src_ip_cidr);
        let dst_port = PortMatcher::from_specs(&m.dst_port);
        let src_port = PortMatcher::from_specs(&m.src_port);
        let process_name = non_empty_lower_set(&m.process_name);
        let process_path = m
            .process_path
            .iter()
            .map(|p| WildMatch::new(&p.trim().to_ascii_lowercase()))
            .collect();
        let app_package = non_empty_lower_set(&m.app_package);
        let uid = if m.uid.is_empty() {
            None
        } else {
            Some(m.uid.iter().copied().collect())
        };
        let dscp = if m.dscp.is_empty() {
            None
        } else {
            Some(m.dscp.iter().copied().collect())
        };
        let wifi_ssid = non_empty_exact_set(&m.wifi_ssid);
        let network_type = non_empty_lower_set(&m.network_type);
        let mesh_network = non_empty_lower_set(&m.mesh_network);
        let member_group = non_empty_lower_set(&m.member_group);

        let any = m.any.iter().map(Self::from_spec).collect();
        let all = m.all.iter().map(Self::from_spec).collect();

        Self {
            network,
            sniff_protocol,
            inbound,
            inbound_user,
            domains,
            ip_cidr,
            src_ip_cidr,
            ip_is_private: m.ip_is_private,
            src_ip_is_private: m.src_ip_is_private,
            dst_port,
            src_port,
            rule_set: m.rule_set.clone(),
            process_name,
            process_path,
            app_package,
            uid,
            dscp,
            wifi_ssid,
            network_type,
            mesh_network,
            member_group,
            any,
            all,
            invert: m.invert,
            no_resolve: m.no_resolve,
        }
    }

    fn matches(
        &self,
        meta: &ConnectionMeta,
        rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
        private_ips: &IpCidrMatcher,
        fakeip_v4: Option<Ipv4Cidr>,
        fakeip_v6: Option<Ipv6Cidr>,
    ) -> bool {
        let mut ok = true;

        if let Some(protos) = &self.network {
            if !protos.contains(&meta.proto) {
                ok = false;
            }
        }
        if ok {
            if let Some(sniffs) = &self.sniff_protocol {
                if !meta
                    .sniff_protocol
                    .as_deref()
                    .is_some_and(|s| sniffs.contains(&s.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(inbounds) = &self.inbound {
                if !meta
                    .inbound
                    .as_deref()
                    .is_some_and(|s| inbounds.contains(&s.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(users) = &self.inbound_user {
                if !meta
                    .inbound_user
                    .as_deref()
                    .is_some_and(|u| users.contains(u))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(dm) = &self.domains {
                if !meta.domain.as_deref().is_some_and(|d| dm.matches(d)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(ips) = &self.ip_cidr {
                if !meta.dst_ip.is_some_and(|ip| ips.matches(ip)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(sips) = &self.src_ip_cidr {
                if !meta.src_ip.is_some_and(|ip| sips.matches(ip)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(expect_priv) = self.ip_is_private {
                let is_priv = meta.dst_ip.is_some_and(|ip| {
                    private_ips.matches(ip) && !is_fakeip_addr(ip, fakeip_v4, fakeip_v6)
                });
                if is_priv != expect_priv {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(expect_priv) = self.src_ip_is_private {
                let is_priv = meta.src_ip.is_some_and(|ip| private_ips.matches(ip));
                if is_priv != expect_priv {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(pm) = &self.dst_port {
                if !pm.matches(meta.dst_port) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(pm) = &self.src_port {
                if !pm.matches(meta.src_port) {
                    ok = false;
                }
            }
        }
        if ok && !self.rule_set.is_empty() {
            let hit = self.rule_set.iter().any(|tag| {
                rule_sets
                    .get(tag)
                    .is_some_and(|s| s.matches(meta, fakeip_v4, fakeip_v6))
            });
            if !hit {
                ok = false;
            }
        }
        if ok {
            if let Some(names) = &self.process_name {
                if !meta
                    .process_name
                    .as_deref()
                    .is_some_and(|p| names.contains(&p.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok && !self.process_path.is_empty() {
            let hit = meta.process_path.as_deref().is_some_and(|p| {
                let lower = p.to_ascii_lowercase();
                self.process_path.iter().any(|wm| wm.matches(&lower))
            });
            if !hit {
                ok = false;
            }
        }
        if ok {
            if let Some(pkgs) = &self.app_package {
                if !meta
                    .app_package
                    .as_deref()
                    .is_some_and(|p| pkgs.contains(&p.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(uids) = &self.uid {
                if !meta.uid.is_some_and(|u| uids.contains(&u)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(dscps) = &self.dscp {
                if !meta.dscp.is_some_and(|d| dscps.contains(&d)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(ssids) = &self.wifi_ssid {
                if !meta.wifi_ssid.as_deref().is_some_and(|s| ssids.contains(s)) {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(types) = &self.network_type {
                if !meta
                    .network_type
                    .as_deref()
                    .is_some_and(|t| types.contains(&t.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(nets) = &self.mesh_network {
                if !meta
                    .mesh_network
                    .as_deref()
                    .is_some_and(|n| nets.contains(&n.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok {
            if let Some(groups) = &self.member_group {
                if !meta
                    .member_groups
                    .iter()
                    .any(|g| groups.contains(&g.to_ascii_lowercase()))
                {
                    ok = false;
                }
            }
        }
        if ok && !self.any.is_empty() {
            if !self
                .any
                .iter()
                .any(|sub| sub.matches(meta, rule_sets, private_ips, fakeip_v4, fakeip_v6))
            {
                ok = false;
            }
        }
        if ok && !self.all.is_empty() {
            if !self
                .all
                .iter()
                .all(|sub| sub.matches(meta, rule_sets, private_ips, fakeip_v4, fakeip_v6))
            {
                ok = false;
            }
        }

        if self.invert { !ok } else { ok }
    }
}

struct CompiledUserRule {
    label: String,
    matcher: CompiledMatcher,
    action: RuleAction,
    target: String,
    sub_rule: Option<String>,
    route_options: Option<RuleRouteOptions>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompactKind {
    PureDomain,
    PureIpCidr,
    PureRuleSet,
    General,
}

struct PendingRule {
    kind: CompactKind,
    label: String,
    matcher: RuleMatch,
    action: RuleAction,
    target: String,
    sub_rule: Option<String>,
    route_options: Option<RuleRouteOptions>,
}

pub struct CompiledRuleEngine {
    mesh_ips: IpCidrMatcher,
    mesh_domains: DomainMatcher,
    underlay_ips: IpCidrMatcher,
    underlay_domains: DomainMatcher,
    private_ips: IpCidrMatcher,
    fakeip_v4: Option<Ipv4Cidr>,
    fakeip_v6: Option<Ipv6Cidr>,
    bypass_lan: bool,
    rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
    override_rules: Vec<CompiledUserRule>,
    user_rules: Vec<CompiledUserRule>,
    sub_rules: HashMap<String, Vec<CompiledUserRule>>,
    offload_ip_rules: Vec<IpOffloadRule>,
    has_domain_or_l4_rules: bool,
}

impl CompiledRuleEngine {
    pub fn compile(
        rules: &[RuleSpec],
        rule_sets: &HashMap<String, RuleSetData>,
        bypass: &BuiltinBypassContext,
    ) -> Self {
        let mut compiled_sets = HashMap::with_capacity(rule_sets.len());
        for (tag, data) in rule_sets {
            compiled_sets.insert(tag.clone(), Arc::new(CompiledRuleSet::from_data(data)));
        }
        Self::compile_with_shared_sets(rules, &compiled_sets, bypass)
    }

    pub fn compile_with_shared_sets(
        rules: &[RuleSpec],
        compiled_sets: &HashMap<String, Arc<CompiledRuleSet>>,
        bypass: &BuiltinBypassContext,
    ) -> Self {
        Self::compile_policy_rules(&[], rules, &BTreeMap::new(), compiled_sets, bypass)
    }

    pub fn compile_policy_rules(
        override_specs: &[RuleSpec],
        rule_specs: &[RuleSpec],
        sub_rule_specs: &BTreeMap<String, Vec<RuleSpec>>,
        compiled_sets: &HashMap<String, Arc<CompiledRuleSet>>,
        bypass: &BuiltinBypassContext,
    ) -> Self {
        let mut mesh_ips = IpCidrMatcher::default();
        for c in &bypass.mesh_cidrs {
            mesh_ips.insert(*c);
        }
        mesh_ips.finalize();

        let mut mesh_domains = DomainMatcher::default();
        for z in &bypass.magic_dns_zones {
            mesh_domains.add_suffix(z);
        }
        mesh_domains.finalize();

        let mut underlay_ips = IpCidrMatcher::default();
        for &ip in &bypass.underlay_ips {
            underlay_ips.insert_ip(ip);
        }
        underlay_ips.finalize();

        let mut underlay_domains = DomainMatcher::default();
        for d in &bypass.underlay_domains {
            underlay_domains.add_exact(d);
        }
        underlay_domains.finalize();

        let private_ips = build_private_ip_matcher();

        let override_rules = compile_rule_list(override_specs);
        let user_rules = compile_rule_list(rule_specs);
        let mut sub_rules = HashMap::with_capacity(sub_rule_specs.len());
        for (name, list) in sub_rule_specs {
            sub_rules.insert(name.clone(), compile_rule_list(list));
        }

        let mut offload_ip_rules = Vec::new();
        let mut has_domain_or_l4_rules = false;
        collect_bpf_offload_info(
            override_specs,
            true,
            compiled_sets,
            &mut offload_ip_rules,
            &mut has_domain_or_l4_rules,
        );
        collect_bpf_offload_info(
            rule_specs,
            false,
            compiled_sets,
            &mut offload_ip_rules,
            &mut has_domain_or_l4_rules,
        );

        Self {
            mesh_ips,
            mesh_domains,
            underlay_ips,
            underlay_domains,
            private_ips,
            fakeip_v4: bypass.fakeip_v4,
            fakeip_v6: bypass.fakeip_v6,
            bypass_lan: bypass.bypass_lan.unwrap_or(true),
            rule_sets: compiled_sets.clone(),
            override_rules,
            user_rules,
            sub_rules,
            offload_ip_rules,
            has_domain_or_l4_rules,
        }
    }

    pub fn shared_rule_sets(&self) -> HashMap<String, Arc<CompiledRuleSet>> {
        self.rule_sets.clone()
    }

    pub fn offload_ip_rules(&self) -> &[IpOffloadRule] {
        &self.offload_ip_rules
    }

    pub fn has_domain_or_l4_rules(&self) -> bool {
        self.has_domain_or_l4_rules
    }

    /// Number of compiled rules after strictly-adjacent compaction (useful for telemetry/tests).
    pub fn compiled_rule_count(&self) -> usize {
        self.override_rules.len() + self.user_rules.len()
    }

    pub fn matches_rule_set_domain(&self, tag: &str, domain: &str) -> bool {
        self.rule_sets
            .get(tag)
            .is_some_and(|set| set.matches_domain(domain))
    }

    pub fn matches_rule_set_ip(&self, tag: &str, ip: IpAddr) -> bool {
        self.rule_sets
            .get(tag)
            .is_some_and(|set| set.matches_ip(ip))
    }

    /// Evaluate un-overridable built-in anti-loop rules (VELA-MESH > UNDERLAY > PRIVATE).
    pub fn match_builtin(&self, meta: &ConnectionMeta) -> Option<RuleMatchResult> {
        if let Some(ip) = meta.dst_ip {
            if self.mesh_ips.matches(ip) {
                return Some(RuleMatchResult::Mesh("BUILTIN:VELA-MESH".to_owned()));
            }
        }
        if let Some(domain) = &meta.domain {
            if self.mesh_domains.matches(domain) {
                return Some(RuleMatchResult::Mesh("BUILTIN:VELA-MESH-DNS".to_owned()));
            }
        }
        if let Some(ip) = meta.dst_ip {
            if self.underlay_ips.matches(ip) {
                return Some(RuleMatchResult::Direct("BUILTIN:UNDERLAY".to_owned()));
            }
        }
        if let Some(domain) = &meta.domain {
            if self.underlay_domains.matches(domain) {
                return Some(RuleMatchResult::Direct("BUILTIN:UNDERLAY-DNS".to_owned()));
            }
        }
        if self.bypass_lan {
            if let Some(ip) = meta.dst_ip {
                if self.private_ips.matches(ip)
                    && !is_fakeip_addr(ip, self.fakeip_v4, self.fakeip_v6)
                {
                    return Some(RuleMatchResult::Direct("BUILTIN:PRIVATE".to_owned()));
                }
            }
        }
        None
    }

    pub fn match_user_rules(&self, meta: &ConnectionMeta) -> Option<RuleMatchResult> {
        self.match_user_rules_with_options(meta).0
    }

    pub fn match_user_rules_with_options(
        &self,
        meta: &ConnectionMeta,
    ) -> (Option<RuleMatchResult>, RouteEvalOptions) {
        let mut opts = RouteEvalOptions::default();
        if let Some(res) = self.eval_rule_slice(&self.override_rules, meta, &mut opts, 0) {
            return (Some(res), opts);
        }
        let res = self.eval_rule_slice(&self.user_rules, meta, &mut opts, 0);
        (res, opts)
    }

    fn eval_rule_slice(
        &self,
        rules: &[CompiledUserRule],
        meta: &ConnectionMeta,
        opts: &mut RouteEvalOptions,
        depth: usize,
    ) -> Option<RuleMatchResult> {
        if depth > MAX_SUB_RULE_DEPTH {
            return None;
        }
        for rule in rules {
            if !rule.matcher.matches(
                meta,
                &self.rule_sets,
                &self.private_ips,
                self.fakeip_v4,
                self.fakeip_v6,
            ) {
                continue;
            }
            if let Some(ro) = &rule.route_options {
                opts.merge_from(ro);
            }
            match rule.action {
                RuleAction::Sniff => {
                    opts.sniff_requested = true;
                }
                RuleAction::Resolve => {
                    opts.resolve_requested = true;
                }
                RuleAction::RouteOptions => {}
                RuleAction::SubRule => {
                    if let Some(sub_name) = rule.sub_rule.as_deref() {
                        if let Some(sub_list) = self.sub_rules.get(sub_name) {
                            if let Some(hit) = self.eval_rule_slice(sub_list, meta, opts, depth + 1)
                            {
                                return Some(hit);
                            }
                        }
                    }
                }
                RuleAction::HijackDns => {
                    return Some(RuleMatchResult::HijackDns(rule.label.clone()));
                }
                RuleAction::Reject => {
                    return Some(RuleMatchResult::Reject(rule.label.clone()));
                }
                RuleAction::RejectDrop => {
                    return Some(RuleMatchResult::RejectDrop(rule.label.clone()));
                }
                RuleAction::Route => {
                    return Some(target_to_result(&rule.target, &rule.label));
                }
            }
        }
        None
    }
}

fn target_to_result(target: &str, label: &str) -> RuleMatchResult {
    match target.trim() {
        "DIRECT" | "direct" => RuleMatchResult::Direct(label.to_owned()),
        "REJECT" | "reject" => RuleMatchResult::Reject(label.to_owned()),
        "REJECT-DROP" | "reject-drop" | "reject_drop" => {
            RuleMatchResult::RejectDrop(label.to_owned())
        }
        "MESH" | "mesh" | "vela-mesh" => RuleMatchResult::Mesh(label.to_owned()),
        other => RuleMatchResult::Target {
            target: other.to_owned(),
            rule: label.to_owned(),
        },
    }
}

fn effective_rule_match(rule: &RuleSpec) -> RuleMatch {
    match &rule.condition {
        Some(cond) => {
            let mut legacy = RuleMatch::from_legacy_condition(cond);
            if rule.matcher.is_empty() {
                legacy.invert = rule.matcher.invert;
                legacy.no_resolve = rule.matcher.no_resolve;
                legacy
            } else {
                let mut rhs = rule.matcher.clone();
                let invert = rhs.invert;
                let no_resolve = rhs.no_resolve;
                rhs.invert = false;
                rhs.no_resolve = false;
                RuleMatch {
                    all: vec![legacy, rhs],
                    invert,
                    no_resolve,
                    ..Default::default()
                }
            }
        }
        None => rule.matcher.clone(),
    }
}

fn classify_compact_kind(m: &RuleMatch, action: RuleAction) -> CompactKind {
    if action != RuleAction::Route || m.invert {
        return CompactKind::General;
    }
    let has_other_common = !m.network.is_empty()
        || !m.sniff_protocol.is_empty()
        || !m.inbound.is_empty()
        || !m.inbound_user.is_empty()
        || !m.src_ip_cidr.is_empty()
        || m.ip_is_private.is_some()
        || m.src_ip_is_private.is_some()
        || !m.dst_port.is_empty()
        || !m.src_port.is_empty()
        || !m.process_name.is_empty()
        || !m.process_path.is_empty()
        || !m.app_package.is_empty()
        || !m.uid.is_empty()
        || !m.dscp.is_empty()
        || !m.wifi_ssid.is_empty()
        || !m.network_type.is_empty()
        || !m.mesh_network.is_empty()
        || !m.member_group.is_empty()
        || !m.any.is_empty()
        || !m.all.is_empty();
    if has_other_common {
        return CompactKind::General;
    }
    let has_domain = !m.domain.is_empty()
        || !m.domain_suffix.is_empty()
        || !m.domain_keyword.is_empty()
        || !m.domain_regex.is_empty();
    let has_ip = !m.ip_cidr.is_empty();
    let has_rs = !m.rule_set.is_empty();
    match (has_domain, has_ip, has_rs) {
        (true, false, false) => CompactKind::PureDomain,
        (false, true, false) => CompactKind::PureIpCidr,
        (false, false, true) => CompactKind::PureRuleSet,
        _ => CompactKind::General,
    }
}

/// Compile a rule list with strictly-adjacent identical-target compaction (preserving exact priority).
fn compile_rule_list(specs: &[RuleSpec]) -> Vec<CompiledUserRule> {
    let mut pending: Vec<PendingRule> = Vec::new();
    for rule in specs {
        if !rule.enabled {
            continue;
        }
        let label = if rule.name.is_empty() {
            rule.id.clone()
        } else {
            rule.name.clone()
        };
        let eff = effective_rule_match(rule);
        let kind = classify_compact_kind(&eff, rule.action);

        let merged = if kind != CompactKind::General && rule.route_options.is_none() {
            if let Some(last) = pending.last_mut() {
                if last.kind == kind
                    && last.action == rule.action
                    && last.target == rule.target
                    && last.matcher.no_resolve == eff.no_resolve
                    && last.route_options.is_none()
                {
                    match kind {
                        CompactKind::PureDomain => {
                            last.matcher.domain.extend(eff.domain.clone());
                            last.matcher.domain_suffix.extend(eff.domain_suffix.clone());
                            last.matcher
                                .domain_keyword
                                .extend(eff.domain_keyword.clone());
                            last.matcher.domain_regex.extend(eff.domain_regex.clone());
                            true
                        }
                        CompactKind::PureIpCidr => {
                            last.matcher.ip_cidr.extend(eff.ip_cidr.clone());
                            true
                        }
                        CompactKind::PureRuleSet => {
                            for tag in &eff.rule_set {
                                if !last.matcher.rule_set.contains(tag) {
                                    last.matcher.rule_set.push(tag.clone());
                                }
                            }
                            true
                        }
                        CompactKind::General => false,
                    }
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if !merged {
            pending.push(PendingRule {
                kind,
                label,
                matcher: eff,
                action: rule.action,
                target: rule.target.clone(),
                sub_rule: rule.sub_rule.clone(),
                route_options: rule.route_options.clone(),
            });
        }
    }

    pending
        .into_iter()
        .map(|p| CompiledUserRule {
            label: p.label,
            matcher: CompiledMatcher::from_spec(&p.matcher),
            action: p.action,
            target: p.target,
            sub_rule: p.sub_rule,
            route_options: p.route_options,
        })
        .collect()
}

fn collect_bpf_offload_info(
    specs: &[RuleSpec],
    is_override: bool,
    compiled_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    out_ip_rules: &mut Vec<IpOffloadRule>,
    has_domain_or_l4: &mut bool,
) {
    for rule in specs {
        if !rule.enabled {
            continue;
        }
        let eff = effective_rule_match(rule);
        let eff_target = match rule.action {
            RuleAction::Reject | RuleAction::RejectDrop => "REJECT".to_owned(),
            RuleAction::Route => rule.target.clone(),
            _ => {
                *has_domain_or_l4 = true;
                continue;
            }
        };
        let kind = classify_compact_kind(&eff, RuleAction::Route);
        match kind {
            CompactKind::PureIpCidr => {
                for raw in &eff.ip_cidr {
                    if let Ok(c) = raw.trim().parse::<IpCidr>() {
                        out_ip_rules.push(IpOffloadRule {
                            cidr: c,
                            target: eff_target.clone(),
                            is_override,
                        });
                    } else if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                        out_ip_rules.push(IpOffloadRule {
                            cidr: IpCidr::new_host(ip),
                            target: eff_target.clone(),
                            is_override,
                        });
                    }
                }
            }
            CompactKind::PureRuleSet => {
                let mut pure_ip_only = true;
                for tag in &eff.rule_set {
                    if let Some(rs) = compiled_sets.get(tag) {
                        if rs.is_pure_ip_set() {
                            for &c in rs.ip_cidrs() {
                                out_ip_rules.push(IpOffloadRule {
                                    cidr: c,
                                    target: eff_target.clone(),
                                    is_override,
                                });
                            }
                        } else {
                            pure_ip_only = false;
                        }
                    } else {
                        pure_ip_only = false;
                    }
                }
                if !pure_ip_only {
                    *has_domain_or_l4 = true;
                }
            }
            _ => {
                // `ip_is_private` is already handled directly in BPF private bypass; anything else
                // (domain / L4 / process / logical rules) requires userspace/TPROXY inspection.
                let is_only_private_check = eff.ip_is_private.is_some()
                    && eff.domain.is_empty()
                    && eff.domain_suffix.is_empty()
                    && eff.domain_keyword.is_empty()
                    && eff.domain_regex.is_empty()
                    && eff.network.is_empty()
                    && eff.dst_port.is_empty()
                    && eff.src_port.is_empty()
                    && eff.rule_set.is_empty()
                    && eff.any.is_empty()
                    && eff.all.is_empty()
                    && !eff.invert;
                if !is_only_private_check {
                    *has_domain_or_l4 = true;
                }
            }
        }
    }
}

fn compile_ip_matcher(values: &[String]) -> Option<IpCidrMatcher> {
    if values.is_empty() {
        return None;
    }
    let mut m = IpCidrMatcher::default();
    for v in values {
        if let Ok(c) = v.trim().parse::<IpCidr>() {
            m.insert(c);
        } else if let Ok(ip) = v.trim().parse::<IpAddr>() {
            m.insert_ip(ip);
        }
    }
    if m.is_empty() {
        None
    } else {
        m.finalize();
        Some(m)
    }
}

fn parse_network_protos(values: &[String]) -> HashSet<u8> {
    let mut set = HashSet::new();
    for v in values {
        match v.trim().to_ascii_lowercase().as_str() {
            "tcp" => {
                set.insert(6);
            }
            "udp" => {
                set.insert(17);
            }
            "icmp" => {
                set.insert(1);
            }
            "icmpv6" => {
                set.insert(58);
            }
            other => {
                if let Ok(num) = other.parse::<u8>() {
                    set.insert(num);
                }
            }
        }
    }
    set
}

fn non_empty_lower_set(values: &[String]) -> Option<HashSet<String>> {
    let set: HashSet<String> = values
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

fn non_empty_exact_set(values: &[String]) -> Option<HashSet<String>> {
    let set: HashSet<String> = values
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

fn build_private_ip_matcher() -> IpCidrMatcher {
    let mut m = IpCidrMatcher::default();
    for s in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "2001:db8::/32",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8",
    ] {
        if let Ok(c) = s.parse::<IpCidr>() {
            m.insert(c);
        }
    }
    m.finalize();
    m
}

pub(crate) fn is_fakeip_addr(
    ip: IpAddr,
    fakeip_v4: Option<Ipv4Cidr>,
    fakeip_v6: Option<Ipv6Cidr>,
) -> bool {
    match ip {
        IpAddr::V4(v4) => fakeip_v4.is_some_and(|c| c.contains(&v4)),
        IpAddr::V6(v6) => fakeip_v6.is_some_and(|c| c.contains(&v6)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RuleCondition, RuleMatch, RuleRouteOptions};

    #[test]
    fn domain_suffix_trie_respects_label_boundaries() {
        let mut m = DomainMatcher::default();
        m.add_suffix("google.com");
        assert!(m.matches("google.com"));
        assert!(m.matches("www.google.com."));
        assert!(m.matches("a.b.GOOGLE.COM"));
        assert!(!m.matches("notgoogle.com"));
        assert!(!m.matches("google.com.evil.org"));
    }

    #[test]
    fn fakeip_v6_is_not_bypassed_by_private_ula_rule() {
        let bypass = BuiltinBypassContext {
            fakeip_v4: Some("198.18.0.0/15".parse().unwrap()),
            fakeip_v6: Some("fc00:f853:ccd:e793::/64".parse().unwrap()),
            ..Default::default()
        };
        let engine = CompiledRuleEngine::compile(&[], &HashMap::new(), &bypass);
        let fake_v6 = ConnectionMeta {
            dst_ip: Some("fc00:f853:ccd:e793::10".parse().unwrap()),
            ..Default::default()
        };
        assert!(engine.match_builtin(&fake_v6).is_none());

        let lan_ula = ConnectionMeta {
            dst_ip: Some("fd00:1:1::5".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(
            engine.match_builtin(&lan_ula),
            Some(RuleMatchResult::Direct(_))
        ));

        // Without configured FakeIP ranges (RealIp mode), fc00::/18 and 198.18.0.0/15 are NOT FakeIP.
        let real_ip_engine =
            CompiledRuleEngine::compile(&[], &HashMap::new(), &BuiltinBypassContext::default());
        assert!(!is_fakeip_addr("198.18.0.10".parse().unwrap(), None, None));
        assert!(!is_fakeip_addr("fc00::1".parse().unwrap(), None, None));
        assert!(matches!(
            real_ip_engine.match_builtin(&ConnectionMeta {
                dst_ip: Some("fc00::1".parse().unwrap()),
                ..Default::default()
            }),
            Some(RuleMatchResult::Direct(_))
        ));
        assert!(matches!(
            real_ip_engine.match_builtin(&ConnectionMeta {
                dst_ip: Some("fc00:f853:ccd:e793::10".parse().unwrap()),
                ..Default::default()
            }),
            Some(RuleMatchResult::Direct(_))
        ));
    }

    #[test]
    fn custom_fakeip_v6_range_excluded_from_private_bypass() {
        let bypass = BuiltinBypassContext {
            fakeip_v6: Some("fd99:dead:beef::/48".parse().unwrap()),
            ..Default::default()
        };
        let engine = CompiledRuleEngine::compile(&[], &HashMap::new(), &bypass);
        let custom_fake = ConnectionMeta {
            dst_ip: Some("fd99:dead:beef::42".parse().unwrap()),
            ..Default::default()
        };
        assert!(engine.match_builtin(&custom_fake).is_none());
    }

    #[test]
    fn multi_field_and_nested_any_all_invert_and_sub_rules_work() {
        let mut sub_rules = BTreeMap::new();
        sub_rules.insert(
            "media".to_owned(),
            vec![
                RuleSpec::from_matcher(
                    "sub-yt-quic",
                    "block-yt-quic",
                    RuleMatch {
                        network: vec!["udp".to_owned()],
                        dst_port: vec!["443".to_owned()],
                        domain_suffix: vec!["googlevideo.com".to_owned()],
                        ..Default::default()
                    },
                    "REJECT-DROP",
                ),
                RuleSpec::from_matcher(
                    "sub-yt-tcp",
                    "proxy-yt",
                    RuleMatch {
                        domain_suffix: vec!["youtube.com".to_owned(), "googlevideo.com".to_owned()],
                        ..Default::default()
                    },
                    "STREAM",
                ),
            ],
        );

        let rules = vec![
            // Non-terminal sniff + route_options
            RuleSpec {
                id: "sniff-all".to_owned(),
                action: RuleAction::Sniff,
                route_options: Some(RuleRouteOptions {
                    sniff_override_destination: Some(true),
                    sniff_timeout_ms: Some(300),
                    ..Default::default()
                }),
                ..Default::default()
            },
            // Sub-rule dispatch for tproxy/tun inbound
            RuleSpec {
                id: "enter-media".to_owned(),
                matcher: RuleMatch {
                    inbound: vec!["tproxy".to_owned(), "tun".to_owned()],
                    ..Default::default()
                },
                action: RuleAction::SubRule,
                sub_rule: Some("media".to_owned()),
                ..Default::default()
            },
            // Nested logical OR + NOT (invert)
            RuleSpec::from_matcher(
                "ai-non-cn",
                "ai-non-cn",
                RuleMatch {
                    all: vec![
                        RuleMatch {
                            any: vec![
                                RuleMatch {
                                    domain_suffix: vec!["openai.com".to_owned()],
                                    ..Default::default()
                                },
                                RuleMatch {
                                    domain_suffix: vec!["anthropic.com".to_owned()],
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                        RuleMatch {
                            src_ip_cidr: vec!["10.0.2.99/32".to_owned()],
                            invert: true,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                "AI",
            ),
            // Legacy RuleCondition compatibility
            RuleSpec::legacy(
                "legacy-gh",
                "github",
                RuleCondition::DomainSuffix {
                    values: vec!["github.com".to_owned()],
                },
                "PROXY",
            ),
        ];

        let engine = CompiledRuleEngine::compile_policy_rules(
            &[],
            &rules,
            &sub_rules,
            &HashMap::new(),
            &BuiltinBypassContext::default(),
        );

        // 1. Sub-rule catches UDP 443 googlevideo -> RejectDrop + records sniff options
        let yt_quic = ConnectionMeta {
            proto: 17,
            dst_port: 443,
            domain: Some("rr1.googlevideo.com".to_owned()),
            inbound: Some("tproxy".to_owned()),
            ..Default::default()
        };
        let (res, opts) = engine.match_user_rules_with_options(&yt_quic);
        assert!(matches!(res, Some(RuleMatchResult::RejectDrop(_))));
        assert!(opts.sniff_requested);
        assert_eq!(opts.sniff_override_destination, Some(true));
        assert_eq!(opts.sniff_timeout_ms, Some(300));

        // 2. TCP 443 youtube.com hits sub-rule STREAM
        let yt_tcp = ConnectionMeta {
            proto: 6,
            dst_port: 443,
            domain: Some("www.youtube.com".to_owned()),
            inbound: Some("tun".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_user_rules(&yt_tcp),
            Some(RuleMatchResult::Target {
                target: "STREAM".to_owned(),
                rule: "proxy-yt".to_owned(),
            })
        );

        // 3. Unmatched in sub-rule falls back to outer rules -> matches ai-non-cn
        let ai_normal = ConnectionMeta {
            proto: 6,
            src_ip: Some("10.0.2.10".parse().unwrap()),
            domain: Some("api.openai.com".to_owned()),
            inbound: Some("tproxy".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            engine.match_user_rules(&ai_normal),
            Some(RuleMatchResult::Target {
                target: "AI".to_owned(),
                rule: "ai-non-cn".to_owned(),
            })
        );

        // 4. Excluded src_ip fails inverted sub-matcher
        let ai_excluded = ConnectionMeta {
            proto: 6,
            src_ip: Some("10.0.2.99".parse().unwrap()),
            domain: Some("api.openai.com".to_owned()),
            ..Default::default()
        };
        assert_eq!(engine.match_user_rules(&ai_excluded), None);

        // 5. Legacy RuleCondition still matches
        let gh = ConnectionMeta {
            domain: Some("api.github.com".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            engine.match_user_rules(&gh),
            Some(RuleMatchResult::Target { ref target, .. }) if target == "PROXY"
        ));
    }

    #[test]
    fn strictly_adjacent_compaction_preserves_exact_priority_order() {
        let rules = vec![
            RuleSpec::from_matcher(
                "r1",
                "r1",
                RuleMatch {
                    domain_suffix: vec!["a.com".to_owned()],
                    ..Default::default()
                },
                "DIRECT",
            ),
            RuleSpec::from_matcher(
                "r2",
                "r2",
                RuleMatch {
                    domain_suffix: vec!["b.com".to_owned()],
                    ..Default::default()
                },
                "DIRECT",
            ),
            RuleSpec::from_matcher(
                "r3",
                "r3",
                RuleMatch {
                    domain_suffix: vec!["special.c.com".to_owned()],
                    ..Default::default()
                },
                "PROXY",
            ),
            RuleSpec::from_matcher(
                "r4",
                "r4",
                RuleMatch {
                    domain_suffix: vec!["c.com".to_owned()],
                    ..Default::default()
                },
                "DIRECT",
            ),
        ];

        let engine =
            CompiledRuleEngine::compile(&rules, &HashMap::new(), &BuiltinBypassContext::default());
        // r1 + r2 compacted into 1; r3 stays separate; r4 stays separate => 3 compiled rules.
        assert_eq!(engine.compiled_rule_count(), 3);

        // special.c.com MUST hit PROXY (r3) before c.com (r4) -> DIRECT!
        let special = ConnectionMeta {
            domain: Some("special.c.com".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            engine.match_user_rules(&special),
            Some(RuleMatchResult::Target { ref target, .. }) if target == "PROXY"
        ));

        let other_c = ConnectionMeta {
            domain: Some("www.c.com".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            engine.match_user_rules(&other_c),
            Some(RuleMatchResult::Direct(_))
        ));
    }
}
