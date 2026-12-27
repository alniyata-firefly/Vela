//! Compiled high-speed rule matching engine with built-in anti-loop rules,
//! reversed-label domain suffix trie, and prefix-trie IPv4/IPv6 CIDR matching.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use prefix_trie::PrefixSet;
use regex::Regex;

use crate::model::{ConnectionMeta, RuleCondition, RuleSpec};
use crate::rules::srs::{RuleSetData, normalize_domain};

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleMatchResult {
    Mesh(String),
    Direct(String),
    Reject(String),
    Target { target: String, rule: String },
}

#[derive(Default)]
struct DomainTrieNode {
    terminal: bool,
    children: HashMap<String, DomainTrieNode>,
}

#[derive(Default)]
pub struct DomainMatcher {
    exact: HashSet<String>,
    suffix_trie: DomainTrieNode,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
}

impl DomainMatcher {
    pub fn add_exact(&mut self, domain: &str) {
        let d = normalize_domain(domain);
        if !d.is_empty() {
            self.exact.insert(d);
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
    }

    pub fn add_keyword(&mut self, keyword: &str) {
        let k = keyword.trim().to_ascii_lowercase();
        if !k.is_empty() {
            self.keywords.push(k);
        }
    }

    pub fn add_regex(&mut self, pattern: &str) {
        if let Ok(re) = Regex::new(pattern) {
            self.regexes.push(re);
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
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
        if self.exact.contains(norm) {
            return true;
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
        if self.keywords.iter().any(|k| norm.contains(k.as_str())) {
            return true;
        }
        self.regexes.iter().any(|re| re.is_match(norm))
    }
}

#[derive(Default)]
pub struct IpCidrMatcher {
    v4: PrefixSet<Ipv4Cidr>,
    v6: PrefixSet<Ipv6Cidr>,
}

impl IpCidrMatcher {
    pub fn insert(&mut self, cidr: IpCidr) {
        match cidr {
            IpCidr::V4(c) => {
                self.v4.insert(c);
            }
            IpCidr::V6(c) => {
                self.v6.insert(c);
            }
        }
    }

    pub fn insert_ip(&mut self, ip: IpAddr) {
        self.insert(IpCidr::new_host(ip));
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.get_lpm(&Ipv4Cidr::new_host(v4)).is_some(),
            IpAddr::V6(v6) => self.v6.get_lpm(&Ipv6Cidr::new_host(v6)).is_some(),
        }
    }
}

pub struct CompiledRuleSet {
    domains: DomainMatcher,
    ips: IpCidrMatcher,
    ports: HashSet<u16>,
    port_ranges: Vec<(u16, u16)>,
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
        let mut ips = IpCidrMatcher::default();
        for c in &data.ip_cidrs {
            ips.insert(*c);
        }
        Self {
            domains,
            ips,
            ports: data.ports.iter().copied().collect(),
            port_ranges: data.port_ranges.clone(),
        }
    }

    fn matches(&self, meta: &ConnectionMeta) -> bool {
        if let Some(domain) = &meta.domain {
            if self.domains.matches(domain) {
                return true;
            }
        }
        if let Some(ip) = meta.dst_ip {
            if self.ips.matches(ip) {
                return true;
            }
        }
        if meta.dst_port > 0 {
            if self.ports.contains(&meta.dst_port)
                || self
                    .port_ranges
                    .iter()
                    .any(|&(s, e)| meta.dst_port >= s && meta.dst_port <= e)
            {
                return true;
            }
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

enum CompiledCondition {
    Domain(DomainMatcher),
    IpCidr(IpCidrMatcher),
    DstPort {
        exact: HashSet<u16>,
        ranges: Vec<(u16, u16)>,
    },
    Protocol(HashSet<u8>),
    RuleSet(Vec<String>),
    ProcessName(HashSet<String>),
    AppPackage(HashSet<String>),
    MatchAll,
}

struct CompiledUserRule {
    label: String,
    condition: CompiledCondition,
    target: String,
}

pub struct CompiledRuleEngine {
    mesh_ips: IpCidrMatcher,
    mesh_domains: DomainMatcher,
    underlay_ips: IpCidrMatcher,
    underlay_domains: DomainMatcher,
    private_ips: IpCidrMatcher,
    rule_sets: HashMap<String, std::sync::Arc<CompiledRuleSet>>,
    user_rules: Vec<CompiledUserRule>,
}

impl CompiledRuleEngine {
    pub fn compile(
        rules: &[RuleSpec],
        rule_sets: &HashMap<String, RuleSetData>,
        bypass: &BuiltinBypassContext,
    ) -> Self {
        let mut compiled_sets = HashMap::with_capacity(rule_sets.len());
        for (tag, data) in rule_sets {
            compiled_sets.insert(
                tag.clone(),
                std::sync::Arc::new(CompiledRuleSet::from_data(data)),
            );
        }
        Self::compile_with_shared_sets(rules, &compiled_sets, bypass)
    }

    pub fn compile_with_shared_sets(
        rules: &[RuleSpec],
        compiled_sets: &HashMap<String, std::sync::Arc<CompiledRuleSet>>,
        bypass: &BuiltinBypassContext,
    ) -> Self {
        let mut mesh_ips = IpCidrMatcher::default();
        for c in &bypass.mesh_cidrs {
            mesh_ips.insert(*c);
        }
        let mut mesh_domains = DomainMatcher::default();
        for z in &bypass.magic_dns_zones {
            mesh_domains.add_suffix(z);
        }

        let mut underlay_ips = IpCidrMatcher::default();
        for &ip in &bypass.underlay_ips {
            underlay_ips.insert_ip(ip);
        }
        let mut underlay_domains = DomainMatcher::default();
        for d in &bypass.underlay_domains {
            underlay_domains.add_exact(d);
        }

        let private_ips = build_private_ip_matcher();

        let mut user_rules = Vec::new();
        for rule in rules {
            if !rule.enabled {
                continue;
            }
            let label = if rule.name.is_empty() {
                rule.id.clone()
            } else {
                rule.name.clone()
            };
            let condition = compile_condition(&rule.condition);
            user_rules.push(CompiledUserRule {
                label,
                condition,
                target: rule.target.clone(),
            });
        }

        Self {
            mesh_ips,
            mesh_domains,
            underlay_ips,
            underlay_domains,
            private_ips,
            rule_sets: compiled_sets.clone(),
            user_rules,
        }
    }

    pub fn shared_rule_sets(&self) -> HashMap<String, std::sync::Arc<CompiledRuleSet>> {
        self.rule_sets.clone()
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
        if let Some(ip) = meta.dst_ip {
            // Note: FakeIP ranges (198.18.0.0/15, fc00:f853:ccd:e793::/64) are NOT treated as private bypass.
            if self.private_ips.matches(ip) && !is_default_fakeip(ip) {
                return Some(RuleMatchResult::Direct("BUILTIN:PRIVATE".to_owned()));
            }
        }
        None
    }

    pub fn match_user_rules(&self, meta: &ConnectionMeta) -> Option<RuleMatchResult> {
        for rule in &self.user_rules {
            let hit = match &rule.condition {
                CompiledCondition::Domain(m) => {
                    meta.domain.as_deref().is_some_and(|d| m.matches(d))
                }
                CompiledCondition::IpCidr(m) => meta.dst_ip.is_some_and(|ip| m.matches(ip)),
                CompiledCondition::DstPort { exact, ranges } => {
                    exact.contains(&meta.dst_port)
                        || ranges
                            .iter()
                            .any(|&(s, e)| meta.dst_port >= s && meta.dst_port <= e)
                }
                CompiledCondition::Protocol(protos) => protos.contains(&meta.proto),
                CompiledCondition::RuleSet(tags) => tags
                    .iter()
                    .any(|tag| self.rule_sets.get(tag).is_some_and(|s| s.matches(meta))),
                CompiledCondition::ProcessName(names) => meta
                    .process_name
                    .as_deref()
                    .is_some_and(|p| names.contains(&p.to_ascii_lowercase())),
                CompiledCondition::AppPackage(pkgs) => meta
                    .app_package
                    .as_deref()
                    .is_some_and(|p| pkgs.contains(&p.to_ascii_lowercase())),
                CompiledCondition::MatchAll => true,
            };
            if hit {
                return Some(match rule.target.as_str() {
                    "DIRECT" | "direct" => RuleMatchResult::Direct(rule.label.clone()),
                    "REJECT" | "reject" => RuleMatchResult::Reject(rule.label.clone()),
                    "MESH" | "mesh" | "vela-mesh" => RuleMatchResult::Mesh(rule.label.clone()),
                    _ => RuleMatchResult::Target {
                        target: rule.target.clone(),
                        rule: rule.label.clone(),
                    },
                });
            }
        }
        None
    }
}

fn compile_condition(cond: &RuleCondition) -> CompiledCondition {
    match cond {
        RuleCondition::Domain { values } => {
            let mut m = DomainMatcher::default();
            for v in values {
                m.add_exact(v);
            }
            CompiledCondition::Domain(m)
        }
        RuleCondition::DomainSuffix { values } => {
            let mut m = DomainMatcher::default();
            for v in values {
                m.add_suffix(v);
            }
            CompiledCondition::Domain(m)
        }
        RuleCondition::DomainKeyword { values } => {
            let mut m = DomainMatcher::default();
            for v in values {
                m.add_keyword(v);
            }
            CompiledCondition::Domain(m)
        }
        RuleCondition::DomainRegex { pattern } => {
            let mut m = DomainMatcher::default();
            m.add_regex(pattern);
            CompiledCondition::Domain(m)
        }
        RuleCondition::IpCidr { values } => {
            let mut m = IpCidrMatcher::default();
            for v in values {
                if let Ok(c) = v.parse::<IpCidr>() {
                    m.insert(c);
                } else if let Ok(ip) = v.parse::<IpAddr>() {
                    m.insert_ip(ip);
                }
            }
            CompiledCondition::IpCidr(m)
        }
        RuleCondition::DstPort { ports } => {
            let mut exact = HashSet::new();
            let mut ranges = Vec::new();
            for p in ports {
                if let Some((a, b)) = p.split_once('-') {
                    if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        ranges.push((s.min(e), s.max(e)));
                    }
                } else if let Ok(n) = p.trim().parse::<u16>() {
                    exact.insert(n);
                }
            }
            CompiledCondition::DstPort { exact, ranges }
        }
        RuleCondition::Protocol { values } => {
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
            CompiledCondition::Protocol(set)
        }
        RuleCondition::RuleSet { tags } => CompiledCondition::RuleSet(tags.clone()),
        RuleCondition::ProcessName { values } => {
            CompiledCondition::ProcessName(values.iter().map(|s| s.to_ascii_lowercase()).collect())
        }
        RuleCondition::AppPackage { values } => {
            CompiledCondition::AppPackage(values.iter().map(|s| s.to_ascii_lowercase()).collect())
        }
        RuleCondition::MatchAll => CompiledCondition::MatchAll,
    }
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
    m
}

fn is_default_fakeip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfc00 && segs[1] == 0xf853 && segs[2] == 0x0ccd && segs[3] == 0xe793
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let engine =
            CompiledRuleEngine::compile(&[], &HashMap::new(), &BuiltinBypassContext::default());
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
    }
}
