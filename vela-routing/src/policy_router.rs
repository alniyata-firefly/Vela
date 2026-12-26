//! Lock-free `PolicyRouter` supporting `select`, `url_test`, `fallback`, and sticky `load_balance`
//! across mixed Vela native `proxy_exit` nodes and external compatible endpoints.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use regex::Regex;

use crate::model::{
    ConnectionMeta, FlowKey, OutboundEndpointSpec, OutboundKind, PolicyGroupFilter,
    PolicyGroupKind, PolicyGroupSpec, ProxyPolicyBundle, RoutingMode,
};
use crate::rules::{BuiltinBypassContext, CompiledRuleEngine, RuleMatchResult, RuleSetData};

#[derive(Clone, Debug, Default)]
pub struct EndpointHealth {
    pub alive: bool,
    pub rtt_ms: Option<u32>,
    pub last_checked_unix_ms: u64,
    pub consecutive_failures: u32,
}

#[derive(Clone, Debug)]
pub struct EndpointRuntimeSnapshot {
    pub id: String,
    pub name: String,
    pub kind: OutboundKind,
    pub region: String,
    pub tags: Vec<String>,
    pub alive: bool,
    pub rtt_ms: Option<u32>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct GroupRuntimeSnapshot {
    pub name: String,
    pub kind: PolicyGroupKind,
    pub active_target: String,
    pub manual_selection: Option<String>,
    pub candidates: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ConnectionRecord {
    pub id: String,
    pub protocol: String,
    pub src_addr: String,
    pub dst_host: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub matched_rule: String,
    pub outbound_id: String,
    pub outbound_kind: OutboundKind,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub started_unix_ms: u64,
}

#[derive(Clone, Debug)]
pub struct ProxyRuntimeSnapshot {
    pub enabled: bool,
    pub mode: RoutingMode,
    pub revision_sha256: String,
    pub groups: Vec<GroupRuntimeSnapshot>,
    pub endpoints: Vec<EndpointRuntimeSnapshot>,
    pub connections: Vec<ConnectionRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Mesh {
        matched_rule: String,
    },
    Direct {
        matched_rule: String,
    },
    Reject {
        matched_rule: String,
    },
    Endpoint {
        endpoint: OutboundEndpointSpec,
        group_chain: Vec<String>,
        matched_rule: String,
    },
}

struct CompiledGroup {
    spec: PolicyGroupSpec,
    expanded_candidates: Vec<String>,
}

struct CompiledPolicy {
    revision_sha256: String,
    bundle: ProxyPolicyBundle,
    endpoints: HashMap<String, OutboundEndpointSpec>,
    groups: HashMap<String, CompiledGroup>,
    rules: CompiledRuleEngine,
}

#[derive(Default)]
struct TrafficCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

pub struct PolicyRouter {
    compiled: ArcSwap<CompiledPolicy>,
    health: DashMap<String, EndpointHealth>,
    manual_selections: DashMap<String, String>,
    mode_override: ArcSwap<Option<RoutingMode>>,
    traffic: DashMap<String, Arc<TrafficCounters>>,
    connections: DashMap<String, ConnectionRecord>,
    bypass_ctx: ArcSwap<BuiltinBypassContext>,
}

impl Default for PolicyRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyRouter {
    pub fn new() -> Self {
        let bundle = ProxyPolicyBundle::default();
        let compiled = compile_policy(bundle, &HashMap::new(), &BuiltinBypassContext::default());
        Self {
            compiled: ArcSwap::from_pointee(compiled),
            health: DashMap::new(),
            manual_selections: DashMap::new(),
            mode_override: ArcSwap::from_pointee(None),
            traffic: DashMap::new(),
            connections: DashMap::new(),
            bypass_ctx: ArcSwap::from_pointee(BuiltinBypassContext::default()),
        }
    }

    pub fn update_bypass_context(&self, ctx: BuiltinBypassContext) {
        let cur = self.compiled.load();
        let bundle = cur.bundle.clone();
        let rule_sets = cur.rules.rule_sets_snapshot();
        self.bypass_ctx.store(Arc::new(ctx.clone()));
        let rebuilt = compile_policy(bundle, &rule_sets, &ctx);
        self.compiled.store(Arc::new(rebuilt));
    }

    pub fn apply_bundle(
        &self,
        bundle: ProxyPolicyBundle,
        rule_sets: &HashMap<String, RuleSetData>,
    ) -> String {
        let ctx = self.bypass_ctx.load();
        let compiled = compile_policy(bundle, rule_sets, &ctx);
        let rev = compiled.revision_sha256.clone();

        // Seed health entries for newly registered endpoints (optimistically alive until first probe fails).
        for (id, ep) in &compiled.endpoints {
            self.health.entry(id.clone()).or_insert_with(|| EndpointHealth {
                alive: ep.enabled,
                rtt_ms: None,
                last_checked_unix_ms: 0,
                consecutive_failures: 0,
            });
            self.traffic
                .entry(id.clone())
                .or_insert_with(|| Arc::new(TrafficCounters::default()));
        }

        self.compiled.store(Arc::new(compiled));
        rev
    }

    pub fn active_revision(&self) -> String {
        self.compiled.load().revision_sha256.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.compiled.load().bundle.enabled
    }

    pub fn effective_mode(&self) -> RoutingMode {
        if let Some(overridden) = **self.mode_override.load() {
            return overridden;
        }
        self.compiled.load().bundle.mode
    }

    pub fn set_mode_override(&self, mode: Option<RoutingMode>) {
        self.mode_override.store(Arc::new(mode));
    }

    pub fn bundle_snapshot(&self) -> ProxyPolicyBundle {
        self.compiled.load().bundle.clone()
    }

    pub fn select_group_target(&self, group_name: &str, target_id: &str) -> Result<String, String> {
        let compiled = self.compiled.load();
        let group = compiled
            .groups
            .get(group_name)
            .ok_or_else(|| format!("unknown policy group: {group_name}"))?;
        if !group.expanded_candidates.iter().any(|c| c == target_id)
            && target_id != "DIRECT"
            && target_id != "REJECT"
        {
            return Err(format!(
                "target '{target_id}' is not a member of policy group '{group_name}'"
            ));
        }
        self.manual_selections
            .insert(group_name.to_owned(), target_id.to_owned());
        Ok(target_id.to_owned())
    }

    pub fn update_endpoint_health(&self, endpoint_id: &str, alive: bool, rtt_ms: Option<u32>) {
        let now = unix_now_ms();
        self.health
            .entry(endpoint_id.to_owned())
            .and_modify(|entry| {
                entry.alive = alive;
                entry.rtt_ms = if alive { rtt_ms } else { None };
                entry.last_checked_unix_ms = now;
                if alive {
                    entry.consecutive_failures = 0;
                } else {
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                }
            })
            .or_insert(EndpointHealth {
                alive,
                rtt_ms: if alive { rtt_ms } else { None },
                last_checked_unix_ms: now,
                consecutive_failures: u32::from(!alive),
            });
    }

    pub fn record_traffic(&self, endpoint_id: &str, tx_bytes: u64, rx_bytes: u64) {
        if let Some(counters) = self.traffic.get(endpoint_id) {
            if tx_bytes > 0 {
                counters.tx_bytes.fetch_add(tx_bytes, Ordering::Relaxed);
            }
            if rx_bytes > 0 {
                counters.rx_bytes.fetch_add(rx_bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn upsert_connection(&self, record: ConnectionRecord) {
        if self.connections.len() >= 2048 && !self.connections.contains_key(&record.id) {
            // Bounded table: evict oldest single entry if saturated.
            if let Some(oldest_key) = self
                .connections
                .iter()
                .min_by_key(|entry| entry.started_unix_ms)
                .map(|entry| entry.key().clone())
            {
                self.connections.remove(&oldest_key);
            }
        }
        self.connections.insert(record.id.clone(), record);
    }

    pub fn remove_connection(&self, id: &str) {
        self.connections.remove(id);
    }

    /// Evaluate routing rules and policy groups for a connection or packet metadata.
    pub fn route(&self, meta: &ConnectionMeta, flow: Option<FlowKey>) -> PolicyDecision {
        let compiled = self.compiled.load();

        // 1. Always enforce built-in anti-loop rules first (even in GlobalProxy or MeshOnly).
        if let Some(builtin) = compiled.rules.match_builtin(meta) {
            return match builtin {
                RuleMatchResult::Mesh(rule) => PolicyDecision::Mesh { matched_rule: rule },
                RuleMatchResult::Direct(rule) => PolicyDecision::Direct { matched_rule: rule },
                RuleMatchResult::Reject(rule) => PolicyDecision::Reject { matched_rule: rule },
                RuleMatchResult::Target { target, rule } => {
                    self.resolve_target(&compiled, &target, rule, flow)
                }
            };
        }

        if !compiled.bundle.enabled {
            return PolicyDecision::Direct {
                matched_rule: "PROXY_DISABLED".to_owned(),
            };
        }

        match self.effective_mode() {
            RoutingMode::MeshOnly => PolicyDecision::Direct {
                matched_rule: "MODE_MESH_ONLY".to_owned(),
            },
            RoutingMode::GlobalProxy => {
                let target = if compiled.bundle.default_group.is_empty() {
                    "PROXY".to_owned()
                } else {
                    compiled.bundle.default_group.clone()
                };
                self.resolve_target(&compiled, &target, "MODE_GLOBAL".to_owned(), flow)
            }
            RoutingMode::SmartRule => match compiled.rules.match_user_rules(meta) {
                Some(RuleMatchResult::Mesh(rule)) => PolicyDecision::Mesh { matched_rule: rule },
                Some(RuleMatchResult::Direct(rule)) => {
                    PolicyDecision::Direct { matched_rule: rule }
                }
                Some(RuleMatchResult::Reject(rule)) => {
                    PolicyDecision::Reject { matched_rule: rule }
                }
                Some(RuleMatchResult::Target { target, rule }) => {
                    self.resolve_target(&compiled, &target, rule, flow)
                }
                None => {
                    let target = if compiled.bundle.default_group.is_empty() {
                        "PROXY".to_owned()
                    } else {
                        compiled.bundle.default_group.clone()
                    };
                    self.resolve_target(&compiled, &target, "FINAL".to_owned(), flow)
                }
            },
        }
    }

    /// Resolve a named group or endpoint ID directly (used by DnsRouter `detour` and runtime UI).
    pub fn resolve_group_or_endpoint(
        &self,
        target: &str,
        flow: Option<FlowKey>,
    ) -> PolicyDecision {
        let compiled = self.compiled.load();
        self.resolve_target(&compiled, target, format!("DETOUR:{target}"), flow)
    }

    fn resolve_target(
        &self,
        compiled: &CompiledPolicy,
        initial_target: &str,
        matched_rule: String,
        flow: Option<FlowKey>,
    ) -> PolicyDecision {
        let mut current = initial_target.to_owned();
        let mut visited = HashSet::new();
        let mut chain = Vec::new();

        for _ in 0..16 {
            match current.as_str() {
                "DIRECT" | "direct" => return PolicyDecision::Direct { matched_rule },
                "REJECT" | "reject" => return PolicyDecision::Reject { matched_rule },
                "MESH" | "mesh" | "vela-mesh" => return PolicyDecision::Mesh { matched_rule },
                _ => {}
            }

            if let Some(ep) = compiled.endpoints.get(&current) {
                if ep.enabled {
                    return match ep.kind {
                        OutboundKind::Direct => PolicyDecision::Direct { matched_rule },
                        OutboundKind::Reject => PolicyDecision::Reject { matched_rule },
                        OutboundKind::Mesh => PolicyDecision::Mesh { matched_rule },
                        OutboundKind::VelaNative | OutboundKind::External => {
                            PolicyDecision::Endpoint {
                                endpoint: ep.clone(),
                                group_chain: chain,
                                matched_rule,
                            }
                        }
                    };
                }
                return PolicyDecision::Direct { matched_rule };
            }

            if !visited.insert(current.clone()) {
                tracing::warn!(group = %current, "detected policy group cycle, falling back to DIRECT");
                return PolicyDecision::Direct { matched_rule };
            }

            let Some(group) = compiled.groups.get(&current) else {
                return PolicyDecision::Direct { matched_rule };
            };
            chain.push(current.clone());
            let Some(next) = self.pick_from_group(compiled, group, flow) else {
                return PolicyDecision::Direct { matched_rule };
            };
            current = next;
        }

        PolicyDecision::Direct { matched_rule }
    }

    fn pick_from_group(
        &self,
        compiled: &CompiledPolicy,
        group: &CompiledGroup,
        flow: Option<FlowKey>,
    ) -> Option<String> {
        let candidates = &group.expanded_candidates;
        if candidates.is_empty() {
            return None;
        }

        // Manual override applies immediately for Select groups (and optionally if explicitly pinned).
        if group.spec.kind == PolicyGroupKind::Select {
            if let Some(selected) = self.manual_selections.get(&group.spec.name) {
                if candidates.iter().any(|c| c == selected.value())
                    || selected.value() == "DIRECT"
                    || selected.value() == "REJECT"
                {
                    return Some(selected.value().clone());
                }
            }
            if let Some(def) = &group.spec.default_target {
                if candidates.iter().any(|c| c == def) {
                    return Some(def.clone());
                }
            }
            return candidates.first().cloned();
        }

        let ordered = self.order_by_region_priority(compiled, candidates, &group.spec.region_priority);

        match group.spec.kind {
            PolicyGroupKind::Fallback => {
                // Strictly pick the first healthy candidate in priority order (instant failback on recovery).
                for candidate in &ordered {
                    if self.is_candidate_healthy(compiled, candidate, group.spec.latency_threshold_ms)
                    {
                        return Some(candidate.clone());
                    }
                }
                // If all exceed latency threshold, fall back to any alive candidate before first entry.
                for candidate in &ordered {
                    if self.is_candidate_alive(compiled, candidate) {
                        return Some(candidate.clone());
                    }
                }
                ordered.first().cloned()
            }
            PolicyGroupKind::UrlTest => {
                let threshold = group.spec.latency_threshold_ms;
                // Prefer healthy candidates below threshold, respecting region priority first if configured,
                // then lowest RTT.
                let mut best: Option<(usize, u32, &String)> = None;
                for candidate in &ordered {
                    if !self.is_candidate_alive(compiled, candidate) {
                        continue;
                    }
                    let rtt = self.candidate_rtt(compiled, candidate).unwrap_or(u32::MAX / 2);
                    if threshold > 0 && rtt >= threshold {
                        continue;
                    }
                    let region_rank = self.candidate_region_rank(
                        compiled,
                        candidate,
                        &group.spec.region_priority,
                    );
                    match best {
                        None => best = Some((region_rank, rtt, candidate)),
                        Some((best_rank, best_rtt, _)) => {
                            if region_rank < best_rank
                                || (region_rank == best_rank
                                    && rtt.saturating_add(group.spec.tolerance_ms) < best_rtt)
                            {
                                best = Some((region_rank, rtt, candidate));
                            }
                        }
                    }
                }
                if let Some((_, _, winner)) = best {
                    return Some(winner.clone());
                }
                // Fallback: lowest RTT among any alive candidate even if >= threshold.
                ordered
                    .iter()
                    .filter(|c| self.is_candidate_alive(compiled, c))
                    .min_by_key(|c| self.candidate_rtt(compiled, c).unwrap_or(u32::MAX))
                    .or_else(|| ordered.first())
                    .cloned()
            }
            PolicyGroupKind::LoadBalance => {
                let healthy: Vec<&String> = ordered
                    .iter()
                    .filter(|c| self.is_candidate_alive(compiled, c))
                    .collect();
                let pool = if healthy.is_empty() {
                    ordered.iter().collect::<Vec<_>>()
                } else {
                    healthy
                };
                if pool.is_empty() {
                    return None;
                }
                let idx = if let Some(flow) = flow {
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    flow.hash(&mut hasher);
                    (hasher.finish() as usize) % pool.len()
                } else {
                    0
                };
                Some(pool[idx].clone())
            }
            PolicyGroupKind::Select => unreachable!(),
        }
    }

    fn order_by_region_priority(
        &self,
        compiled: &CompiledPolicy,
        candidates: &[String],
        region_priority: &[String],
    ) -> Vec<String> {
        let mut indexed: Vec<(usize, u32, usize, String)> = candidates
            .iter()
            .enumerate()
            .map(|(orig_idx, c)| {
                let rank = self.candidate_region_rank(compiled, c, region_priority);
                let rtt = self
                    .health
                    .get(c)
                    .and_then(|h| if h.alive { h.rtt_ms } else { None })
                    .unwrap_or(u32::MAX);
                (rank, rtt, orig_idx, c.clone())
            })
            .collect();
        indexed.sort_by_key(|(rank, rtt, orig_idx, _)| (*rank, *rtt, *orig_idx));
        indexed.into_iter().map(|(_, _, _, c)| c).collect()
    }

    fn candidate_region_rank(
        &self,
        compiled: &CompiledPolicy,
        candidate: &str,
        region_priority: &[String],
    ) -> usize {
        if region_priority.is_empty() {
            return 0;
        }
        let region = compiled
            .endpoints
            .get(candidate)
            .map(|ep| ep.region.as_str())
            .unwrap_or("");
        region_priority
            .iter()
            .position(|r| r.eq_ignore_ascii_case(region))
            .unwrap_or(region_priority.len())
    }

    fn is_candidate_alive(&self, compiled: &CompiledPolicy, candidate: &str) -> bool {
        if matches!(candidate, "DIRECT" | "REJECT" | "MESH") {
            return true;
        }
        if let Some(ep) = compiled.endpoints.get(candidate) {
            if !ep.enabled {
                return false;
            }
            return self
                .health
                .get(candidate)
                .map(|h| h.alive)
                .unwrap_or(true);
        }
        // Nested group is considered alive if at least one member is alive.
        compiled.groups.get(candidate).is_some_and(|g| {
            g.expanded_candidates
                .iter()
                .any(|sub| sub != candidate && self.is_candidate_alive(compiled, sub))
        })
    }

    fn is_candidate_healthy(
        &self,
        compiled: &CompiledPolicy,
        candidate: &str,
        threshold_ms: u32,
    ) -> bool {
        if !self.is_candidate_alive(compiled, candidate) {
            return false;
        }
        if threshold_ms == 0 {
            return true;
        }
        self.candidate_rtt(compiled, candidate)
            .map(|rtt| rtt < threshold_ms)
            .unwrap_or(true)
    }

    fn candidate_rtt(&self, compiled: &CompiledPolicy, candidate: &str) -> Option<u32> {
        if let Some(h) = self.health.get(candidate) {
            return h.rtt_ms;
        }
        if let Some(group) = compiled.groups.get(candidate) {
            return group
                .expanded_candidates
                .iter()
                .filter(|sub| sub.as_str() != candidate)
                .filter_map(|sub| self.candidate_rtt(compiled, sub))
                .min();
        }
        None
    }

    pub fn runtime_snapshot(&self, include_connections: bool) -> ProxyRuntimeSnapshot {
        let compiled = self.compiled.load();
        let groups = compiled
            .bundle
            .groups
            .iter()
            .filter_map(|spec| compiled.groups.get(&spec.name))
            .map(|group| {
                let active_target = self
                    .pick_from_group(&compiled, group, None)
                    .unwrap_or_else(|| "DIRECT".to_owned());
                let manual_selection = self
                    .manual_selections
                    .get(&group.spec.name)
                    .map(|v| v.value().clone());
                GroupRuntimeSnapshot {
                    name: group.spec.name.clone(),
                    kind: group.spec.kind,
                    active_target,
                    manual_selection,
                    candidates: group.expanded_candidates.clone(),
                }
            })
            .collect();

        let endpoints = compiled
            .bundle
            .endpoints
            .iter()
            .map(|ep| {
                let health = self.health.get(&ep.id).map(|h| h.clone()).unwrap_or_default();
                let (tx_bytes, rx_bytes) = self
                    .traffic
                    .get(&ep.id)
                    .map(|c| {
                        (
                            c.tx_bytes.load(Ordering::Relaxed),
                            c.rx_bytes.load(Ordering::Relaxed),
                        )
                    })
                    .unwrap_or((0, 0));
                EndpointRuntimeSnapshot {
                    id: ep.id.clone(),
                    name: ep.name.clone(),
                    kind: ep.kind,
                    region: ep.region.clone(),
                    tags: ep.tags.clone(),
                    alive: health.alive,
                    rtt_ms: health.rtt_ms,
                    tx_bytes,
                    rx_bytes,
                }
            })
            .collect();

        let connections = if include_connections {
            self.connections
                .iter()
                .map(|entry| entry.value().clone())
                .collect()
        } else {
            Vec::new()
        };

        ProxyRuntimeSnapshot {
            enabled: compiled.bundle.enabled,
            mode: self.effective_mode(),
            revision_sha256: compiled.revision_sha256.clone(),
            groups,
            endpoints,
            connections,
        }
    }
}

fn compile_policy(
    bundle: ProxyPolicyBundle,
    rule_sets: &HashMap<String, RuleSetData>,
    bypass_ctx: &BuiltinBypassContext,
) -> CompiledPolicy {
    let revision_sha256 = bundle.revision_sha256();
    let mut endpoints = HashMap::with_capacity(bundle.endpoints.len());
    for ep in &bundle.endpoints {
        endpoints.insert(ep.id.clone(), ep.clone());
    }

    let mut groups = HashMap::with_capacity(bundle.groups.len());
    for spec in &bundle.groups {
        let mut expanded = spec.candidates.clone();
        if let Some(filter) = &spec.filter {
            for ep in &bundle.endpoints {
                if !ep.enabled {
                    continue;
                }
                if matches_filter(ep, filter) && !expanded.contains(&ep.id) {
                    expanded.push(ep.id.clone());
                }
            }
        }
        groups.insert(
            spec.name.clone(),
            CompiledGroup {
                spec: spec.clone(),
                expanded_candidates: expanded,
            },
        );
    }

    let rules = CompiledRuleEngine::compile(&bundle.rules, rule_sets, bypass_ctx);

    CompiledPolicy {
        revision_sha256,
        bundle,
        endpoints,
        groups,
        rules,
    }
}

fn matches_filter(ep: &OutboundEndpointSpec, filter: &PolicyGroupFilter) -> bool {
    if !filter.kinds.is_empty() && !filter.kinds.contains(&ep.kind) {
        return false;
    }
    if !filter.regions.is_empty()
        && !filter
            .regions
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&ep.region))
    {
        return false;
    }
    if !filter.include_tags.is_empty()
        && !filter
            .include_tags
            .iter()
            .any(|tag| ep.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
    {
        return false;
    }
    if filter
        .exclude_tags
        .iter()
        .any(|tag| ep.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
    {
        return false;
    }
    if let Some(pat) = &filter.include_regex {
        if let Ok(re) = Regex::new(pat) {
            if !re.is_match(&ep.name) {
                return false;
            }
        }
    }
    if let Some(pat) = &filter.exclude_regex {
        if let Ok(re) = Regex::new(pat) {
            if re.is_match(&ep.name) {
                return false;
            }
        }
    }
    true
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RuleCondition, RuleSpec};

    fn sample_ep(id: &str, name: &str, kind: OutboundKind, region: &str) -> OutboundEndpointSpec {
        OutboundEndpointSpec {
            id: id.to_owned(),
            name: name.to_owned(),
            kind,
            region: region.to_owned(),
            tags: vec![region.to_lowercase()],
            native_peer_ip: None,
            native_member_id: None,
            external: None,
            weight: 1,
            enabled: true,
        }
    }

    #[test]
    fn fallback_switches_on_high_latency_and_recovers_immediately() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            endpoints: vec![
                sample_ep("hk-native", "HK Native", OutboundKind::VelaNative, "HK"),
                sample_ep("tw-native", "TW Native", OutboundKind::VelaNative, "TW"),
                sample_ep("jp-ext", "JP Airport", OutboundKind::External, "JP"),
            ],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Fallback,
                candidates: vec![],
                filter: Some(PolicyGroupFilter {
                    kinds: vec![OutboundKind::VelaNative, OutboundKind::External],
                    ..Default::default()
                }),
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
            }],
            rules: vec![],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());
        router.update_endpoint_health("hk-native", true, Some(35));
        router.update_endpoint_health("tw-native", true, Some(45));
        router.update_endpoint_health("jp-ext", true, Some(70));

        let meta = ConnectionMeta {
            domain: Some("www.google.com".to_owned()),
            dst_ip: Some("142.250.190.4".parse().unwrap()),
            dst_port: 443,
            proto: 6,
            ..Default::default()
        };

        // HK preferred initially.
        match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "hk-native"),
            other => panic!("unexpected: {other:?}"),
        }

        // HK spikes >= 200ms -> immediate switch to TW (zero hold time).
        router.update_endpoint_health("hk-native", true, Some(230));
        match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "tw-native"),
            other => panic!("unexpected: {other:?}"),
        }

        // HK recovers < 200ms -> immediate failback to HK.
        router.update_endpoint_health("hk-native", true, Some(40));
        match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "hk-native"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn builtin_mesh_and_underlay_rules_override_global_proxy_mode() {
        let router = PolicyRouter::new();
        router.update_bypass_context(BuiltinBypassContext {
            mesh_cidrs: vec!["10.144.144.0/24".parse().unwrap()],
            underlay_ips: vec!["203.0.113.10".parse().unwrap()],
            ..Default::default()
        });
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::GlobalProxy,
            default_group: "PROXY".to_owned(),
            endpoints: vec![sample_ep("tw", "TW", OutboundKind::VelaNative, "TW")],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["tw".to_owned()],
                filter: None,
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            }],
            rules: vec![RuleSpec {
                id: "catch-all".to_owned(),
                name: "all".to_owned(),
                enabled: true,
                condition: RuleCondition::MatchAll,
                target: "PROXY".to_owned(),
            }],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());

        let mesh_meta = ConnectionMeta {
            dst_ip: Some("10.144.144.5".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(router.route(&mesh_meta, None), PolicyDecision::Mesh { .. }));

        let underlay_meta = ConnectionMeta {
            dst_ip: Some("203.0.113.10".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(
            router.route(&underlay_meta, None),
            PolicyDecision::Direct { .. }
        ));

        let public_meta = ConnectionMeta {
            dst_ip: Some("1.1.1.1".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(
            router.route(&public_meta, None),
            PolicyDecision::Endpoint { .. }
        ));
    }

    #[test]
    fn dynamic_filter_excludes_free_nodes_and_supports_sticky_load_balance() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "LB".to_owned(),
            endpoints: vec![
                sample_ep("free-1", "免费体验-HK", OutboundKind::External, "HK"),
                sample_ep("hk-1", "香港专线-1", OutboundKind::External, "HK"),
                sample_ep("hk-2", "香港专线-2", OutboundKind::VelaNative, "HK"),
            ],
            groups: vec![PolicyGroupSpec {
                name: "LB".to_owned(),
                kind: PolicyGroupKind::LoadBalance,
                candidates: vec![],
                filter: Some(PolicyGroupFilter {
                    regions: vec!["HK".to_owned()],
                    exclude_regex: Some("免费|过期".to_owned()),
                    ..Default::default()
                }),
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            }],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());
        let snap = router.runtime_snapshot(false);
        assert_eq!(snap.groups[0].candidates, vec!["hk-1", "hk-2"]);

        let flow = FlowKey {
            proto: 6,
            src_ip: "10.99.0.19".parse().unwrap(),
            dst_ip: "142.250.1.1".parse().unwrap(),
            src_port: 54321,
            dst_port: 443,
        };
        let meta = ConnectionMeta {
            dst_ip: Some(flow.dst_ip),
            ..Default::default()
        };
        let first = router.route(&meta, Some(flow));
        let second = router.route(&meta, Some(flow));
        assert_eq!(first, second);
    }
}
