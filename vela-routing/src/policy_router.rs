//! Lock-free `PolicyRouter` supporting `select`, `url_test`, `fallback`, and sticky `load_balance`
//! across mixed Vela native `proxy_exit` nodes and external compatible endpoints.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use regex::Regex;

use crate::model::{
    ConnectionMeta, FlowKey, OutboundEndpointSpec, OutboundKind, PolicyGroupFilter,
    PolicyGroupKind, PolicyGroupSpec, ProxyPolicyBundle, RoutingMode,
};
use crate::rules::{
    BpfIpPolicyPlan, BuiltinBypassContext, CompiledRuleEngine, CompiledRuleSet, RouteEvalOptions,
    RuleMatchResult, RuleSetData,
};

#[derive(Clone, Debug, Default)]
pub struct EndpointHealth {
    pub alive: bool,
    pub rtt_ms: Option<u32>,
    pub last_checked_unix_ms: u64,
    pub consecutive_failures: u32,
    pub passive_samples: u64,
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

#[derive(Clone, Debug)]
pub enum FastPolicyDecision {
    Mesh,
    Direct,
    Reject,
    Endpoint(Arc<OutboundEndpointSpec>),
}

struct CompiledGroup {
    spec: PolicyGroupSpec,
    expanded_candidates: Vec<String>,
}

struct CompiledPolicy {
    revision_sha256: String,
    bundle: ProxyPolicyBundle,
    endpoints: HashMap<String, Arc<OutboundEndpointSpec>>,
    groups: HashMap<String, CompiledGroup>,
    rules: CompiledRuleEngine,
}

#[derive(Default, Debug)]
pub struct TrafficCounters {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
}

impl TrafficCounters {
    #[inline]
    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
        )
    }
}

struct LiveConnectionEntry {
    protocol: String,
    src_addr: String,
    dst_host: String,
    dst_ip: String,
    dst_port: u16,
    matched_rule: String,
    outbound_id: String,
    outbound_kind: OutboundKind,
    started_unix_ms: u64,
    counters: Arc<TrafficCounters>,
}

/// Lock-free RAII connection handle that updates both connection-level and endpoint-level
/// `TrafficCounters` atomically on the hot path and removes itself on drop.
pub struct ConnectionGuard {
    id: String,
    table: Arc<DashMap<String, LiveConnectionEntry>>,
    conn_counters: Arc<TrafficCounters>,
    endpoint_counters: Option<Arc<TrafficCounters>>,
}

impl ConnectionGuard {
    #[inline]
    pub fn add_tx(&self, bytes: u64) {
        self.conn_counters.add_tx(bytes);
        if let Some(ep) = &self.endpoint_counters {
            ep.add_tx(bytes);
        }
    }

    #[inline]
    pub fn add_rx(&self, bytes: u64) {
        self.conn_counters.add_rx(bytes);
        if let Some(ep) = &self.endpoint_counters {
            ep.add_rx(bytes);
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.table.remove(&self.id);
    }
}

const FLOW_CACHE_MAX_ENTRIES: usize = 32_768;

pub struct PolicyRouter {
    compiled: ArcSwap<CompiledPolicy>,
    health: DashMap<String, EndpointHealth>,
    manual_selections: DashMap<String, String>,
    mode_override: ArcSwap<Option<RoutingMode>>,
    /// Local client independent proxy toggle override: 0 = follow bundle, 1 = forced enabled, 2 = forced disabled.
    enabled_override: AtomicU8,
    traffic: DashMap<String, Arc<TrafficCounters>>,
    connections: DashMap<String, ConnectionRecord>,
    live_connections: Arc<DashMap<String, LiveConnectionEntry>>,
    next_conn_seq: AtomicU64,
    bypass_ctx: ArcSwap<BuiltinBypassContext>,
    /// Pre-computed active target per non-LB group (Select / Fallback / UrlTest).
    group_winners: ArcSwap<HashMap<String, String>>,
    /// Pre-computed sorted alive candidate pool per LoadBalance group.
    lb_pools: ArcSwap<HashMap<String, Vec<String>>>,
    /// Monotonic generation bumped whenever policy, mode, manual selection, or any active winner changes.
    generation: AtomicU64,
    change_tx: tokio::sync::watch::Sender<u64>,
    /// Bounded 5-tuple per-flow routing cache for zero-rule-scan steady-state packet forwarding.
    flow_cache: DashMap<FlowKey, (u64, FastPolicyDecision)>,
    /// Per-flow count of uncached domain-less TCP decisions (waiting for the first sniffable payload).
    sniff_pending: DashMap<FlowKey, (u64, u8)>,
    /// Serializes `recompute_group_caches` / bundle swaps so stale health updates never overwrite
    /// winners computed from a newer bundle.
    recompute_lock: parking_lot::Mutex<()>,
}

/// Maximum number of consecutive domain-less TCP decisions per flow that are left uncached while
/// the sniffer is enabled (covers SYN / ACK / early empty packets before the ClientHello).
const SNIFF_PENDING_MAX_PACKETS: u8 = 16;

impl Default for PolicyRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyRouter {
    pub fn new() -> Self {
        let bundle = ProxyPolicyBundle::default();
        let compiled =
            compile_policy_shared(bundle, &HashMap::new(), &BuiltinBypassContext::default());
        let router = Self {
            compiled: ArcSwap::from_pointee(compiled),
            health: DashMap::new(),
            manual_selections: DashMap::new(),
            mode_override: ArcSwap::from_pointee(None),
            enabled_override: AtomicU8::new(0),
            traffic: DashMap::new(),
            connections: DashMap::new(),
            live_connections: Arc::new(DashMap::new()),
            next_conn_seq: AtomicU64::new(1),
            bypass_ctx: ArcSwap::from_pointee(BuiltinBypassContext::default()),
            group_winners: ArcSwap::from_pointee(HashMap::new()),
            lb_pools: ArcSwap::from_pointee(HashMap::new()),
            generation: AtomicU64::new(1),
            change_tx: tokio::sync::watch::channel(1u64).0,
            flow_cache: DashMap::new(),
            sniff_pending: DashMap::new(),
            recompute_lock: parking_lot::Mutex::new(()),
        };
        router.recompute_group_caches(false);
        router
    }

    /// Subscribe to generation ticks fired whenever policy, mode, manual selection, or any
    /// active group winner / endpoint health state changes (used by Linux eBPF dataplane sync).
    pub fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn invalidate_flow_cache(&self) {
        let next = self.generation.fetch_add(1, Ordering::Release) + 1;
        self.flow_cache.clear();
        let _ = self.change_tx.send(next);
    }

    pub fn update_bypass_context(&self, ctx: BuiltinBypassContext) {
        let cur = self.compiled.load();
        let bundle = cur.bundle.clone();
        let shared_sets = cur.rules.shared_rule_sets();
        self.bypass_ctx.store(Arc::new(ctx.clone()));
        let rebuilt = compile_policy_shared(bundle, &shared_sets, &ctx);
        let rebuilt_arc = Arc::new(rebuilt);
        self.install_compiled(rebuilt_arc);
        self.invalidate_flow_cache();
    }

    pub fn apply_bundle(
        &self,
        bundle: ProxyPolicyBundle,
        rule_sets: &HashMap<String, RuleSetData>,
    ) -> String {
        let mut shared = HashMap::with_capacity(rule_sets.len());
        for (tag, data) in rule_sets {
            shared.insert(tag.clone(), Arc::new(CompiledRuleSet::from_data(data)));
        }
        self.apply_bundle_compiled(bundle, &shared)
    }

    pub fn apply_bundle_compiled(
        &self,
        bundle: ProxyPolicyBundle,
        compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    ) -> String {
        let ctx = self.bypass_ctx.load();
        let compiled = compile_policy_shared(bundle, compiled_rule_sets, &ctx);
        let rev = compiled.revision_sha256.clone();

        // Seed health entries for newly registered endpoints (optimistically alive until first probe fails).
        for (id, ep) in &compiled.endpoints {
            self.health
                .entry(id.clone())
                .or_insert_with(|| EndpointHealth {
                    alive: ep.enabled,
                    rtt_ms: None,
                    last_checked_unix_ms: 0,
                    consecutive_failures: 0,
                    passive_samples: 0,
                });
            self.traffic
                .entry(id.clone())
                .or_insert_with(|| Arc::new(TrafficCounters::default()));
        }

        let compiled_arc = Arc::new(compiled);
        self.install_compiled(compiled_arc);
        self.invalidate_flow_cache();
        rev
    }

    pub fn active_revision(&self) -> String {
        self.compiled.load().revision_sha256.clone()
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        match self.enabled_override.load(Ordering::Acquire) {
            1 => true,
            2 => false,
            _ => self.compiled.load().bundle.enabled,
        }
    }

    /// Locally override proxy enabled state independently of mesh networks (`None` follows policy bundle).
    pub fn set_enabled_override(&self, enabled: Option<bool>) {
        let code = match enabled {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        self.enabled_override.store(code, Ordering::Release);
        self.invalidate_flow_cache();
    }

    #[inline]
    pub fn sniffer_enabled(&self) -> bool {
        self.compiled.load().bundle.sniffer_enabled
    }

    #[inline]
    pub fn hijack_port_53(&self) -> bool {
        self.compiled.load().bundle.dns.hijack_port_53
    }

    #[inline]
    pub fn policy_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn effective_mode(&self) -> RoutingMode {
        if let Some(overridden) = **self.mode_override.load() {
            return overridden;
        }
        self.compiled.load().bundle.mode
    }

    pub fn set_mode_override(&self, mode: Option<RoutingMode>) {
        self.mode_override.store(Arc::new(mode));
        self.invalidate_flow_cache();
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
        self.recompute_group_caches(true);
        self.invalidate_flow_cache();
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
                entry.passive_samples = entry.passive_samples.saturating_add(1);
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
                passive_samples: 1,
            });
        if self.recompute_group_caches(false) {
            self.invalidate_flow_cache();
        }
    }

    /// Passive real-traffic RTT/failure feedback (EWMA + fast failure escalation).
    /// Updates endpoint health without extra probe traffic and immediately fails over after 3
    /// consecutive connect failures or when EWMA RTT breaches the policy threshold.
    pub fn record_passive_outcome(&self, endpoint_id: &str, rtt_ms: Option<u32>, ok: bool) {
        const PASSIVE_FAIL_THRESHOLD: u32 = 3;
        let now = unix_now_ms();
        let mut need_recompute = false;
        self.health
            .entry(endpoint_id.to_owned())
            .and_modify(|entry| {
                entry.last_checked_unix_ms = now;
                entry.passive_samples = entry.passive_samples.saturating_add(1);
                if ok {
                    let was_dead = !entry.alive;
                    entry.alive = true;
                    entry.consecutive_failures = 0;
                    if let Some(sample) = rtt_ms {
                        // EWMA alpha = 0.25 (3/4 old + 1/4 new) to smooth single-packet jitter.
                        let next_rtt = match entry.rtt_ms {
                            Some(prev) => (prev.saturating_mul(3).saturating_add(sample) + 2) / 4,
                            None => sample,
                        };
                        if entry.rtt_ms != Some(next_rtt) {
                            entry.rtt_ms = Some(next_rtt);
                            need_recompute = true;
                        }
                    }
                    if was_dead {
                        need_recompute = true;
                    }
                } else {
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    if entry.consecutive_failures >= PASSIVE_FAIL_THRESHOLD && entry.alive {
                        entry.alive = false;
                        entry.rtt_ms = None;
                        need_recompute = true;
                    }
                }
            })
            .or_insert(EndpointHealth {
                alive: ok,
                rtt_ms: if ok { rtt_ms } else { None },
                last_checked_unix_ms: now,
                consecutive_failures: u32::from(!ok),
                passive_samples: 1,
            });
        if need_recompute && self.recompute_group_caches(false) {
            self.invalidate_flow_cache();
        }
    }

    /// Passive EWMA-UCB probe prioritization: selects up to `max_count` enabled endpoints that
    /// most benefit from active probing (approaching/breaching the 200ms failover threshold,
    /// recently failed / awaiting high-priority recovery, or stale with low sample confidence).
    pub fn recommend_probe_endpoints(&self, max_count: usize, stale_after_ms: u64) -> Vec<String> {
        if max_count == 0 {
            return Vec::new();
        }
        let compiled = self.compiled.load();
        let now = unix_now_ms();
        let stale_denom = stale_after_ms.max(1_000) as f64;
        let total_samples: u64 = self
            .health
            .iter()
            .map(|e| e.passive_samples)
            .sum::<u64>()
            .max(1);
        let ln_total = ((total_samples + 2) as f64).ln();

        let mut scored: Vec<(f64, String)> = Vec::with_capacity(compiled.endpoints.len());
        for (id, ep) in &compiled.endpoints {
            if !ep.enabled {
                continue;
            }
            let score = match self.health.get(id) {
                None => 10_000.0, // Never probed / zero samples -> highest priority
                Some(h) => {
                    let age_ms = now.saturating_sub(h.last_checked_unix_ms) as f64;
                    let staleness = (age_ms / stale_denom).min(10.0);
                    let ucb_explore = (ln_total / ((h.passive_samples + 1) as f64)).sqrt();
                    let failure_boost = if !h.alive {
                        500.0 // Monitor dead high-priority nodes for immediate recovery switchback
                    } else if h.consecutive_failures > 0 {
                        300.0 * f64::from(h.consecutive_failures)
                    } else {
                        0.0
                    };
                    let latency_boost = match h.rtt_ms {
                        Some(rtt) if rtt >= 180 => 200.0 + f64::from(rtt - 180),
                        _ => 0.0,
                    };
                    failure_boost + latency_boost + staleness * 25.0 + ucb_explore * 20.0
                }
            };
            scored.push((score, id.clone()));
        }
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.truncate(max_count);
        scored.into_iter().map(|(_, id)| id).collect()
    }

    /// Recompute pre-evaluated active targets for every policy group.
    /// Returns `true` if any active winner or LB pool changed.
    ///
    /// Serialized by `recompute_lock` and always computed from the currently installed bundle
    /// (`self.compiled`), so a concurrent health update can never publish winners derived from a
    /// bundle that has already been replaced.
    fn recompute_group_caches(&self, force_store: bool) -> bool {
        let _guard = self.recompute_lock.lock();
        let compiled = self.compiled.load_full();
        self.recompute_group_caches_locked(&compiled, force_store)
    }

    /// Atomically (w.r.t. other recomputations) publish a newly compiled bundle together with the
    /// group caches computed from it.
    fn install_compiled(&self, compiled: Arc<CompiledPolicy>) {
        let _guard = self.recompute_lock.lock();
        self.compiled.store(Arc::clone(&compiled));
        let current = self.compiled.load_full();
        self.recompute_group_caches_locked(&current, true);
    }

    fn recompute_group_caches_locked(&self, compiled: &CompiledPolicy, force_store: bool) -> bool {
        let mut new_winners = HashMap::with_capacity(compiled.groups.len());
        let mut new_lb_pools = HashMap::new();
        for (name, group) in &compiled.groups {
            if group.spec.kind == PolicyGroupKind::LoadBalance {
                let ordered = self.order_by_region_priority(
                    compiled,
                    &group.expanded_candidates,
                    &group.spec.region_priority,
                );
                let healthy: Vec<String> = ordered
                    .iter()
                    .filter(|c| self.is_candidate_alive(compiled, c))
                    .cloned()
                    .collect();
                let pool = if healthy.is_empty() { ordered } else { healthy };
                new_lb_pools.insert(name.clone(), pool);
            } else if let Some(winner) = self.compute_group_winner(compiled, group) {
                new_winners.insert(name.clone(), winner);
            }
        }
        let changed = force_store
            || *self.group_winners.load().as_ref() != new_winners
            || *self.lb_pools.load().as_ref() != new_lb_pools;
        if changed {
            self.group_winners.store(Arc::new(new_winners));
            self.lb_pools.store(Arc::new(new_lb_pools));
        }
        changed
    }

    pub fn traffic_counters(&self, endpoint_id: &str) -> Option<Arc<TrafficCounters>> {
        if endpoint_id.is_empty() {
            return None;
        }
        if let Some(existing) = self.traffic.get(endpoint_id) {
            return Some(Arc::clone(existing.value()));
        }
        let counters = self
            .traffic
            .entry(endpoint_id.to_owned())
            .or_insert_with(|| Arc::new(TrafficCounters::default()));
        Some(Arc::clone(counters.value()))
    }

    pub fn record_traffic(&self, endpoint_id: &str, tx_bytes: u64, rx_bytes: u64) {
        if let Some(counters) = self.traffic.get(endpoint_id) {
            counters.add_tx(tx_bytes);
            counters.add_rx(rx_bytes);
        }
    }

    /// Register a live stream connection once on open; subsequent byte accounting uses lock-free
    /// atomics on `ConnectionGuard` and entry removal happens automatically on drop.
    #[allow(clippy::too_many_arguments)]
    pub fn open_connection(
        &self,
        protocol: impl Into<String>,
        src_addr: impl Into<String>,
        dst_host: impl Into<String>,
        dst_ip: impl Into<String>,
        dst_port: u16,
        matched_rule: impl Into<String>,
        outbound_id: impl Into<String>,
        outbound_kind: OutboundKind,
    ) -> ConnectionGuard {
        let seq = self.next_conn_seq.fetch_add(1, Ordering::Relaxed);
        let id = format!("c-{seq}");
        let outbound_id_str = outbound_id.into();
        let endpoint_counters = if matches!(
            outbound_kind,
            OutboundKind::External | OutboundKind::VelaNative
        ) && !outbound_id_str.is_empty()
        {
            self.traffic_counters(&outbound_id_str)
        } else {
            None
        };
        let conn_counters = Arc::new(TrafficCounters::default());
        if self.live_connections.len() >= 2048 {
            if let Some(oldest) = self
                .live_connections
                .iter()
                .min_by_key(|entry| entry.started_unix_ms)
                .map(|entry| entry.key().clone())
            {
                self.live_connections.remove(&oldest);
            }
        }
        self.live_connections.insert(
            id.clone(),
            LiveConnectionEntry {
                protocol: protocol.into(),
                src_addr: src_addr.into(),
                dst_host: dst_host.into(),
                dst_ip: dst_ip.into(),
                dst_port,
                matched_rule: matched_rule.into(),
                outbound_id: outbound_id_str,
                outbound_kind,
                started_unix_ms: unix_now_ms(),
                counters: Arc::clone(&conn_counters),
            },
        );
        ConnectionGuard {
            id,
            table: Arc::clone(&self.live_connections),
            conn_counters,
            endpoint_counters,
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

    /// Lock-free O(1) per-flow cache lookup for steady-state packets (skips DNS lookup, sniffer,
    /// rule evaluation, and `OutboundEndpointSpec` deep cloning).
    #[inline]
    pub fn lookup_flow(&self, flow: FlowKey) -> Option<FastPolicyDecision> {
        let cur_gen = self.generation.load(Ordering::Acquire);
        self.flow_cache
            .get(&flow)
            .and_then(|entry| (entry.0 == cur_gen).then(|| entry.1.clone()))
    }

    /// Evaluate routing rules and policy groups on the zero-clone fast path and populate flow cache.
    pub fn route_fast(&self, meta: &ConnectionMeta, flow: Option<FlowKey>) -> FastPolicyDecision {
        let cur_gen = self.generation.load(Ordering::Acquire);
        if let Some(fk) = flow {
            if let Some(entry) = self.flow_cache.get(&fk) {
                if entry.0 == cur_gen {
                    return entry.1.clone();
                }
            }
        }
        let compiled = self.compiled.load();
        let decision = self.evaluate_fast(&compiled, meta, flow);
        if let Some(fk) = flow {
            if self.should_defer_flow_cache(fk, meta, cur_gen) {
                return decision;
            }
            self.sniff_pending.remove(&fk);
            if self.flow_cache.len() >= FLOW_CACHE_MAX_ENTRIES {
                self.flow_cache.clear();
            }
            self.flow_cache.insert(fk, (cur_gen, decision.clone()));
        }
        decision
    }

    /// A bare TCP packet (SYN/ACK without payload) cannot be sniffed, so a domain-less decision
    /// made for it must not be pinned to the flow: the following ClientHello / HTTP request may
    /// reveal the SNI/Host that the domain rules need. After a bounded number of packets the
    /// decision is cached anyway to keep non-sniffable flows on the O(1) path.
    fn should_defer_flow_cache(&self, fk: FlowKey, meta: &ConnectionMeta, cur_gen: u64) -> bool {
        if meta.proto != 6 || meta.domain.is_some() || !self.sniffer_enabled() {
            return false;
        }
        if self.sniff_pending.len() >= FLOW_CACHE_MAX_ENTRIES {
            self.sniff_pending.clear();
        }
        let mut entry = self.sniff_pending.entry(fk).or_insert((cur_gen, 0));
        if entry.0 != cur_gen {
            *entry = (cur_gen, 0);
        }
        if entry.1 >= SNIFF_PENDING_MAX_PACKETS {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn evaluate_fast(
        &self,
        compiled: &CompiledPolicy,
        meta: &ConnectionMeta,
        flow: Option<FlowKey>,
    ) -> FastPolicyDecision {
        if let Some(builtin) = compiled.rules.match_builtin(meta) {
            return match builtin {
                RuleMatchResult::Mesh(_) => FastPolicyDecision::Mesh,
                RuleMatchResult::Direct(_) | RuleMatchResult::HijackDns(_) => {
                    FastPolicyDecision::Direct
                }
                RuleMatchResult::Reject(_) | RuleMatchResult::RejectDrop(_) => {
                    FastPolicyDecision::Reject
                }
                RuleMatchResult::Target { target, .. } => {
                    self.resolve_target_fast(compiled, &target, flow)
                }
            };
        }
        if !self.is_enabled() {
            return FastPolicyDecision::Direct;
        }
        match self.effective_mode() {
            RoutingMode::MeshOnly => FastPolicyDecision::Direct,
            RoutingMode::GlobalProxy => {
                let target = if compiled.bundle.default_group.is_empty() {
                    "PROXY"
                } else {
                    compiled.bundle.default_group.as_str()
                };
                self.resolve_target_fast(compiled, target, flow)
            }
            RoutingMode::SmartRule => match compiled.rules.match_user_rules(meta) {
                Some(RuleMatchResult::Mesh(_)) => FastPolicyDecision::Mesh,
                Some(RuleMatchResult::Direct(_)) => FastPolicyDecision::Direct,
                Some(RuleMatchResult::Reject(_)) | Some(RuleMatchResult::RejectDrop(_)) => {
                    FastPolicyDecision::Reject
                }
                Some(RuleMatchResult::HijackDns(_)) => FastPolicyDecision::Direct,
                Some(RuleMatchResult::Target { target, .. }) => {
                    self.resolve_target_fast(compiled, &target, flow)
                }
                None => {
                    let target = compiled.bundle.effective_final_target();
                    self.resolve_target_fast(compiled, target, flow)
                }
            },
        }
    }

    fn resolve_target_fast(
        &self,
        compiled: &CompiledPolicy,
        initial_target: &str,
        flow: Option<FlowKey>,
    ) -> FastPolicyDecision {
        let winners = self.group_winners.load();
        let lb_pools = self.lb_pools.load();
        let mut current: &str = initial_target;

        for _ in 0..16 {
            match current {
                "DIRECT" | "direct" => return FastPolicyDecision::Direct,
                "REJECT" | "reject" => return FastPolicyDecision::Reject,
                "MESH" | "mesh" | "vela-mesh" => return FastPolicyDecision::Mesh,
                _ => {}
            }
            if let Some(ep) = compiled.endpoints.get(current) {
                if ep.enabled {
                    return match ep.kind {
                        OutboundKind::Direct => FastPolicyDecision::Direct,
                        OutboundKind::Reject => FastPolicyDecision::Reject,
                        OutboundKind::Mesh => FastPolicyDecision::Mesh,
                        OutboundKind::VelaNative | OutboundKind::External => {
                            FastPolicyDecision::Endpoint(Arc::clone(ep))
                        }
                    };
                }
                return FastPolicyDecision::Direct;
            }
            if let Some(winner) = winners.get(current) {
                current = winner.as_str();
                continue;
            }
            if let Some(pool) = lb_pools.get(current) {
                if pool.is_empty() {
                    return FastPolicyDecision::Direct;
                }
                let idx = if let Some(flow) = flow {
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    flow.hash(&mut hasher);
                    (hasher.finish() as usize) % pool.len()
                } else {
                    0
                };
                current = pool[idx].as_str();
                continue;
            }
            return FastPolicyDecision::Direct;
        }
        FastPolicyDecision::Direct
    }

    /// Evaluate routing rules and policy groups for a connection or packet metadata.
    pub fn route(&self, meta: &ConnectionMeta, flow: Option<FlowKey>) -> PolicyDecision {
        self.route_with_options(meta, flow).0
    }

    /// Evaluate routing rules, policy groups, and accumulated non-terminal `RouteEvalOptions`.
    pub fn route_with_options(
        &self,
        meta: &ConnectionMeta,
        flow: Option<FlowKey>,
    ) -> (PolicyDecision, RouteEvalOptions) {
        let compiled = self.compiled.load();

        // 1. Always enforce built-in anti-loop rules first (even in GlobalProxy or MeshOnly).
        if let Some(builtin) = compiled.rules.match_builtin(meta) {
            let dec = match builtin {
                RuleMatchResult::Mesh(rule) => PolicyDecision::Mesh { matched_rule: rule },
                RuleMatchResult::Direct(rule) | RuleMatchResult::HijackDns(rule) => {
                    PolicyDecision::Direct { matched_rule: rule }
                }
                RuleMatchResult::Reject(rule) | RuleMatchResult::RejectDrop(rule) => {
                    PolicyDecision::Reject { matched_rule: rule }
                }
                RuleMatchResult::Target { target, rule } => {
                    self.resolve_target(&compiled, &target, rule, flow)
                }
            };
            return (dec, RouteEvalOptions::default());
        }

        if !self.is_enabled() {
            return (
                PolicyDecision::Direct {
                    matched_rule: "PROXY_DISABLED".to_owned(),
                },
                RouteEvalOptions::default(),
            );
        }

        match self.effective_mode() {
            RoutingMode::MeshOnly => (
                PolicyDecision::Direct {
                    matched_rule: "MODE_MESH_ONLY".to_owned(),
                },
                RouteEvalOptions::default(),
            ),
            RoutingMode::GlobalProxy => {
                let target = if compiled.bundle.default_group.is_empty() {
                    "PROXY".to_owned()
                } else {
                    compiled.bundle.default_group.clone()
                };
                (
                    self.resolve_target(&compiled, &target, "MODE_GLOBAL".to_owned(), flow),
                    RouteEvalOptions::default(),
                )
            }
            RoutingMode::SmartRule => {
                let (matched, opts) = compiled.rules.match_user_rules_with_options(meta);
                let dec = match matched {
                    Some(RuleMatchResult::Mesh(rule)) => {
                        PolicyDecision::Mesh { matched_rule: rule }
                    }
                    Some(RuleMatchResult::Direct(rule))
                    | Some(RuleMatchResult::HijackDns(rule)) => {
                        PolicyDecision::Direct { matched_rule: rule }
                    }
                    Some(RuleMatchResult::Reject(rule))
                    | Some(RuleMatchResult::RejectDrop(rule)) => {
                        PolicyDecision::Reject { matched_rule: rule }
                    }
                    Some(RuleMatchResult::Target { target, rule }) => {
                        self.resolve_target(&compiled, &target, rule, flow)
                    }
                    None => {
                        let target = compiled.bundle.effective_final_target().to_owned();
                        self.resolve_target(&compiled, &target, "FINAL".to_owned(), flow)
                    }
                };
                (dec, opts)
            }
        }
    }

    /// Export compiled IP-level policy rules & effective final target for Linux TC-BPF offload.
    pub fn extract_bpf_ip_policy(&self) -> BpfIpPolicyPlan {
        let compiled = self.compiled.load();
        if !self.is_enabled() {
            return BpfIpPolicyPlan {
                final_target: "DIRECT".to_owned(),
                ip_rules: Vec::new(),
                has_domain_or_l4_rules: false,
            };
        }
        match self.effective_mode() {
            RoutingMode::MeshOnly => BpfIpPolicyPlan {
                final_target: "DIRECT".to_owned(),
                ip_rules: Vec::new(),
                has_domain_or_l4_rules: false,
            },
            RoutingMode::GlobalProxy => BpfIpPolicyPlan {
                final_target: if compiled.bundle.default_group.is_empty() {
                    "PROXY".to_owned()
                } else {
                    compiled.bundle.default_group.clone()
                },
                ip_rules: Vec::new(),
                has_domain_or_l4_rules: false,
            },
            RoutingMode::SmartRule => BpfIpPolicyPlan {
                final_target: compiled.bundle.effective_final_target().to_owned(),
                ip_rules: compiled.rules.offload_ip_rules().to_vec(),
                has_domain_or_l4_rules: compiled.rules.has_domain_or_l4_rules(),
            },
        }
    }

    /// Resolve a named group or endpoint ID directly (used by DnsRouter `detour` and runtime UI).
    pub fn resolve_group_or_endpoint(&self, target: &str, flow: Option<FlowKey>) -> PolicyDecision {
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
                                endpoint: ep.as_ref().clone(),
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
        if group.spec.kind == PolicyGroupKind::LoadBalance {
            let pools = self.lb_pools.load();
            let pool = pools.get(&group.spec.name)?;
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
            return Some(pool[idx].clone());
        }
        if let Some(winner) = self.group_winners.load().get(&group.spec.name) {
            return Some(winner.clone());
        }
        self.compute_group_winner(compiled, group)
    }

    fn compute_group_winner(
        &self,
        compiled: &CompiledPolicy,
        group: &CompiledGroup,
    ) -> Option<String> {
        let candidates = &group.expanded_candidates;
        if candidates.is_empty() {
            return None;
        }

        // Manual override applies immediately for Select groups.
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

        let ordered =
            self.order_by_region_priority(compiled, candidates, &group.spec.region_priority);

        match group.spec.kind {
            PolicyGroupKind::Fallback => {
                for candidate in &ordered {
                    if self.is_candidate_healthy(
                        compiled,
                        candidate,
                        group.spec.latency_threshold_ms,
                    ) {
                        return Some(candidate.clone());
                    }
                }
                for candidate in &ordered {
                    if self.is_candidate_alive(compiled, candidate) {
                        return Some(candidate.clone());
                    }
                }
                ordered.first().cloned()
            }
            PolicyGroupKind::UrlTest => {
                let threshold = group.spec.latency_threshold_ms;
                let mut best: Option<(usize, u32, &String)> = None;
                for candidate in &ordered {
                    if !self.is_candidate_alive(compiled, candidate) {
                        continue;
                    }
                    let rtt = self
                        .candidate_rtt(compiled, candidate)
                        .unwrap_or(u32::MAX / 2);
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
                ordered
                    .iter()
                    .filter(|c| self.is_candidate_alive(compiled, c))
                    .min_by_key(|c| self.candidate_rtt(compiled, c).unwrap_or(u32::MAX))
                    .or_else(|| ordered.first())
                    .cloned()
            }
            PolicyGroupKind::LoadBalance | PolicyGroupKind::Select => ordered.first().cloned(),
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
            return self.health.get(candidate).map(|h| h.alive).unwrap_or(true);
        }
        // Nested group is considered alive if at least one member is alive.
        compiled.groups.contains_key(candidate) && {
            let mut visited = HashSet::new();
            self.group_alive(compiled, candidate, &mut visited)
        }
    }

    /// Cycle-safe nested-group liveness (`visited` is shared across the whole traversal, so group
    /// cycles such as A -> B -> A and diamond shapes terminate in O(groups)).

    fn group_alive<'a>(
        &self,
        compiled: &'a CompiledPolicy,
        group_name: &'a str,
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        if !visited.insert(group_name) {
            return false;
        }
        let Some(group) = compiled.groups.get(group_name) else {
            return false;
        };
        group.expanded_candidates.iter().any(|sub| {
            let sub = sub.as_str();
            if matches!(sub, "DIRECT" | "REJECT" | "MESH") {
                return true;
            }
            if let Some(ep) = compiled.endpoints.get(sub) {
                return ep.enabled && self.health.get(sub).map(|h| h.alive).unwrap_or(true);
            }
            self.group_alive(compiled, sub, visited)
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
        if compiled.groups.contains_key(candidate) {
            let mut visited = HashSet::new();
            return self.group_rtt(compiled, candidate, &mut visited);
        }
        None
    }

    /// Cycle-safe minimum RTT over a nested group (shared `visited` across the traversal).
    fn group_rtt<'a>(
        &self,
        compiled: &'a CompiledPolicy,
        group_name: &'a str,
        visited: &mut HashSet<&'a str>,
    ) -> Option<u32> {
        if !visited.insert(group_name) {
            return None;
        }
        let group = compiled.groups.get(group_name)?;
        group
            .expanded_candidates
            .iter()
            .filter_map(|sub| {
                let sub = sub.as_str();
                if let Some(h) = self.health.get(sub) {
                    return h.rtt_ms;
                }
                if compiled.groups.contains_key(sub) {
                    return self.group_rtt(compiled, sub, visited);
                }
                None
            })
            .min()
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
                let health = self
                    .health
                    .get(&ep.id)
                    .map(|h| h.clone())
                    .unwrap_or_default();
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
            let mut out: Vec<ConnectionRecord> = self
                .live_connections
                .iter()
                .map(|entry| {
                    let v = entry.value();
                    let (tx_bytes, rx_bytes) = v.counters.snapshot();
                    ConnectionRecord {
                        id: entry.key().clone(),
                        protocol: v.protocol.clone(),
                        src_addr: v.src_addr.clone(),
                        dst_host: v.dst_host.clone(),
                        dst_ip: v.dst_ip.clone(),
                        dst_port: v.dst_port,
                        matched_rule: v.matched_rule.clone(),
                        outbound_id: v.outbound_id.clone(),
                        outbound_kind: v.outbound_kind,
                        tx_bytes,
                        rx_bytes,
                        started_unix_ms: v.started_unix_ms,
                    }
                })
                .collect();
            for entry in self.connections.iter() {
                out.push(entry.value().clone());
            }
            out.sort_by(|a, b| b.started_unix_ms.cmp(&a.started_unix_ms));
            out
        } else {
            Vec::new()
        };

        ProxyRuntimeSnapshot {
            enabled: self.is_enabled(),
            mode: self.effective_mode(),
            revision_sha256: compiled.revision_sha256.clone(),
            groups,
            endpoints,
            connections,
        }
    }
}

fn compile_policy_shared(
    bundle: ProxyPolicyBundle,
    compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    bypass_ctx: &BuiltinBypassContext,
) -> CompiledPolicy {
    let revision_sha256 = bundle.revision_sha256();
    let mut endpoints = HashMap::with_capacity(bundle.endpoints.len());
    for ep in &bundle.endpoints {
        endpoints.insert(ep.id.clone(), Arc::new(ep.clone()));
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

    let (fakeip_v4, fakeip_v6) = bundle.configured_fakeip_ranges();
    let mut effective_bypass = bypass_ctx.clone();
    if effective_bypass.fakeip_v4.is_none() {
        effective_bypass.fakeip_v4 = fakeip_v4;
    }
    if effective_bypass.fakeip_v6.is_none() {
        effective_bypass.fakeip_v6 = fakeip_v6;
    }
    if effective_bypass.bypass_lan.is_none() {
        effective_bypass.bypass_lan = Some(bundle.bypass_lan);
    }

    let rules = CompiledRuleEngine::compile_policy_rules(
        &bundle.override_rules,
        &bundle.rules,
        &bundle.sub_rules,
        compiled_rule_sets,
        &effective_bypass,
    );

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
            source_network_id: None,
            source_network_name: None,
            native_l3: None,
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
            rules: vec![RuleSpec::legacy(
                "catch-all",
                "all",
                RuleCondition::MatchAll,
                "PROXY",
            )],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());

        let mesh_meta = ConnectionMeta {
            dst_ip: Some("10.144.144.5".parse().unwrap()),
            ..Default::default()
        };
        assert!(matches!(
            router.route(&mesh_meta, None),
            PolicyDecision::Mesh { .. }
        ));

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

    #[test]
    fn enabled_override_toggles_proxy_independently_of_bundle() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::GlobalProxy,
            default_group: "PROXY".to_owned(),
            endpoints: vec![sample_ep("hk-1", "HK-1", OutboundKind::VelaNative, "HK")],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["hk-1".to_owned()],
                filter: None,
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
        let meta = ConnectionMeta {
            dst_ip: Some("142.250.190.78".parse().unwrap()),
            ..Default::default()
        };
        assert!(router.is_enabled());
        assert!(router.runtime_snapshot(false).enabled);
        assert!(matches!(
            router.route(&meta, None),
            PolicyDecision::Endpoint { .. }
        ));

        // Toggle proxy OFF locally without touching policy bundle or mesh.
        router.set_enabled_override(Some(false));
        assert!(!router.is_enabled());
        assert!(!router.runtime_snapshot(false).enabled);
        assert!(matches!(
            router.route(&meta, None),
            PolicyDecision::Direct { .. }
        ));
        assert!(matches!(
            router.route_fast(&meta, None),
            FastPolicyDecision::Direct
        ));

        // Toggle back ON (or None to follow bundle).
        router.set_enabled_override(Some(true));
        assert!(router.is_enabled());
        assert!(router.runtime_snapshot(false).enabled);
        assert!(matches!(
            router.route_fast(&meta, None),
            FastPolicyDecision::Endpoint(_)
        ));
    }

    #[test]
    fn ewma_ucb_prioritizes_degraded_and_stale_endpoints_for_probing() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::GlobalProxy,
            default_group: "PROXY".to_owned(),
            endpoints: vec![
                sample_ep("hk-1", "HK-1", OutboundKind::External, "HK"),
                sample_ep("tw-1", "TW-1", OutboundKind::External, "TW"),
                sample_ep("jp-1", "JP-1", OutboundKind::External, "JP"),
            ],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Fallback,
                candidates: vec!["hk-1".to_owned(), "tw-1".to_owned(), "jp-1".to_owned()],
                filter: None,
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
            }],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());

        // Healthy low-latency JP node gets many samples; TW degrades >= 200ms; HK fails once.
        for _ in 0..20 {
            router.record_passive_outcome("jp-1", Some(40), true);
        }
        router.record_passive_outcome("tw-1", Some(220), true);
        router.record_passive_outcome("hk-1", None, false);

        let top = router.recommend_probe_endpoints(2, 300_000);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0], "hk-1", "failing node must be probed first");
        assert_eq!(
            top[1], "tw-1",
            "degraded >=180ms node must be probed before healthy jp-1"
        );

        // Three consecutive passive failures mark HK dead -> immediate failover to healthy JP,
        // and passive recovery immediately switches back to HK (zero hold time).
        router.record_passive_outcome("hk-1", None, false);
        router.record_passive_outcome("hk-1", None, false);
        let meta = ConnectionMeta {
            dst_ip: Some("142.250.190.78".parse().unwrap()),
            ..Default::default()
        };
        match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "jp-1"),
            other => panic!("expected failover to jp-1, got {other:?}"),
        }
        router.record_passive_outcome("hk-1", Some(35), true);
        match router.route(&meta, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "hk-1"),
            other => panic!("expected immediate switchback to hk-1, got {other:?}"),
        }
    }

    #[test]
    fn override_rules_take_precedence_and_final_target_supports_gfwlist_vs_bypass_cn() {
        let router = PolicyRouter::new();
        let mut bundle = crate::model::preset_bypass_cn_bundle("PROXY");
        bundle.enabled = true;
        bundle.endpoints = vec![
            sample_ep("hk-1", "HK-1", OutboundKind::VelaNative, "HK"),
            sample_ep("us-1", "US-1", OutboundKind::External, "US"),
        ];
        bundle.groups = vec![
            PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["hk-1".to_owned()],
                filter: None,
                default_target: Some("hk-1".to_owned()),
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            },
            PolicyGroupSpec {
                name: "AI".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["us-1".to_owned()],
                filter: None,
                default_target: Some("us-1".to_owned()),
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            },
        ];
        bundle.override_rules = vec![RuleSpec::from_matcher(
            "ov-cn-force-ai",
            "Force special CN domain to AI",
            crate::model::RuleMatch {
                domain: vec!["special.baidu.com".to_owned()],
                ..Default::default()
            },
            "AI",
        )];

        let mut sets = HashMap::new();
        sets.insert(
            "geosite-cn".to_owned(),
            RuleSetData {
                domain_suffixes: vec!["baidu.com".to_owned()],
                ..Default::default()
            },
        );
        sets.insert(
            "geoip-cn".to_owned(),
            RuleSetData {
                ip_cidrs: vec!["110.242.0.0/16".parse().unwrap()],
                ..Default::default()
            },
        );
        sets.insert(
            "geosite-geolocation-!cn".to_owned(),
            RuleSetData {
                domain_suffixes: vec!["google.com".to_owned()],
                ..Default::default()
            },
        );

        router.apply_bundle(bundle.clone(), &sets);

        // 1. Override rule wins over geosite-cn DIRECT
        let special_cn = ConnectionMeta {
            domain: Some("special.baidu.com".to_owned()),
            dst_ip: Some("110.242.68.66".parse().unwrap()),
            ..Default::default()
        };
        match router.route(&special_cn, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "us-1"),
            other => panic!("expected AI/us-1 override, got {other:?}"),
        }

        // 2. Normal CN domain goes DIRECT
        let normal_cn = ConnectionMeta {
            domain: Some("www.baidu.com".to_owned()),
            ..Default::default()
        };
        assert!(matches!(
            router.route(&normal_cn, None),
            PolicyDecision::Direct { .. }
        ));

        // 3. Unmatched overseas goes to BypassCn final_target = PROXY
        let overseas = ConnectionMeta {
            domain: Some("unknown.example.org".to_owned()),
            dst_ip: Some("93.184.216.34".parse().unwrap()),
            ..Default::default()
        };
        match router.route(&overseas, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "hk-1"),
            other => panic!("expected PROXY/hk-1, got {other:?}"),
        }

        // 4. BPF offload plan captures geoip-cn -> DIRECT and final_target = PROXY
        let bpf_plan = router.extract_bpf_ip_policy();
        assert_eq!(bpf_plan.final_target, "PROXY");
        assert!(bpf_plan.ip_rules.iter().any(|r| r.target == "DIRECT"));

        // 5. Switch preset to GfwList: final_target becomes DIRECT, only !cn domains proxy!
        crate::model::apply_proxy_preset(&mut bundle, crate::model::ProxyPresetMode::GfwList);
        router.apply_bundle(bundle, &sets);
        assert!(matches!(
            router.route(&overseas, None),
            PolicyDecision::Direct { .. }
        ));
        let google = ConnectionMeta {
            domain: Some("www.google.com".to_owned()),
            ..Default::default()
        };
        match router.route(&google, None) {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, "hk-1"),
            other => panic!("expected PROXY/hk-1 for google.com in GfwList, got {other:?}"),
        }
    }

    #[test]
    fn nested_group_cycle_does_not_stack_overflow() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::GlobalProxy,
            default_group: "auto".to_owned(),
            endpoints: vec![sample_ep("hk-1", "HK-1", OutboundKind::External, "HK")],
            groups: vec![
                PolicyGroupSpec {
                    name: "auto".to_owned(),
                    kind: PolicyGroupKind::UrlTest,
                    candidates: vec!["proxy".to_owned(), "hk-1".to_owned()],
                    filter: None,
                    default_target: None,
                    probe_url: crate::model::default_probe_url(),
                    probe_interval_secs: 300,
                    latency_threshold_ms: 200,
                    tolerance_ms: 0,
                    region_priority: vec![],
                },
                PolicyGroupSpec {
                    name: "proxy".to_owned(),
                    kind: PolicyGroupKind::Select,
                    candidates: vec!["auto".to_owned(), "hk-1".to_owned()],
                    filter: None,
                    default_target: None,
                    probe_url: crate::model::default_probe_url(),
                    probe_interval_secs: 300,
                    latency_threshold_ms: 200,
                    tolerance_ms: 0,
                    region_priority: vec![],
                },
            ],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());
        router.update_endpoint_health("hk-1", true, Some(30));

        let compiled = router.compiled.load();
        assert!(router.is_candidate_alive(&compiled, "auto"));
        assert_eq!(router.candidate_rtt(&compiled, "auto"), Some(30));
        assert!(router.is_candidate_alive(&compiled, "proxy"));
        assert_eq!(router.candidate_rtt(&compiled, "proxy"), Some(30));
    }

    #[test]
    fn route_fast_defers_caching_domainless_tcp_when_sniffer_enabled() {
        let router = PolicyRouter::new();
        let bundle = ProxyPolicyBundle {
            enabled: true,
            sniffer_enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            endpoints: vec![sample_ep("hk-1", "HK-1", OutboundKind::External, "HK")],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["hk-1".to_owned()],
                filter: None,
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            }],
            rules: vec![RuleSpec::legacy(
                "block-evil",
                "evil",
                RuleCondition::DomainSuffix {
                    values: vec!["evil.example".to_owned()],
                },
                "REJECT",
            )],
            ..Default::default()
        };
        router.apply_bundle(bundle, &HashMap::new());

        let flow = FlowKey {
            proto: 6,
            src_ip: "10.99.0.10".parse().unwrap(),
            dst_ip: "93.184.216.34".parse().unwrap(),
            src_port: 54321,
            dst_port: 443,
        };
        // First packet is a bare TCP SYN with no domain yet.
        let syn_meta = ConnectionMeta {
            proto: 6,
            src_ip: Some(flow.src_ip),
            dst_ip: Some(flow.dst_ip),
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            domain: None,
            ..Default::default()
        };
        assert!(matches!(
            router.route_fast(&syn_meta, Some(flow)),
            FastPolicyDecision::Direct | FastPolicyDecision::Endpoint(_)
        ));
        assert!(
            router.lookup_flow(flow).is_none(),
            "domain-less TCP SYN decision must not be cached while sniffer is enabled"
        );

        // Next packet carries sniffed SNI -> matches rule and gets cached.
        let sni_meta = ConnectionMeta {
            domain: Some("evil.example".to_owned()),
            ..syn_meta
        };
        assert!(matches!(
            router.route_fast(&sni_meta, Some(flow)),
            FastPolicyDecision::Reject
        ));
        assert!(matches!(
            router.lookup_flow(flow),
            Some(FastPolicyDecision::Reject)
        ));
    }

    #[test]
    fn concurrent_health_update_and_bundle_swap_keep_new_bundle_winners() {
        let router = Arc::new(PolicyRouter::new());
        let mk_bundle = |group: &str, ep_id: &str| ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::GlobalProxy,
            default_group: group.to_owned(),
            endpoints: vec![sample_ep(ep_id, ep_id, OutboundKind::External, "HK")],
            groups: vec![PolicyGroupSpec {
                name: group.to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec![ep_id.to_owned()],
                filter: None,
                default_target: None,
                probe_url: crate::model::default_probe_url(),
                probe_interval_secs: 300,
                latency_threshold_ms: 200,
                tolerance_ms: 0,
                region_priority: vec![],
            }],
            ..Default::default()
        };
        router.apply_bundle(mk_bundle("G1", "ep1"), &HashMap::new());
        let r2 = Arc::clone(&router);
        let h = std::thread::spawn(move || {
            for i in 0..200 {
                r2.update_endpoint_health("ep1", i % 2 == 0, Some(20 + (i % 50)));
            }
        });
        for i in 0..100 {
            router.apply_bundle(mk_bundle("G2", "ep2"), &HashMap::new());
            if i == 99 {
                break;
            }
        }
        h.join().unwrap();
        let meta = ConnectionMeta {
            dst_ip: Some("1.1.1.1".parse().unwrap()),
            ..Default::default()
        };
        match router.route_fast(&meta, None) {
            FastPolicyDecision::Endpoint(ep) => assert_eq!(ep.id, "ep2"),
            other => panic!("expected ep2 after bundle swap, got {other:?}"),
        }
    }
}
