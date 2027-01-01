//! Unified host-layer device proxy state manager (`DeviceProxyManager`) with a single
//! serialized `DeviceProxyReconciler` task owning `local_baseline`, `controller_state`,
//! `mesh_discovery_cache`, and the dedicated `LOCAL_PROXY_INSTANCE_ID` standalone lifecycle.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;
#[cfg(feature = "management-rpc")]
use vela_proto::api::manage::GetDeviceProxySyncStateRequest;
use vela_proto::api::manage::{
    GetDeviceProxySyncStateResponse, SaveLocalProxyBaselineRequest, SaveLocalProxyBaselineResponse,
    SelectProxyGroupTargetRequest, SelectProxyGroupTargetResponse, SyncDeviceProxyStateRequest,
    SyncDeviceProxyStateResponse,
};
use vela_routing::{
    CompiledRuleSet, DEVICE_PROXY_SYNC_SCHEMA_VERSION, DeviceProxyApplyState,
    DeviceProxyHostSnapshot, DeviceProxySyncPayload, LocalProxyBaseline, MobileProxyHints,
    OutboundEndpointSpec, OutboundKind, PolicyGroupKind, PolicyGroupSpec, ProxyPolicyBundle,
    RoutingMode, compute_effective_revision_sha256, compute_mobile_proxy_hints, hex_encode,
};

use super::mesh_topology_bridge::{self, AggregatedMeshTopology};
use super::proxy_plane;
use super::ruleset_store::{self, RuleSetStore, effective_ruleset_specs};

/// Well-known device-wide standalone proxy instance ID matching `vela_core::management::LOCAL_PROXY_INSTANCE_ID`.
pub const LOCAL_PROXY_INSTANCE_ID: Uuid = Uuid::from_u128(0x00000000_0000_4000_8000_000000000001);

const STATE_FILE_NAME: &str = "device_proxy_state.json";
const DEFAULT_INSTANCE_START_TIMEOUT: Duration = Duration::from_secs(15);
const SUBSCRIPTION_REFRESH_TICK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const SUBSCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

/// Default clean OpenClash-style `BypassCn` policy seeded when a node has no persisted
/// `local_baseline` yet (`enabled: false` to preserve disabled-by-default behavior).
pub(crate) fn default_local_proxy_policy() -> ProxyPolicyBundle {
    let mut bundle = vela_routing::preset_bypass_cn_bundle("PROXY");
    bundle.enabled = false;
    bundle.groups = vec![PolicyGroupSpec {
        name: "PROXY".to_owned(),
        kind: PolicyGroupKind::Fallback,
        candidates: Vec::new(),
        filter: Some(vela_routing::PolicyGroupFilter {
            kinds: vec![OutboundKind::VelaNative, OutboundKind::External],
            ..Default::default()
        }),
        default_target: None,
        probe_url: vela_routing::default_probe_url(),
        probe_interval_secs: vela_routing::default_probe_interval_secs(),
        latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
        tolerance_ms: 0,
        region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
    }];
    bundle
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRefreshResult {
    pub refreshed_rulesets: usize,
    pub refreshed_subscriptions: usize,
    pub warnings: Vec<String>,
    pub policy: ProxyPolicyBundle,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocalRuleTestReq {
    #[serde(default)]
    pub policy: Option<ProxyPolicyBundle>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub inbound: Option<String>,
    #[serde(default)]
    pub process_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRuleTestResp {
    pub decision: String,
    pub matched_rule: String,
    pub group_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_kind: Option<String>,
    pub sniff_requested: bool,
    pub resolve_requested: bool,
    pub used_cached_rulesets: Vec<String>,
    pub missing_rulesets: Vec<String>,
}

static GLOBAL_DEVICE_PROXY_MANAGER: Lazy<RwLock<Option<Arc<DeviceProxyManager>>>> =
    Lazy::new(|| RwLock::new(None));
static GLOBAL_DEVICE_PROXY_STATE_TX: Lazy<watch::Sender<u64>> = Lazy::new(|| {
    let (tx, _rx) = watch::channel(0u64);
    tx
});

#[derive(Clone, Debug)]
pub struct DeviceProxyManagerConfig {
    pub state_dir: PathBuf,
    pub controller_scope: Option<String>,
    pub mobile_vpn_coordinated: bool,
    pub initial_paused: bool,
    pub instance_start_timeout: Duration,
    /// Optional explicit policy file override (takes precedence over `VELA_PROXY_POLICY_FILE`).
    pub policy_file_override: Option<PathBuf>,
    /// Skip reading `VELA_PROXY_POLICY_FILE` from process environment (for isolated tests).
    pub ignore_env_policy_file: bool,
    /// Subscribe to the process-wide `mesh_topology_bridge` watch channel (default `true`).
    pub subscribe_global_mesh_bridge: bool,
}

impl Default for DeviceProxyManagerConfig {
    fn default() -> Self {
        let state_dir = crate::common::resolve_proxy_state_dir(None, None)
            .unwrap_or_else(|_| PathBuf::from("."));
        Self {
            state_dir,
            controller_scope: None,
            mobile_vpn_coordinated: cfg!(mobile),
            initial_paused: false,
            instance_start_timeout: DEFAULT_INSTANCE_START_TIMEOUT,
            policy_file_override: None,
            ignore_env_policy_file: false,
            subscribe_global_mesh_bridge: true,
        }
    }
}

/// Compute a deterministic scope digest binding controller URLs, account/token scope,
/// and machine identity. Returns `None` when no controller server URL is configured.
pub fn compute_controller_scope(
    server_urls: &[String],
    token_or_account_scope: Option<&str>,
    machine_id: Uuid,
) -> Option<String> {
    let raw_urls: Vec<String> = server_urls
        .iter()
        .flat_map(|group| group.split([',', '\r', '\n']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if raw_urls.is_empty() {
        return None;
    }

    let explicit_token = token_or_account_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut normalized_urls = Vec::with_capacity(raw_urls.len());
    let mut embedded_token: Option<String> = None;

    for raw in &raw_urls {
        if let Ok(mut parsed) = url::Url::parse(raw) {
            let is_ws = matches!(parsed.scheme(), "ws" | "wss");
            let last_seg = parsed
                .path_segments()
                .and_then(|mut segs| segs.next_back())
                .filter(|seg| !seg.is_empty())
                .map(|seg| {
                    percent_encoding::percent_decode_str(seg)
                        .decode_utf8_lossy()
                        .into_owned()
                });
            if embedded_token.is_none() {
                embedded_token = last_seg.clone();
            }
            if is_ws {
                if let Some(seg) = last_seg.as_deref() {
                    if explicit_token.is_none() || explicit_token.as_deref() == Some(seg) {
                        let prefix = {
                            let path = parsed.path().trim_end_matches('/');
                            match path.rfind('/') {
                                Some(0) | None => "/".to_owned(),
                                Some(pos) => path[..pos].to_owned(),
                            }
                        };
                        parsed.set_path(&prefix);
                    }
                }
            } else {
                parsed.set_path("");
            }
            parsed.set_query(None);
            parsed.set_fragment(None);
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            normalized_urls.push(parsed.as_str().trim_end_matches('/').to_ascii_lowercase());
        } else {
            normalized_urls.push(raw.to_ascii_lowercase());
        }
    }

    normalized_urls.sort();
    normalized_urls.dedup();
    let effective_token = explicit_token.or(embedded_token).unwrap_or_default();

    let scope_input = format!(
        "{}|{}|{}",
        normalized_urls.join(","),
        effective_token,
        machine_id
    );
    let digest = Sha256::digest(scope_input.as_bytes());
    Some(hex_encode(&digest))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredStandaloneSpec {
    pub tun_enabled: bool,
    pub proxy_forward_by_system: bool,
    pub tun_mtu: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyApplyOutcome {
    pub active_revision_sha256: String,
    pub mixed_inbound_error: Option<String>,
}

#[async_trait]
pub trait DeviceProxyInstanceDriver: Send + Sync + 'static {
    async fn start_standalone(
        &self,
        spec: &DesiredStandaloneSpec,
        timeout: Duration,
    ) -> Result<(), String>;

    async fn stop_standalone(&self) -> Result<(), String>;

    fn is_standalone_running(&self) -> bool;

    async fn apply_policy(
        &self,
        policy: ProxyPolicyBundle,
        mode_override: Option<RoutingMode>,
        selected_group_targets: &BTreeMap<String, String>,
    ) -> Result<PolicyApplyOutcome, String>;

    async fn apply_policy_with_rulesets(
        &self,
        policy: ProxyPolicyBundle,
        mode_override: Option<RoutingMode>,
        selected_group_targets: &BTreeMap<String, String>,
        _compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    ) -> Result<PolicyApplyOutcome, String> {
        self.apply_policy(policy, mode_override, selected_group_targets)
            .await
    }

    async fn query_runtime(
        &self,
        _include_connections: bool,
    ) -> Option<vela_routing::ProxyRuntimeSnapshot> {
        None
    }

    async fn trigger_probe(
        &self,
        _group_name: Option<&str>,
        _endpoint_id: Option<&str>,
    ) -> Option<Vec<vela_routing::EndpointRuntimeSnapshot>> {
        None
    }
}

#[cfg(feature = "management-rpc")]
pub struct NativeDeviceProxyInstanceDriver {
    manager: Arc<crate::instance::factory::NativeInstanceManager>,
}

#[cfg(feature = "management-rpc")]
impl NativeDeviceProxyInstanceDriver {
    pub fn new(manager: Arc<crate::instance::factory::NativeInstanceManager>) -> Self {
        Self { manager }
    }
}

#[cfg(feature = "management-rpc")]
pub(crate) fn build_standalone_proxy_toml_config(
    spec: &DesiredStandaloneSpec,
) -> crate::common::config::TomlConfig {
    use crate::common::config::{ConfigLoader as _, NetworkIdentity, TomlConfigLoader};

    let cfg = TomlConfigLoader::default();
    cfg.set_id(LOCAL_PROXY_INSTANCE_ID);
    cfg.set_inst_name("vela-local-proxy".to_owned());
    cfg.set_network_identity(NetworkIdentity::new(
        "vela-local-proxy".to_owned(),
        "vela-local-proxy-standalone".to_owned(),
    ));
    cfg.set_dhcp(false);
    cfg.set_dhcpv6(false);
    cfg.set_peers(Vec::new());
    cfg.set_listeners(Vec::new());
    if spec.tun_enabled {
        cfg.set_ipv4(Some("172.19.0.1/30".parse().expect("valid static ipv4")));
        #[cfg(all(target_os = "linux", not(mobile)))]
        {
            // On Linux non-mobile, assign dual-stack TUN addresses and manage traffic takeover
            // via dedicated RTNETLINK policy routing (table 20260 + SO_MARK anti-loop) rather
            // than inserting `0.0.0.0/0` into `RT_TABLE_MAIN`.
            cfg.set_ipv6(Some(
                "fd7e:5645:4c41::1/126".parse().expect("valid static ipv6"),
            ));
            cfg.set_routes(None);
        }
        #[cfg(not(all(target_os = "linux", not(mobile))))]
        {
            cfg.set_routes(Some(vec![
                "0.0.0.0/0".parse().expect("valid default route"),
            ]));
        }
    } else {
        cfg.set_ipv4(None);
        cfg.set_ipv6(None);
        cfg.set_routes(None);
    }
    let mut flags = cfg.get_flags();
    flags.no_tun = !spec.tun_enabled;
    flags.proxy_forward_by_system = spec.proxy_forward_by_system;
    flags.bpf_relay_mode = "auto".to_owned();
    flags.enable_ipv6 = true;
    flags.disable_p2p = true;
    flags.disable_udp_hole_punching = true;
    if let Some(mtu) = spec.tun_mtu {
        flags.mtu = mtu.clamp(1280, 9000);
    }
    cfg.set_flags(flags);
    cfg
}

#[cfg(feature = "management-rpc")]
#[async_trait]
impl DeviceProxyInstanceDriver for NativeDeviceProxyInstanceDriver {
    async fn start_standalone(
        &self,
        spec: &DesiredStandaloneSpec,
        timeout: Duration,
    ) -> Result<(), String> {
        let cfg = build_standalone_proxy_toml_config(spec);
        let ready_rx = proxy_plane::register_device_proxy_readiness_waiter();
        self.manager
            .run_device_proxy_instance_and_wait(
                cfg,
                vela_core::management::ConfigFileControl::STATIC_CONFIG,
                Some(ready_rx),
                timeout,
            )
            .await
            .map(|_| ())
            .map_err(|err| format!("{err:#}"))
    }

    async fn stop_standalone(&self) -> Result<(), String> {
        self.manager
            .stop_device_proxy_instance(LOCAL_PROXY_INSTANCE_ID)
            .await
            .map_err(|err| format!("{err:#}"))
    }

    fn is_standalone_running(&self) -> bool {
        self.manager.instance(LOCAL_PROXY_INSTANCE_ID).is_some()
            && proxy_plane::get_local_proxy_controller(LOCAL_PROXY_INSTANCE_ID).is_some()
    }

    async fn apply_policy(
        &self,
        policy: ProxyPolicyBundle,
        mode_override: Option<RoutingMode>,
        selected_group_targets: &BTreeMap<String, String>,
    ) -> Result<PolicyApplyOutcome, String> {
        let (active_revision_sha256, mixed_res) =
            proxy_plane::apply_policy_to_local_proxy_controller(
                LOCAL_PROXY_INSTANCE_ID,
                policy,
                mode_override,
                selected_group_targets,
            )
            .await?;
        Ok(PolicyApplyOutcome {
            active_revision_sha256,
            mixed_inbound_error: mixed_res.err(),
        })
    }

    async fn apply_policy_with_rulesets(
        &self,
        policy: ProxyPolicyBundle,
        mode_override: Option<RoutingMode>,
        selected_group_targets: &BTreeMap<String, String>,
        compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
    ) -> Result<PolicyApplyOutcome, String> {
        let (active_revision_sha256, mixed_res) =
            proxy_plane::apply_policy_to_local_proxy_controller_with_rulesets(
                LOCAL_PROXY_INSTANCE_ID,
                policy,
                mode_override,
                selected_group_targets,
                Some(compiled_rule_sets),
            )
            .await?;
        Ok(PolicyApplyOutcome {
            active_revision_sha256,
            mixed_inbound_error: mixed_res.err(),
        })
    }

    async fn query_runtime(
        &self,
        include_connections: bool,
    ) -> Option<vela_routing::ProxyRuntimeSnapshot> {
        proxy_plane::query_local_proxy_runtime(LOCAL_PROXY_INSTANCE_ID, include_connections)
    }

    async fn trigger_probe(
        &self,
        group_name: Option<&str>,
        endpoint_id: Option<&str>,
    ) -> Option<Vec<vela_routing::EndpointRuntimeSnapshot>> {
        proxy_plane::trigger_local_proxy_probe(LOCAL_PROXY_INSTANCE_ID, group_name, endpoint_id)
            .await
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedDeviceProxyState {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    controller_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_baseline: Option<LocalProxyBaseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    controller_state: Option<PersistedControllerState>,
    /// Self-managed OSPF-discovered native exits keyed by `network_id -> service_id`.
    #[serde(default)]
    mesh_discovery_cache: BTreeMap<String, BTreeMap<String, CachedMeshExit>>,
    /// Persisted withdrawal tombstones keyed by `service_id -> max withdrawn_generation`.
    #[serde(default)]
    withdrawn_mesh_exits: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedControllerState {
    sync_seq: u64,
    persisted_controller_revision_sha256: String,
    payload: DeviceProxySyncPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CachedMeshExit {
    spec: OutboundEndpointSpec,
    ad_generation: u64,
    first_seen_unix_ms: u64,
    last_seen_unix_ms: u64,
}

struct SubscriptionFetchOutcome {
    subscription_id: String,
    #[cfg(feature = "proxy-compat")]
    result: Result<vela_proxy_compat::SubscriptionParseResult, String>,
    #[cfg(not(feature = "proxy-compat"))]
    error: String,
}

struct SubscriptionApplySummary {
    refreshed_subscriptions: usize,
    warnings: Vec<String>,
    effective_policy: ProxyPolicyBundle,
}

enum ReconcilerCommand {
    StartupRestore(oneshot::Sender<()>),
    SyncFromController(
        SyncDeviceProxyStateRequest,
        oneshot::Sender<SyncDeviceProxyStateResponse>,
    ),
    SaveLocalBaseline(
        SaveLocalProxyBaselineRequest,
        oneshot::Sender<SaveLocalProxyBaselineResponse>,
    ),
    SelectGroupTarget(
        SelectProxyGroupTargetRequest,
        oneshot::Sender<SelectProxyGroupTargetResponse>,
    ),
    GetState(oneshot::Sender<GetDeviceProxySyncStateResponse>),
    ApplySubscriptionRefresh(
        Vec<SubscriptionFetchOutcome>,
        oneshot::Sender<SubscriptionApplySummary>,
    ),
    ReconcileNow(oneshot::Sender<ProxyPolicyBundle>),
    MeshCatalogUpdated(Option<AggregatedMeshTopology>, Option<oneshot::Sender<()>>),
    PurgeMeshNetwork(String, oneshot::Sender<()>),
    DismissCachedExit(String, oneshot::Sender<()>),
    UpdateControllerScope(Option<String>, oneshot::Sender<()>),
    NotifyAndroidVpnApplied {
        effective_revision_sha256: String,
        error: Option<String>,
        ack: oneshot::Sender<()>,
    },
    SuspendMobileRuntime(oneshot::Sender<()>),
    ResumeMobileRuntime(oneshot::Sender<()>),
}

struct DeviceProxyBackgroundTasks {
    reconciler_task: Option<AbortOnDropHandle<()>>,
    mesh_watch_task: Option<AbortOnDropHandle<()>>,
    sub_refresh_task: Option<AbortOnDropHandle<()>>,
}

pub struct DeviceProxyManager {
    cmd_tx: mpsc::Sender<ReconcilerCommand>,
    state_tx: watch::Sender<u64>,
    driver: Arc<dyn DeviceProxyInstanceDriver>,
    ruleset_store: Arc<RuleSetStore>,
    shutdown_cancel: tokio_util::sync::CancellationToken,
    tasks: parking_lot::Mutex<DeviceProxyBackgroundTasks>,
}

impl DeviceProxyManager {
    pub async fn start_with_driver(
        config: DeviceProxyManagerConfig,
        driver: Arc<dyn DeviceProxyInstanceDriver>,
    ) -> anyhow::Result<Arc<Self>> {
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (state_tx, _state_rx) = watch::channel(0u64);
        let notify_global = config.subscribe_global_mesh_bridge;
        let subscribe_bridge = config.subscribe_global_mesh_bridge;
        let ruleset_store = Arc::new(RuleSetStore::new(config.state_dir.clone()));
        let shutdown_cancel = tokio_util::sync::CancellationToken::new();

        let reconciler = DeviceProxyReconciler::new(
            config,
            driver.clone(),
            ruleset_store.clone(),
            state_tx.clone(),
            notify_global,
        );
        let reconciler_cancel = shutdown_cancel.clone();
        let reconciler_task =
            AbortOnDropHandle::new(tokio::spawn(reconciler.run(cmd_rx, reconciler_cancel)));

        let mesh_watch_task = if subscribe_bridge {
            let mut rx = mesh_topology_bridge::subscribe();
            let tx = cmd_tx.clone();
            let cancel = shutdown_cancel.clone();
            Some(AbortOnDropHandle::new(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                            if tx
                                .send(ReconcilerCommand::MeshCatalogUpdated(None, None))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })))
        } else {
            None
        };

        let sub_refresh_task = {
            let tx = cmd_tx.clone();
            let store = ruleset_store.clone();
            let cancel = shutdown_cancel.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                let mut tick = tokio::time::interval(SUBSCRIPTION_REFRESH_TICK_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Skip immediate startup tick; periodic checks begin after first interval.
                tick.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        _ = tick.tick() => {
                            let _ = run_due_subscriptions_on_channel(&tx, &store).await;
                        }
                    }
                }
            }))
        };

        let manager = Arc::new(Self {
            cmd_tx,
            state_tx,
            driver,
            ruleset_store,
            shutdown_cancel,
            tasks: parking_lot::Mutex::new(DeviceProxyBackgroundTasks {
                reconciler_task: Some(reconciler_task),
                mesh_watch_task,
                sub_refresh_task: Some(sub_refresh_task),
            }),
        });
        manager.startup_restore().await?;
        Ok(manager)
    }

    /// Cancel and abort all background reconciler/watcher tasks immediately so shutdown
    /// never races with mesh-instance teardown and re-spawns `LOCAL_PROXY_INSTANCE_ID`.
    pub fn shutdown(&self) {
        self.shutdown_cancel.cancel();
        let mut tasks = self.tasks.lock();
        let _ = tasks.mesh_watch_task.take();
        let _ = tasks.sub_refresh_task.take();
        let _ = tasks.reconciler_task.take();
    }

    #[allow(dead_code)]
    pub(crate) fn ruleset_store(&self) -> Arc<RuleSetStore> {
        self.ruleset_store.clone()
    }

    pub fn subscribe_state_changes(&self) -> watch::Receiver<u64> {
        self.state_tx.subscribe()
    }

    async fn startup_restore(&self) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::StartupRestore(ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped during startup"))
    }

    pub async fn sync_from_controller(
        &self,
        request: SyncDeviceProxyStateRequest,
    ) -> anyhow::Result<SyncDeviceProxyStateResponse> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::SyncFromController(request, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn save_local_baseline(
        &self,
        request: SaveLocalProxyBaselineRequest,
    ) -> anyhow::Result<SaveLocalProxyBaselineResponse> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::SaveLocalBaseline(request, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn select_group_target(
        &self,
        request: SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<SelectProxyGroupTargetResponse> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::SelectGroupTarget(request, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn get_state(&self) -> anyhow::Result<GetDeviceProxySyncStateResponse> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::GetState(ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn snapshot(&self) -> anyhow::Result<DeviceProxyHostSnapshot> {
        let resp = self.get_state().await?;
        let snap: DeviceProxyHostSnapshot = serde_json::from_slice(&resp.snapshot_json)?;
        Ok(snap)
    }

    pub async fn get_host_snapshot(&self) -> anyhow::Result<DeviceProxyHostSnapshot> {
        self.snapshot().await
    }

    pub async fn save_local_baseline_value(
        &self,
        baseline: LocalProxyBaseline,
    ) -> anyhow::Result<SaveLocalProxyBaselineResponse> {
        let baseline_json = serde_json::to_vec(&baseline)?;
        self.save_local_baseline(SaveLocalProxyBaselineRequest { baseline_json })
            .await
    }

    pub async fn query_runtime(
        &self,
        include_connections: bool,
    ) -> anyhow::Result<vela_routing::ProxyRuntimeSnapshot> {
        if let Some(live) = self.driver.query_runtime(include_connections).await {
            return Ok(live);
        }
        let snap = self.snapshot().await?;
        let specs = effective_ruleset_specs(&snap.effective_policy);
        let (compiled_sets, _) = self.ruleset_store.resolve_for_specs(&specs);
        let router = vela_routing::PolicyRouter::new();
        router.apply_bundle_compiled(snap.effective_policy, &compiled_sets);
        Ok(router.runtime_snapshot(false))
    }

    pub async fn trigger_probe(
        &self,
        group_name: Option<String>,
        endpoint_id: Option<String>,
    ) -> anyhow::Result<Vec<vela_routing::EndpointRuntimeSnapshot>> {
        if let Some(endpoints) = self
            .driver
            .trigger_probe(group_name.as_deref(), endpoint_id.as_deref())
            .await
        {
            return Ok(endpoints);
        }
        let snap = self.snapshot().await?;
        let router = Arc::new(vela_routing::PolicyRouter::new());
        router.apply_bundle_compiled(snap.effective_policy, &HashMap::new());
        #[cfg(feature = "proxy-compat")]
        {
            let scheduler = vela_routing::ProbeScheduler::new(
                router,
                Arc::new(vela_proxy_compat::CompatEndpointProber),
            );
            Ok(scheduler
                .probe_now(group_name.as_deref(), endpoint_id.as_deref())
                .await)
        }
        #[cfg(not(feature = "proxy-compat"))]
        {
            let _ = (group_name, endpoint_id);
            Ok(router.runtime_snapshot(false).endpoints)
        }
    }

    #[allow(dead_code)]
    pub(crate) async fn reconcile_now(&self) -> anyhow::Result<ProxyPolicyBundle> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::ReconcileNow(ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    #[allow(dead_code)]
    pub(crate) async fn run_due_subscription_refreshes_once(&self) -> usize {
        run_due_subscriptions_on_channel(&self.cmd_tx, &self.ruleset_store).await
    }

    pub async fn refresh_local_sources(
        &self,
        tag: Option<String>,
        subscription_id: Option<String>,
    ) -> Result<LocalRefreshResult, String> {
        let snap = self
            .snapshot()
            .await
            .map_err(|err| format!("failed to load local proxy state: {err}"))?;

        let filter_tag = tag.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let filter_sub_id = subscription_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let targeted = filter_tag.is_some() || filter_sub_id.is_some();

        let mut warnings = Vec::new();
        let mut refreshed_subscriptions = 0usize;
        let mut refreshed_rulesets = 0usize;

        let base_policy = snap
            .local_baseline
            .as_ref()
            .map(|b| b.policy.clone())
            .unwrap_or_else(|| snap.effective_policy.clone());

        let mut current_policy = snap.effective_policy.clone();

        // 1. Refresh matching or all enabled local remote subscriptions.
        if !targeted || filter_sub_id.is_some() {
            let mut matched_sub = false;
            let mut to_fetch = Vec::new();
            for sub in &base_policy.subscriptions {
                if let Some(target_id) = filter_sub_id {
                    if sub.id.trim() != target_id {
                        continue;
                    }
                    matched_sub = true;
                    if sub.url.trim().is_empty() {
                        return Err(format!("subscription '{target_id}' has no remote url"));
                    }
                    to_fetch.push(sub.clone());
                } else if sub.enabled && !sub.url.trim().is_empty() {
                    to_fetch.push(sub.clone());
                }
            }
            if let Some(target_id) = filter_sub_id {
                if !matched_sub {
                    return Err(format!(
                        "subscription '{target_id}' not found in local policy"
                    ));
                }
            }

            if !to_fetch.is_empty() {
                let mut outcomes = Vec::with_capacity(to_fetch.len());
                for sub in &to_fetch {
                    outcomes.push(fetch_and_parse_subscription(&self.ruleset_store, sub).await);
                }
                let (ack_tx, ack_rx) = oneshot::channel();
                self.cmd_tx
                    .send(ReconcilerCommand::ApplySubscriptionRefresh(
                        outcomes, ack_tx,
                    ))
                    .await
                    .map_err(|_| "device proxy reconciler stopped".to_owned())?;
                let summary = ack_rx
                    .await
                    .map_err(|_| "device proxy reconciler dropped response".to_owned())?;
                refreshed_subscriptions = summary.refreshed_subscriptions;
                warnings.extend(summary.warnings);
                current_policy = summary.effective_policy;
            }
        }

        // 2. Refresh matching or all enabled local remote rule-sets into RuleSetStore.
        if !targeted || filter_tag.is_some() {
            let mut matched_ruleset = false;
            for spec in &current_policy.rule_sets {
                if let Some(target_tag) = filter_tag {
                    if spec.tag.trim() != target_tag {
                        continue;
                    }
                    matched_ruleset = true;
                } else if !spec.enabled
                    || spec.url.as_deref().map(str::trim).is_none_or(str::is_empty)
                {
                    continue;
                }
                match self.ruleset_store.refresh_single_spec(spec).await {
                    Ok(_) => {
                        refreshed_rulesets += 1;
                    }
                    Err(err) => {
                        warnings.push(format!("rule-set '{}' refresh failed: {err}", spec.tag));
                    }
                }
            }
            if let Some(target_tag) = filter_tag {
                if !matched_ruleset {
                    return Err(format!("rule-set '{target_tag}' not found in local policy"));
                }
            }
        }

        // 3. Reconcile runtime (ProxyPlane + DnsRouter + eBPF dataplane) immediately.
        let policy = self
            .reconcile_now()
            .await
            .map_err(|err| format!("failed to reconcile proxy runtime: {err}"))?;

        Ok(LocalRefreshResult {
            refreshed_rulesets,
            refreshed_subscriptions,
            warnings,
            policy,
        })
    }

    pub async fn test_local_rule(
        &self,
        req: LocalRuleTestReq,
    ) -> Result<LocalRuleTestResp, String> {
        let proto = match req
            .proto
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("tcp") => 6u8,
            Some("udp") => 17u8,
            Some("icmp") => 1u8,
            Some("icmpv6") => 58u8,
            Some(other) => {
                return Err(format!(
                    "unsupported proto '{other}': expected tcp, udp, icmp, or icmpv6"
                ));
            }
        };

        let dst_ip = match req
            .dst_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                raw.parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid dst_ip: '{raw}'"))?,
            ),
            None => None,
        };

        let src_ip = match req
            .src_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                raw.parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid src_ip: '{raw}'"))?,
            ),
            None => None,
        };

        let domain = req
            .domain
            .as_deref()
            .map(|raw| raw.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let inbound = req
            .inbound
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let process_name = req
            .process_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let snap = self
            .snapshot()
            .await
            .map_err(|err| format!("failed to load local proxy snapshot: {err}"))?;

        let mut sim_policy = req.policy.unwrap_or_else(|| snap.effective_policy.clone());
        sim_policy.enabled = true;

        let existing_ids: HashSet<String> = sim_policy
            .endpoints
            .iter()
            .map(|ep| ep.id.clone())
            .collect();
        for exit in snap.visible_native_endpoints {
            if !existing_ids.contains(&exit.id) {
                sim_policy.endpoints.push(exit);
            }
        }

        let bridge = mesh_topology_bridge::snapshot();
        let bypass_ctx = vela_routing::BuiltinBypassContext {
            mesh_cidrs: bridge.mesh_cidrs.clone(),
            underlay_ips: bridge.underlay_ips.clone(),
            underlay_domains: bridge.underlay_domains.clone(),
            magic_dns_zones: bridge.magic_dns_zones.clone(),
            ..Default::default()
        };

        let specs = ruleset_store::effective_routing_ruleset_specs(&sim_policy);
        let (loaded_sets, used_cached_rulesets, missing_rulesets) =
            self.ruleset_store.load_ruleset_data_for_policy(&specs);

        let router = vela_routing::PolicyRouter::new();
        router.update_bypass_context(bypass_ctx);
        router.apply_bundle(sim_policy, &loaded_sets);

        let meta = vela_routing::ConnectionMeta {
            proto,
            src_ip,
            dst_ip,
            dst_port: req.dst_port.unwrap_or(443),
            domain,
            inbound,
            process_name,
            ..Default::default()
        };

        let (policy_decision, eval_opts) = router.route_with_options(&meta, None);
        let (decision, matched_rule, group_chain, outbound_id, outbound_name, outbound_kind) =
            match policy_decision {
                vela_routing::PolicyDecision::Direct { matched_rule } => (
                    "direct".to_owned(),
                    matched_rule,
                    Vec::new(),
                    None,
                    None,
                    None,
                ),
                vela_routing::PolicyDecision::Reject { matched_rule } => (
                    "reject".to_owned(),
                    matched_rule,
                    Vec::new(),
                    None,
                    None,
                    None,
                ),
                vela_routing::PolicyDecision::Mesh { matched_rule } => (
                    "mesh".to_owned(),
                    matched_rule,
                    Vec::new(),
                    None,
                    None,
                    None,
                ),
                vela_routing::PolicyDecision::Endpoint {
                    endpoint,
                    group_chain,
                    matched_rule,
                } => (
                    "endpoint".to_owned(),
                    matched_rule,
                    group_chain,
                    Some(endpoint.id),
                    Some(endpoint.name),
                    Some(endpoint.kind.as_str().to_owned()),
                ),
            };

        Ok(LocalRuleTestResp {
            decision,
            matched_rule,
            group_chain,
            outbound_id,
            outbound_name,
            outbound_kind,
            sniff_requested: eval_opts.sniff_requested,
            resolve_requested: eval_opts.resolve_requested,
            used_cached_rulesets,
            missing_rulesets,
        })
    }

    pub async fn purge_mesh_network(&self, network_id: String) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::PurgeMeshNetwork(network_id, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn dismiss_cached_exit(&self, service_id: String) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::DismissCachedExit(service_id, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn update_controller_scope(&self, scope: Option<String>) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::UpdateControllerScope(scope, ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn notify_android_vpn_applied(
        &self,
        effective_revision_sha256: String,
        error: Option<String>,
    ) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::NotifyAndroidVpnApplied {
                effective_revision_sha256,
                error,
                ack: ack_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn suspend_mobile_runtime(&self) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::SuspendMobileRuntime(ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    pub async fn resume_mobile_runtime(&self) -> anyhow::Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::ResumeMobileRuntime(ack_tx))
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler stopped"))?;
        ack_rx
            .await
            .map_err(|_| anyhow::anyhow!("device proxy reconciler dropped response"))
    }

    #[cfg(test)]
    async fn inject_mesh_snapshot(&self, snapshot: AggregatedMeshTopology) {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ReconcilerCommand::MeshCatalogUpdated(
                Some(snapshot),
                Some(ack_tx),
            ))
            .await
            .unwrap();
        ack_rx.await.unwrap();
    }
}

#[cfg(feature = "web-client")]
#[async_trait]
impl vela_core::management::DeviceProxyManagerHook for DeviceProxyManager {
    async fn sync_device_proxy_state(
        &self,
        request: SyncDeviceProxyStateRequest,
    ) -> anyhow::Result<SyncDeviceProxyStateResponse> {
        self.sync_from_controller(request).await
    }

    async fn get_device_proxy_sync_state(
        &self,
        _request: GetDeviceProxySyncStateRequest,
    ) -> anyhow::Result<GetDeviceProxySyncStateResponse> {
        self.get_state().await
    }

    async fn save_local_proxy_baseline(
        &self,
        request: SaveLocalProxyBaselineRequest,
    ) -> anyhow::Result<SaveLocalProxyBaselineResponse> {
        self.save_local_baseline(request).await
    }

    async fn select_proxy_group_target(
        &self,
        request: SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<SelectProxyGroupTargetResponse> {
        self.select_group_target(request).await
    }
}

#[cfg(feature = "management-rpc")]
pub async fn init_global_device_proxy_manager(
    instances: Arc<crate::instance::factory::NativeInstanceManager>,
    config: DeviceProxyManagerConfig,
) -> anyhow::Result<Arc<DeviceProxyManager>> {
    proxy_plane::set_proxy_host_identity(Some(config.state_dir.clone()), None);
    proxy_plane::install_exit_enforcement_provider();
    let driver = Arc::new(NativeDeviceProxyInstanceDriver::new(instances));
    init_global_device_proxy_manager_with_driver(config, driver).await
}

pub async fn init_global_device_proxy_manager_with_driver(
    config: DeviceProxyManagerConfig,
    driver: Arc<dyn DeviceProxyInstanceDriver>,
) -> anyhow::Result<Arc<DeviceProxyManager>> {
    proxy_plane::set_proxy_host_identity(Some(config.state_dir.clone()), None);
    proxy_plane::install_exit_enforcement_provider();
    let manager = DeviceProxyManager::start_with_driver(config, driver).await?;
    *GLOBAL_DEVICE_PROXY_MANAGER.write() = Some(manager.clone());
    #[cfg(feature = "web-client")]
    vela_core::management::register_device_proxy_manager(manager.clone());
    Ok(manager)
}

pub fn global_device_proxy_manager() -> Option<Arc<DeviceProxyManager>> {
    GLOBAL_DEVICE_PROXY_MANAGER.read().clone()
}

pub fn shutdown_global_device_proxy_manager() {
    if let Some(manager) = GLOBAL_DEVICE_PROXY_MANAGER.write().take() {
        manager.shutdown();
    }
}

pub fn subscribe_device_proxy_state_changes() -> watch::Receiver<u64> {
    GLOBAL_DEVICE_PROXY_STATE_TX.subscribe()
}

pub async fn purge_mesh_network_proxy_cache(network_id: String) -> anyhow::Result<()> {
    if let Some(manager) = global_device_proxy_manager() {
        manager.purge_mesh_network(network_id).await?;
    }
    Ok(())
}

pub async fn notify_android_vpn_proxy_applied(
    effective_revision_sha256: String,
    error: Option<String>,
) -> anyhow::Result<()> {
    let manager = global_device_proxy_manager()
        .ok_or_else(|| anyhow::anyhow!("device proxy manager is not initialized"))?;
    manager
        .notify_android_vpn_applied(effective_revision_sha256, error)
        .await
}

pub async fn update_global_device_proxy_controller_scope(
    scope: Option<String>,
) -> anyhow::Result<()> {
    if let Some(manager) = global_device_proxy_manager() {
        manager.update_controller_scope(scope).await?;
    }
    Ok(())
}

pub async fn suspend_global_device_proxy_mobile_runtime() -> anyhow::Result<()> {
    if let Some(manager) = global_device_proxy_manager() {
        manager.suspend_mobile_runtime().await?;
    }
    Ok(())
}

pub async fn resume_global_device_proxy_mobile_runtime() -> anyhow::Result<()> {
    if let Some(manager) = global_device_proxy_manager() {
        manager.resume_mobile_runtime().await?;
    }
    Ok(())
}

struct EffectiveComputation {
    visible_native_endpoints: Vec<OutboundEndpointSpec>,
    effective_policy: ProxyPolicyBundle,
    active_mode_override: Option<RoutingMode>,
    active_selected_targets: BTreeMap<String, String>,
    mobile_hints: MobileProxyHints,
    desired_effective_revision_sha256: String,
}

struct DeviceProxyReconciler {
    config: DeviceProxyManagerConfig,
    driver: Arc<dyn DeviceProxyInstanceDriver>,
    ruleset_store: Arc<RuleSetStore>,
    compiled_rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
    missing_ruleset_tags: Vec<String>,
    state_tx: watch::Sender<u64>,
    notify_global: bool,
    state_generation: u64,
    persisted: PersistedDeviceProxyState,
    has_running_mesh_instance: bool,
    visible_native_endpoints: Vec<OutboundEndpointSpec>,
    effective_policy: ProxyPolicyBundle,
    active_mode_override: Option<RoutingMode>,
    active_selected_targets: BTreeMap<String, String>,
    mobile_hints: MobileProxyHints,
    desired_effective_revision_sha256: String,
    applied_effective_revision_sha256: String,
    apply_state: DeviceProxyApplyState,
    last_apply_error: Option<String>,
    running_spec: Option<DesiredStandaloneSpec>,
    last_applied_policy: Option<(
        ProxyPolicyBundle,
        Option<RoutingMode>,
        BTreeMap<String, String>,
    )>,
    last_applied_mobile_hints: Option<MobileProxyHints>,
    mobile_runtime_paused: bool,
}

impl DeviceProxyReconciler {
    fn new(
        config: DeviceProxyManagerConfig,
        driver: Arc<dyn DeviceProxyInstanceDriver>,
        ruleset_store: Arc<RuleSetStore>,
        state_tx: watch::Sender<u64>,
        notify_global: bool,
    ) -> Self {
        let initial_paused = config.initial_paused;
        Self {
            config,
            driver,
            ruleset_store,
            compiled_rule_sets: HashMap::new(),
            missing_ruleset_tags: Vec::new(),
            state_tx,
            notify_global,
            state_generation: 0,
            persisted: PersistedDeviceProxyState {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                ..Default::default()
            },
            has_running_mesh_instance: false,
            visible_native_endpoints: Vec::new(),
            effective_policy: ProxyPolicyBundle::default(),
            active_mode_override: None,
            active_selected_targets: BTreeMap::new(),
            mobile_hints: MobileProxyHints::default(),
            desired_effective_revision_sha256: String::new(),
            applied_effective_revision_sha256: String::new(),
            apply_state: DeviceProxyApplyState::Pending,
            last_apply_error: None,
            running_spec: None,
            last_applied_policy: None,
            last_applied_mobile_hints: None,
            mobile_runtime_paused: initial_paused,
        }
    }

    async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<ReconcilerCommand>,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        loop {
            let cmd = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                cmd = cmd_rx.recv() => match cmd {
                    Some(cmd) => cmd,
                    None => break,
                },
            };
            match cmd {
                ReconcilerCommand::StartupRestore(ack) => {
                    self.handle_startup_restore().await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::SyncFromController(req, ack) => {
                    let resp = self.handle_sync_from_controller(req).await;
                    let _ = ack.send(resp);
                }
                ReconcilerCommand::SaveLocalBaseline(req, ack) => {
                    let resp = self.handle_save_local_baseline(req).await;
                    let _ = ack.send(resp);
                }
                ReconcilerCommand::SelectGroupTarget(req, ack) => {
                    let resp = self.handle_select_group_target(req).await;
                    let _ = ack.send(resp);
                }
                ReconcilerCommand::GetState(ack) => {
                    let resp = self.build_get_state_response();
                    let _ = ack.send(resp);
                }
                ReconcilerCommand::ApplySubscriptionRefresh(outcomes, ack) => {
                    let summary = self.handle_apply_subscription_refresh(outcomes).await;
                    let _ = ack.send(summary);
                }
                ReconcilerCommand::ReconcileNow(ack) => {
                    self.reconcile_runtime().await;
                    let _ = ack.send(self.effective_policy.clone());
                }
                ReconcilerCommand::MeshCatalogUpdated(explicit_snap, ack) => {
                    let snap = explicit_snap
                        .unwrap_or_else(|| (*mesh_topology_bridge::snapshot()).clone());
                    self.handle_mesh_catalog_updated(&snap).await;
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                }
                ReconcilerCommand::PurgeMeshNetwork(network_id, ack) => {
                    self.handle_purge_mesh_network(&network_id).await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::DismissCachedExit(service_id, ack) => {
                    self.handle_dismiss_cached_exit(&service_id).await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::UpdateControllerScope(scope, ack) => {
                    self.handle_update_controller_scope(scope).await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::NotifyAndroidVpnApplied {
                    effective_revision_sha256,
                    error,
                    ack,
                } => {
                    self.handle_notify_android_vpn_applied(effective_revision_sha256, error)
                        .await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::SuspendMobileRuntime(ack) => {
                    self.handle_suspend_mobile_runtime().await;
                    let _ = ack.send(());
                }
                ReconcilerCommand::ResumeMobileRuntime(ack) => {
                    self.handle_resume_mobile_runtime().await;
                    let _ = ack.send(());
                }
            }
        }
    }

    fn state_file_path(&self) -> PathBuf {
        self.config.state_dir.join(STATE_FILE_NAME)
    }

    fn persist_state(&self) {
        let path = self.state_file_path();
        if let Err(err) = write_json_atomically(&path, &self.persisted) {
            tracing::warn!(path = %path.display(), ?err, "failed to persist device_proxy_state.json");
        }
    }

    fn bump_generation_and_notify(&mut self) {
        self.state_generation = self.state_generation.saturating_add(1);
        let _ = self.state_tx.send(self.state_generation);
        if self.notify_global {
            GLOBAL_DEVICE_PROXY_STATE_TX.send_modify(|g| {
                *g = g.wrapping_add(1);
            });
        }
    }

    fn current_sync_seq(&self) -> u64 {
        self.persisted
            .controller_state
            .as_ref()
            .map(|c| c.sync_seq)
            .unwrap_or(0)
    }

    fn current_controller_rev(&self) -> String {
        self.persisted
            .controller_state
            .as_ref()
            .map(|c| c.persisted_controller_revision_sha256.clone())
            .unwrap_or_default()
    }

    async fn handle_startup_restore(&mut self) {
        let path = self.state_file_path();
        let mut dirty = false;

        match std::fs::read(&path) {
            Ok(raw) => match serde_json::from_slice::<PersistedDeviceProxyState>(&raw) {
                Ok(loaded) => {
                    self.persisted = loaded;
                    self.persisted.schema_version = DEVICE_PROXY_SYNC_SCHEMA_VERSION;
                }
                Err(err) => {
                    tracing::warn!(path = %path.display(), ?err, "ignoring corrupt device_proxy_state.json");
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), ?err, "failed to read device_proxy_state.json");
            }
        }

        // Scope binding: changing controller URL, switching account/token, or unbinding clears
        // controller_state while preserving local_baseline and self-managed OSPF discovery cache.
        if self.persisted.controller_scope != self.config.controller_scope {
            if self.persisted.controller_state.is_some() {
                tracing::info!(
                    "controller scope changed; clearing persisted controller proxy state while preserving local baseline and mesh discovery cache"
                );
                self.persisted.controller_state = None;
            }
            self.persisted.controller_scope = self.config.controller_scope.clone();
            dirty = true;
        }

        // Load VELA_PROXY_POLICY_FILE at most once into local_baseline if no newer GUI baseline exists.
        if let Some(policy_path) = self.resolve_policy_file_path() {
            let has_gui_baseline = self
                .persisted
                .local_baseline
                .as_ref()
                .is_some_and(|b| b.source.eq_ignore_ascii_case("gui"));
            if !has_gui_baseline {
                match std::fs::read(&policy_path) {
                    Ok(raw) => match serde_json::from_slice::<ProxyPolicyBundle>(&raw) {
                        Ok(bundle) => {
                            self.persisted.local_baseline = Some(LocalProxyBaseline {
                                policy: bundle,
                                selected_group_targets: BTreeMap::new(),
                                mode_override: None,
                                source: "policy_file".to_owned(),
                                updated_unix_ms: unix_now_ms(),
                            });
                            dirty = true;
                            tracing::info!(
                                path = %policy_path.display(),
                                "loaded initial local proxy baseline from VELA_PROXY_POLICY_FILE"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                path = %policy_path.display(),
                                ?err,
                                "failed to parse VELA_PROXY_POLICY_FILE"
                            );
                        }
                    },
                    Err(err) => {
                        tracing::warn!(
                            path = %policy_path.display(),
                            ?err,
                            "failed to read VELA_PROXY_POLICY_FILE"
                        );
                    }
                }
            }
        }

        // Seed clean default BypassCn local baseline if none exists yet (disabled by default).
        if self.persisted.local_baseline.is_none() {
            self.persisted.local_baseline = Some(LocalProxyBaseline {
                policy: default_local_proxy_policy(),
                selected_group_targets: BTreeMap::new(),
                mode_override: None,
                source: "default".to_owned(),
                updated_unix_ms: 0,
            });
        }

        if self.apply_controller_authority_to_cache() {
            dirty = true;
        }

        if self.config.subscribe_global_mesh_bridge {
            let snap = (*mesh_topology_bridge::snapshot()).clone();
            if self.ingest_mesh_snapshot(&snap) {
                dirty = true;
            }
        }

        if dirty {
            self.persist_state();
        }
        self.reconcile_runtime().await;
    }

    fn resolve_policy_file_path(&self) -> Option<PathBuf> {
        if let Some(path) = self.config.policy_file_override.as_ref() {
            if !path.as_os_str().is_empty() {
                return Some(path.clone());
            }
        }
        if self.config.ignore_env_policy_file {
            return None;
        }
        let raw = std::env::var("VELA_PROXY_POLICY_FILE").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    }

    async fn handle_update_controller_scope(&mut self, scope: Option<String>) {
        self.config.controller_scope = scope.clone();
        if self.persisted.controller_scope != scope {
            self.persisted.controller_scope = scope;
            self.persisted.controller_state = None;
            self.persist_state();
            self.reconcile_runtime().await;
        }
    }

    async fn handle_sync_from_controller(
        &mut self,
        req: SyncDeviceProxyStateRequest,
    ) -> SyncDeviceProxyStateResponse {
        if req.schema_version != DEVICE_PROXY_SYNC_SCHEMA_VERSION {
            return self.sync_response(
                false,
                false,
                Some(format!(
                    "unsupported device proxy sync schema_version {} (expected {})",
                    req.schema_version, DEVICE_PROXY_SYNC_SCHEMA_VERSION
                )),
            );
        }

        let has_cur_state = self.persisted.controller_state.is_some();
        let cur_seq = self
            .persisted
            .controller_state
            .as_ref()
            .map(|s| s.sync_seq)
            .unwrap_or(0);
        let cur_rev = self
            .persisted
            .controller_state
            .as_ref()
            .map(|s| s.persisted_controller_revision_sha256.clone())
            .unwrap_or_default();

        if req.check_only {
            if has_cur_state && req.sync_seq < cur_seq {
                return self.sync_response(
                    false,
                    false,
                    Some(format!(
                        "stale sync_seq {} < current {}",
                        req.sync_seq, cur_seq
                    )),
                );
            }
            self.refresh_ruleset_resolution();
            let matches = has_cur_state
                && cur_seq == req.sync_seq
                && !req.controller_revision_sha256.is_empty()
                && cur_rev == req.controller_revision_sha256;
            return self.sync_response(matches, !matches, self.last_apply_error.clone());
        }

        if has_cur_state {
            if req.sync_seq < cur_seq {
                return self.sync_response(
                    false,
                    false,
                    Some(format!(
                        "rejected out-of-order sync_seq {} < current {}",
                        req.sync_seq, cur_seq
                    )),
                );
            }
            if req.sync_seq == cur_seq {
                if !req.controller_revision_sha256.is_empty()
                    && req.controller_revision_sha256 == cur_rev
                {
                    let has_blobs = req.rule_sets.iter().any(|b| !b.payload.is_empty());
                    if has_blobs {
                        let ingest_errs = self.ruleset_store.ingest_blobs(&req.rule_sets);
                        if !ingest_errs.is_empty() {
                            tracing::warn!(
                                errors = ?ingest_errs,
                                "some controller-pushed rule-set blobs failed validation"
                            );
                        }
                        self.reconcile_runtime().await;
                    } else {
                        self.refresh_ruleset_resolution();
                    }
                    return self.sync_response(true, false, self.last_apply_error.clone());
                }
                return self.sync_response(
                    false,
                    false,
                    Some(format!(
                        "conflicting controller_revision_sha256 at sync_seq {}",
                        req.sync_seq
                    )),
                );
            }
        }

        let mut payload: DeviceProxySyncPayload = match serde_json::from_slice(&req.payload_json) {
            Ok(p) => p,
            Err(err) => {
                return self.sync_response(
                    false,
                    false,
                    Some(format!("invalid DeviceProxySyncPayload JSON: {err}")),
                );
            }
        };
        if payload.schema_version != 0 && payload.schema_version != DEVICE_PROXY_SYNC_SCHEMA_VERSION
        {
            return self.sync_response(
                false,
                false,
                Some(format!(
                    "mismatched payload schema_version {}",
                    payload.schema_version
                )),
            );
        }
        payload.schema_version = DEVICE_PROXY_SYNC_SCHEMA_VERSION;
        if payload.sync_seq != 0 && payload.sync_seq != req.sync_seq {
            return self.sync_response(
                false,
                false,
                Some(format!(
                    "mismatched payload sync_seq {} != request sync_seq {}",
                    payload.sync_seq, req.sync_seq
                )),
            );
        }
        payload.sync_seq = req.sync_seq;

        let computed_rev = payload.compute_controller_revision_sha256();
        let persisted_rev = if !req.controller_revision_sha256.is_empty() {
            if !payload.controller_revision_sha256.is_empty()
                && payload.controller_revision_sha256 != req.controller_revision_sha256
            {
                return self.sync_response(
                    false,
                    false,
                    Some("request and payload controller_revision_sha256 mismatch".to_owned()),
                );
            }
            req.controller_revision_sha256.clone()
        } else if !payload.controller_revision_sha256.is_empty() {
            payload.controller_revision_sha256.clone()
        } else {
            computed_rev
        };
        payload.controller_revision_sha256 = persisted_rev.clone();

        // Strict node autonomy: controller sync ONLY supplies authorized managed_native_endpoints,
        // authoritative_network_ids, revoked_endpoint_ids, and rule-set blobs — NEVER remote policy override.
        payload.remote_override_enabled = false;
        payload.remote_policy = None;

        if req.rule_sets.iter().any(|b| !b.payload.is_empty()) {
            let ingest_errs = self.ruleset_store.ingest_blobs(&req.rule_sets);
            if !ingest_errs.is_empty() {
                tracing::warn!(
                    errors = ?ingest_errs,
                    "some controller-pushed rule-set blobs failed validation"
                );
            }
        }

        self.persisted.controller_state = Some(PersistedControllerState {
            sync_seq: req.sync_seq,
            persisted_controller_revision_sha256: persisted_rev,
            payload,
        });
        self.apply_controller_authority_to_cache();
        self.persist_state();
        self.reconcile_runtime().await;

        self.sync_response(true, false, self.last_apply_error.clone())
    }

    fn refresh_ruleset_resolution(&mut self) {
        let specs = effective_ruleset_specs(&self.effective_policy);
        let (compiled, missing) = self.ruleset_store.resolve_for_specs(&specs);
        self.compiled_rule_sets = compiled;
        self.missing_ruleset_tags = missing;
    }

    fn sync_response(
        &self,
        accepted: bool,
        need_full_payload: bool,
        last_apply_error: Option<String>,
    ) -> SyncDeviceProxyStateResponse {
        SyncDeviceProxyStateResponse {
            accepted,
            need_full_payload,
            accepted_sync_seq: self.current_sync_seq(),
            persisted_controller_revision_sha256: self.current_controller_rev(),
            desired_effective_revision_sha256: self.desired_effective_revision_sha256.clone(),
            applied_effective_revision_sha256: self.applied_effective_revision_sha256.clone(),
            apply_state: self.apply_state.as_str().to_owned(),
            last_apply_error,
            missing_ruleset_tags: self.missing_ruleset_tags.clone(),
        }
    }

    async fn handle_save_local_baseline(
        &mut self,
        req: SaveLocalProxyBaselineRequest,
    ) -> SaveLocalProxyBaselineResponse {
        let mut baseline: LocalProxyBaseline = match serde_json::from_slice(&req.baseline_json) {
            Ok(b) => b,
            Err(err) => {
                return SaveLocalProxyBaselineResponse {
                    ok: false,
                    desired_effective_revision_sha256: self
                        .desired_effective_revision_sha256
                        .clone(),
                    applied_effective_revision_sha256: self
                        .applied_effective_revision_sha256
                        .clone(),
                    apply_state: self.apply_state.as_str().to_owned(),
                    last_apply_error: Some(format!("invalid LocalProxyBaseline JSON: {err}")),
                };
            }
        };
        if baseline.source.trim().is_empty() {
            baseline.source = "gui".to_owned();
        }
        if baseline.updated_unix_ms == 0 {
            baseline.updated_unix_ms = unix_now_ms();
        }
        self.persisted.local_baseline = Some(baseline);
        self.persist_state();
        self.reconcile_runtime().await;

        SaveLocalProxyBaselineResponse {
            ok: !matches!(self.apply_state, DeviceProxyApplyState::Failed),
            desired_effective_revision_sha256: self.desired_effective_revision_sha256.clone(),
            applied_effective_revision_sha256: self.applied_effective_revision_sha256.clone(),
            apply_state: self.apply_state.as_str().to_owned(),
            last_apply_error: self.last_apply_error.clone(),
        }
    }

    async fn handle_select_group_target(
        &mut self,
        req: SelectProxyGroupTargetRequest,
    ) -> SelectProxyGroupTargetResponse {
        enum ModeUpdate {
            Enable,
            Disable,
            ResetOverride,
            SetOverride(RoutingMode),
        }

        // Validate BOTH `mode_override` and `(group_name, target_id)` BEFORE mutating
        // `self.persisted.local_baseline` so rejected calls never leave dirty in-memory state.
        let parsed_mode = if let Some(mode_str) = req.mode_override.as_deref() {
            let trimmed = mode_str.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "enable" | "enabled" | "on" => Some(ModeUpdate::Enable),
                "disable" | "disabled" | "off" => Some(ModeUpdate::Disable),
                "default" | "reset" => Some(ModeUpdate::ResetOverride),
                _ => {
                    let Some(parsed) = RoutingMode::parse(&trimmed) else {
                        return SelectProxyGroupTargetResponse {
                            ok: false,
                            active_target: String::new(),
                            error_msg: Some(format!("unsupported routing mode '{mode_str}'")),
                        };
                    };
                    Some(ModeUpdate::SetOverride(parsed))
                }
            }
        } else {
            None
        };

        let mut active_target = String::new();
        if !req.group_name.is_empty() {
            let computed = self.compute_effective();
            let Some(group) = computed
                .effective_policy
                .groups
                .iter()
                .find(|g| g.name == req.group_name)
            else {
                return SelectProxyGroupTargetResponse {
                    ok: false,
                    active_target: String::new(),
                    error_msg: Some(format!("unknown policy group: {}", req.group_name)),
                };
            };
            let known_group_names: HashSet<&str> = computed
                .effective_policy
                .groups
                .iter()
                .map(|g| g.name.as_str())
                .collect();
            let known_endpoint_ids: HashSet<&str> = computed
                .effective_policy
                .endpoints
                .iter()
                .map(|e| e.id.as_str())
                .collect();
            let valid_target = req.target_id == "DIRECT"
                || req.target_id == "REJECT"
                || group.candidates.iter().any(|c| c == &req.target_id)
                || known_group_names.contains(req.target_id.as_str())
                || (group.filter.is_some() && known_endpoint_ids.contains(req.target_id.as_str()));
            if !valid_target {
                return SelectProxyGroupTargetResponse {
                    ok: false,
                    active_target: String::new(),
                    error_msg: Some(format!(
                        "target '{}' is not a member of policy group '{}'",
                        req.target_id, req.group_name
                    )),
                };
            }
            active_target = req.target_id.clone();
        }

        if parsed_mode.is_some() || !req.group_name.is_empty() {
            let baseline =
                self.persisted
                    .local_baseline
                    .get_or_insert_with(|| LocalProxyBaseline {
                        policy: default_local_proxy_policy(),
                        selected_group_targets: BTreeMap::new(),
                        mode_override: None,
                        source: "gui".to_owned(),
                        updated_unix_ms: unix_now_ms(),
                    });
            if let Some(mode_update) = parsed_mode {
                match mode_update {
                    ModeUpdate::Enable => baseline.policy.enabled = true,
                    ModeUpdate::Disable => baseline.policy.enabled = false,
                    ModeUpdate::ResetOverride => baseline.mode_override = None,
                    ModeUpdate::SetOverride(parsed) => baseline.mode_override = Some(parsed),
                }
            }
            if !req.group_name.is_empty() {
                baseline
                    .selected_group_targets
                    .insert(req.group_name.clone(), req.target_id.clone());
            }
            baseline.updated_unix_ms = unix_now_ms();
        }

        self.persist_state();
        self.reconcile_runtime().await;
        SelectProxyGroupTargetResponse {
            ok: !matches!(self.apply_state, DeviceProxyApplyState::Failed),
            active_target,
            error_msg: self.last_apply_error.clone(),
        }
    }

    async fn handle_apply_subscription_refresh(
        &mut self,
        outcomes: Vec<SubscriptionFetchOutcome>,
    ) -> SubscriptionApplySummary {
        #[cfg(feature = "proxy-compat")]
        let native_exit_ids: Vec<String> = self
            .compute_visible_native_endpoints()
            .into_iter()
            .filter(|ep| ep.enabled)
            .map(|ep| ep.id)
            .collect();

        let baseline = self
            .persisted
            .local_baseline
            .get_or_insert_with(|| LocalProxyBaseline {
                policy: default_local_proxy_policy(),
                selected_group_targets: BTreeMap::new(),
                mode_override: None,
                source: "gui".to_owned(),
                updated_unix_ms: unix_now_ms(),
            });

        #[cfg_attr(not(feature = "proxy-compat"), allow(unused_mut))]
        let mut refreshed_subscriptions = 0usize;
        let mut warnings = Vec::new();
        let mut mutated = false;

        for outcome in outcomes {
            let Some(idx) = baseline
                .policy
                .subscriptions
                .iter()
                .position(|s| s.id == outcome.subscription_id)
            else {
                continue;
            };
            let sub_snapshot = baseline.policy.subscriptions[idx].clone();
            #[cfg(feature = "proxy-compat")]
            match outcome.result {
                Ok(parsed) => {
                    vela_proxy_compat::apply_subscription_to_bundle(
                        &mut baseline.policy,
                        &sub_snapshot,
                        &parsed,
                        &native_exit_ids,
                    );
                    if let Some(sub) = baseline.policy.subscriptions.get_mut(idx) {
                        sub.last_updated_unix_ms = Some(unix_now_ms());
                        sub.last_error = None;
                    }
                    warnings.extend(parsed.warnings);
                    refreshed_subscriptions += 1;
                    mutated = true;
                }
                Err(err) => {
                    if let Some(sub) = baseline.policy.subscriptions.get_mut(idx) {
                        sub.last_error = Some(err.clone());
                    }
                    warnings.push(format!(
                        "subscription '{}' refresh failed: {err}",
                        sub_snapshot.name
                    ));
                    mutated = true;
                }
            }
            #[cfg(not(feature = "proxy-compat"))]
            {
                let err = outcome.error;
                if let Some(sub) = baseline.policy.subscriptions.get_mut(idx) {
                    sub.last_error = Some(err.clone());
                }
                warnings.push(format!(
                    "subscription '{}' refresh failed: {err}",
                    sub_snapshot.name
                ));
                mutated = true;
            }
        }

        if mutated {
            baseline.updated_unix_ms = unix_now_ms();
            if baseline.source == "default" {
                baseline.source = "gui".to_owned();
            }
            self.persist_state();
            self.reconcile_runtime().await;
        }

        SubscriptionApplySummary {
            refreshed_subscriptions,
            warnings,
            effective_policy: self.effective_policy.clone(),
        }
    }

    async fn handle_mesh_catalog_updated(&mut self, snap: &AggregatedMeshTopology) {
        let prev_has_mesh = self.has_running_mesh_instance;
        let cache_changed = self.ingest_mesh_snapshot(snap);
        if cache_changed {
            self.persist_state();
        }
        if cache_changed || prev_has_mesh != self.has_running_mesh_instance {
            self.reconcile_runtime().await;
        }
    }

    async fn handle_purge_mesh_network(&mut self, network_id: &str) {
        if self
            .persisted
            .mesh_discovery_cache
            .remove(network_id)
            .is_some()
        {
            self.persist_state();
            self.reconcile_runtime().await;
        }
    }

    async fn handle_dismiss_cached_exit(&mut self, service_id: &str) {
        let mut changed = false;
        self.persisted.mesh_discovery_cache.retain(|_, bucket| {
            if bucket.remove(service_id).is_some() {
                changed = true;
            }
            !bucket.is_empty()
        });
        if changed {
            self.persist_state();
            self.reconcile_runtime().await;
        }
    }

    async fn handle_suspend_mobile_runtime(&mut self) {
        self.mobile_runtime_paused = true;
        self.running_spec = None;
        self.last_applied_policy = None;
        self.last_applied_mobile_hints = None;
        self.applied_effective_revision_sha256.clear();
        self.reconcile_runtime().await;
    }

    async fn handle_resume_mobile_runtime(&mut self) {
        self.mobile_runtime_paused = false;
        self.last_applied_mobile_hints = None;
        self.reconcile_runtime().await;
    }

    async fn handle_notify_android_vpn_applied(
        &mut self,
        effective_revision_sha256: String,
        error: Option<String>,
    ) {
        if let Some(err) = error {
            self.apply_state = DeviceProxyApplyState::Failed;
            self.last_apply_error = Some(err);
            self.bump_generation_and_notify();
            return;
        }

        if effective_revision_sha256 == self.desired_effective_revision_sha256 {
            if self.effective_policy.enabled {
                if !self.driver.is_standalone_running() || self.mobile_runtime_paused {
                    self.apply_state = DeviceProxyApplyState::Pending;
                    self.last_apply_error = None;
                } else {
                    match self
                        .driver
                        .apply_policy_with_rulesets(
                            self.effective_policy.clone(),
                            self.active_mode_override,
                            &self.active_selected_targets,
                            &self.compiled_rule_sets,
                        )
                        .await
                    {
                        Ok(outcome) => {
                            self.last_applied_policy = Some((
                                self.effective_policy.clone(),
                                self.active_mode_override,
                                self.active_selected_targets.clone(),
                            ));
                            self.last_applied_mobile_hints = Some(self.mobile_hints.clone());
                            if let Some(mixed_err) = outcome.mixed_inbound_error {
                                self.apply_state = DeviceProxyApplyState::Degraded;
                                self.last_apply_error = Some(mixed_err);
                            } else {
                                self.applied_effective_revision_sha256 = effective_revision_sha256;
                                self.apply_state = DeviceProxyApplyState::Applied;
                                self.last_apply_error = None;
                            }
                        }
                        Err(err) => {
                            self.apply_state = DeviceProxyApplyState::Failed;
                            self.last_apply_error = Some(err);
                        }
                    }
                }
            } else {
                self.last_applied_mobile_hints = Some(self.mobile_hints.clone());
                self.applied_effective_revision_sha256 = effective_revision_sha256;
                self.apply_state = DeviceProxyApplyState::Applied;
                self.last_apply_error = None;
            }
        } else {
            if !(self.effective_policy.enabled
                && (!self.driver.is_standalone_running() || self.mobile_runtime_paused))
            {
                self.applied_effective_revision_sha256 = effective_revision_sha256;
            }
            self.apply_state = DeviceProxyApplyState::Pending;
        }
        self.bump_generation_and_notify();
    }

    fn is_remote_override_active(&self) -> bool {
        // Strict node autonomy: controller can NEVER override the node's local proxy policy.
        false
    }

    /// Rule 1: Controller authority immediately prunes authoritative networks and revoked endpoints
    /// from the self-managed OSPF discovery cache so offline members can never resurrect them.
    fn apply_controller_authority_to_cache(&mut self) -> bool {
        let Some(ctrl) = self.persisted.controller_state.as_ref() else {
            return false;
        };
        let auth_nets: HashSet<&str> = ctrl
            .payload
            .authoritative_network_ids
            .iter()
            .map(String::as_str)
            .collect();
        let revoked_ids: HashSet<&str> = ctrl
            .payload
            .revoked_endpoint_ids
            .iter()
            .map(String::as_str)
            .collect();

        let mut changed = false;
        self.persisted
            .mesh_discovery_cache
            .retain(|net_id, bucket| {
                if auth_nets.contains(net_id.as_str()) {
                    changed = true;
                    return false;
                }
                let before = bucket.len();
                bucket.retain(|svc_id, _| !revoked_ids.contains(svc_id.as_str()));
                if bucket.len() != before {
                    changed = true;
                }
                !bucket.is_empty()
            });
        changed
    }

    /// Ingest OSPF snapshot strictly following the 3-rule zero-false-delete cache invariants:
    /// NEVER delete cached exits on zero peers, disconnect, or missing ads; delete ONLY via
    /// controller authority (Rule 1), newer withdrawal tombstone (Rule 2), or explicit purge (Rule 3).
    fn ingest_mesh_snapshot(&mut self, snap: &AggregatedMeshTopology) -> bool {
        self.has_running_mesh_instance = snap.has_running_mesh_instance;
        let now = unix_now_ms();
        let mut changed = false;

        // Rule 2: Process persistent withdrawal tombstones first.
        for w in &snap.withdrawn_native_exits {
            let svc = w.service_id.trim();
            if svc.is_empty() || w.withdrawn_generation == 0 {
                continue;
            }
            let entry = self
                .persisted
                .withdrawn_mesh_exits
                .entry(svc.to_owned())
                .or_insert(0);
            if w.withdrawn_generation > *entry {
                *entry = w.withdrawn_generation;
                changed = true;
            }
            let max_withdrawn = *entry;
            self.persisted.mesh_discovery_cache.retain(|_, bucket| {
                let before = bucket.len();
                bucket.retain(|cached_svc, cached| {
                    !(cached_svc == svc && max_withdrawn > cached.ad_generation)
                });
                if bucket.len() != before {
                    changed = true;
                }
                !bucket.is_empty()
            });
        }

        let auth_nets: HashSet<String> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| {
                c.payload
                    .authoritative_network_ids
                    .iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let revoked_ids: HashSet<String> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| c.payload.revoked_endpoint_ids.iter().cloned().collect())
            .unwrap_or_default();

        for exit in &snap.native_proxy_exits {
            let service_id = exit.spec.id.trim();
            if service_id.is_empty() {
                continue;
            }
            let net_id = exit
                .spec
                .source_network_id
                .clone()
                .unwrap_or_else(|| "mesh".to_owned());

            // Rule 1 suppression: controller-authoritative networks and revoked endpoints are ignored.
            if auth_nets.contains(&net_id) || revoked_ids.contains(service_id) {
                continue;
            }
            // Rule 2 suppression: already withdrawn with strictly higher generation.
            if self
                .persisted
                .withdrawn_mesh_exits
                .get(service_id)
                .is_some_and(|&w_gen| w_gen > exit.ad_generation)
            {
                continue;
            }

            let bucket = self
                .persisted
                .mesh_discovery_cache
                .entry(net_id)
                .or_default();
            match bucket.get_mut(service_id) {
                Some(existing) => {
                    if exit.ad_generation < existing.ad_generation {
                        // Ignore stale re-gossiped record with lower generation.
                        continue;
                    }
                    if existing.spec != exit.spec || existing.ad_generation != exit.ad_generation {
                        existing.spec = exit.spec.clone();
                        existing.ad_generation = exit.ad_generation;
                        existing.last_seen_unix_ms = now;
                        changed = true;
                    }
                }
                None => {
                    bucket.insert(
                        service_id.to_owned(),
                        CachedMeshExit {
                            spec: exit.spec.clone(),
                            ad_generation: exit.ad_generation,
                            first_seen_unix_ms: now,
                            last_seen_unix_ms: now,
                        },
                    );
                    changed = true;
                }
            }
        }

        changed
    }

    fn compute_visible_native_endpoints(&self) -> Vec<OutboundEndpointSpec> {
        let auth_nets: HashSet<&str> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| {
                c.payload
                    .authoritative_network_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        let revoked_ids: HashSet<&str> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| {
                c.payload
                    .revoked_endpoint_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();

        let mut visible = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut seen_net_pubkey: HashSet<(Option<String>, String)> = HashSet::new();

        // 1. Controller-managed native endpoints win primary and secondary deduplication.
        if let Some(ctrl) = self.persisted.controller_state.as_ref() {
            for ep in &ctrl.payload.managed_native_endpoints {
                if revoked_ids.contains(ep.id.as_str()) {
                    continue;
                }
                if !seen_ids.insert(ep.id.clone()) {
                    continue;
                }
                if let Some(pbk) = ep
                    .native_l3
                    .as_ref()
                    .map(|l| l.reality_public_key.trim().to_owned())
                    .filter(|k| !k.is_empty())
                {
                    let key = (ep.source_network_id.clone(), pbk);
                    if !seen_net_pubkey.insert(key) {
                        continue;
                    }
                }
                visible.push(ep.clone());
            }
        }

        // 2. Self-managed OSPF-discovered endpoints for non-authoritative networks.
        for (net_id, bucket) in &self.persisted.mesh_discovery_cache {
            if auth_nets.contains(net_id.as_str()) {
                continue;
            }
            for (svc_id, cached) in bucket {
                if revoked_ids.contains(svc_id.as_str())
                    || revoked_ids.contains(cached.spec.id.as_str())
                {
                    continue;
                }
                if self
                    .persisted
                    .withdrawn_mesh_exits
                    .get(svc_id)
                    .is_some_and(|&w_gen| w_gen > cached.ad_generation)
                {
                    continue;
                }
                if !seen_ids.insert(cached.spec.id.clone()) {
                    continue;
                }
                if let Some(pbk) = cached
                    .spec
                    .native_l3
                    .as_ref()
                    .map(|l| l.reality_public_key.trim().to_owned())
                    .filter(|k| !k.is_empty())
                {
                    let key = (cached.spec.source_network_id.clone(), pbk);
                    if !seen_net_pubkey.insert(key) {
                        continue;
                    }
                }
                visible.push(cached.spec.clone());
            }
        }

        visible
    }

    fn compute_effective(&self) -> EffectiveComputation {
        let visible_native_endpoints = self.compute_visible_native_endpoints();
        let auth_nets: HashSet<&str> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| {
                c.payload
                    .authoritative_network_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        let revoked_ids: HashSet<&str> = self
            .persisted
            .controller_state
            .as_ref()
            .map(|c| {
                c.payload
                    .revoked_endpoint_ids
                    .iter()
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();
        let visible_ids: HashSet<&str> = visible_native_endpoints
            .iter()
            .map(|e| e.id.as_str())
            .collect();

        // Strict node autonomy: effective policy ALWAYS comes from the local baseline
        // (never overridden by controller_state.payload.remote_policy).
        let (mut policy, active_mode_override, active_selected_targets) =
            if let Some(baseline) = self.persisted.local_baseline.as_ref() {
                (
                    baseline.policy.clone(),
                    baseline.mode_override,
                    baseline.selected_group_targets.clone(),
                )
            } else {
                (default_local_proxy_policy(), None, BTreeMap::new())
            };

        // Prune revoked or stale authoritative native endpoints from base bundle.
        policy.endpoints.retain(|ep| {
            if revoked_ids.contains(ep.id.as_str()) {
                return false;
            }
            if ep.kind == OutboundKind::VelaNative {
                if let Some(net_id) = ep.source_network_id.as_deref() {
                    if auth_nets.contains(net_id) && !visible_ids.contains(ep.id.as_str()) {
                        return false;
                    }
                }
            }
            true
        });

        // Upsert visible native endpoints deterministically.
        for ep in &visible_native_endpoints {
            if let Some(existing) = policy.endpoints.iter_mut().find(|cur| cur.id == ep.id) {
                *existing = ep.clone();
            } else {
                policy.endpoints.push(ep.clone());
            }
        }

        // Clean revoked candidates from groups and enroll visible native endpoints into primary/auto groups.
        let default_group_name = policy.default_group.clone();
        for group in &mut policy.groups {
            group
                .candidates
                .retain(|c| !revoked_ids.contains(c.as_str()));
            if group
                .default_target
                .as_deref()
                .is_some_and(|t| revoked_ids.contains(t))
            {
                group.default_target = None;
            }

            let is_primary_or_auto = (!default_group_name.is_empty()
                && group.name == default_group_name)
                || group.name.eq_ignore_ascii_case("PROXY")
                || group.name == "节点选择"
                || group.name == "自动选择"
                || matches!(
                    group.kind,
                    PolicyGroupKind::UrlTest | PolicyGroupKind::Fallback
                );

            if is_primary_or_auto && group.filter.is_none() {
                for ep in &visible_native_endpoints {
                    if ep.enabled && !group.candidates.iter().any(|c| c == &ep.id) {
                        group.candidates.push(ep.id.clone());
                    }
                }
            }
        }

        if policy.groups.is_empty() && !visible_native_endpoints.is_empty() {
            let candidates: Vec<String> = visible_native_endpoints
                .iter()
                .filter(|ep| ep.enabled)
                .map(|ep| ep.id.clone())
                .collect();
            if !candidates.is_empty() {
                let first = candidates[0].clone();
                policy.groups.push(PolicyGroupSpec {
                    name: "PROXY".to_owned(),
                    kind: PolicyGroupKind::Select,
                    candidates,
                    filter: None,
                    default_target: Some(first),
                    probe_url: vela_routing::default_probe_url(),
                    probe_interval_secs: vela_routing::default_probe_interval_secs(),
                    latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
                    tolerance_ms: 0,
                    region_priority: Vec::new(),
                });
                if policy.default_group.is_empty() {
                    policy.default_group = "PROXY".to_owned();
                }
            }
        }

        // Apply local mode override and group selections when not under remote override.
        if let Some(mode) = active_mode_override {
            policy.mode = mode;
        }
        let valid_group_names: HashSet<String> =
            policy.groups.iter().map(|g| g.name.clone()).collect();
        let valid_endpoint_ids: HashSet<String> =
            policy.endpoints.iter().map(|e| e.id.clone()).collect();
        for (group_name, target_id) in &active_selected_targets {
            if let Some(group) = policy.groups.iter_mut().find(|g| &g.name == group_name) {
                let target_valid = target_id == "DIRECT"
                    || target_id == "REJECT"
                    || group.candidates.iter().any(|c| c == target_id)
                    || valid_group_names.contains(target_id)
                    || (group.filter.is_some() && valid_endpoint_ids.contains(target_id));
                if target_valid {
                    group.default_target = Some(target_id.clone());
                }
            }
        }

        let mobile_hints = compute_mobile_proxy_hints(&policy, self.has_running_mesh_instance);
        let desired_effective_revision_sha256 =
            compute_effective_revision_sha256(&policy, &mobile_hints);

        EffectiveComputation {
            visible_native_endpoints,
            effective_policy: policy,
            active_mode_override,
            active_selected_targets,
            mobile_hints,
            desired_effective_revision_sha256,
        }
    }

    async fn reconcile_runtime(&mut self) {
        let computed = self.compute_effective();
        self.visible_native_endpoints = computed.visible_native_endpoints;
        self.effective_policy = computed.effective_policy;
        self.active_mode_override = computed.active_mode_override;
        self.active_selected_targets = computed.active_selected_targets;
        self.mobile_hints = computed.mobile_hints;
        self.desired_effective_revision_sha256 = computed.desired_effective_revision_sha256;
        self.refresh_ruleset_resolution();

        if self.config.mobile_vpn_coordinated {
            self.reconcile_mobile_coordinated().await;
        } else {
            self.reconcile_standalone().await;
        }
        self.bump_generation_and_notify();
    }

    async fn reconcile_mobile_coordinated(&mut self) {
        let desired_rev = self.desired_effective_revision_sha256.clone();
        if self.mobile_runtime_paused {
            if self.running_spec.is_some() || self.driver.is_standalone_running() {
                if let Err(err) = self.driver.stop_standalone().await {
                    self.running_spec = None;
                    self.last_applied_policy = None;
                    self.last_applied_mobile_hints = None;
                    self.applied_effective_revision_sha256.clear();
                    self.apply_state = DeviceProxyApplyState::Failed;
                    self.last_apply_error = Some(err);
                    return;
                }
            }
            self.running_spec = None;
            self.last_applied_policy = None;
            self.last_applied_mobile_hints = None;
            self.applied_effective_revision_sha256.clear();
            self.apply_state = if self.effective_policy.enabled {
                DeviceProxyApplyState::Pending
            } else {
                DeviceProxyApplyState::Applied
            };
            self.last_apply_error = None;
            return;
        }

        if !self.effective_policy.enabled {
            if self.running_spec.is_some() || self.driver.is_standalone_running() {
                if let Err(err) = self.driver.stop_standalone().await {
                    self.apply_state = DeviceProxyApplyState::Failed;
                    self.last_apply_error = Some(err);
                    return;
                }
                self.running_spec = None;
                self.last_applied_policy = None;
            }
            if self
                .last_applied_mobile_hints
                .as_ref()
                .is_some_and(|h| h.enabled)
            {
                // Platform VPN service must release/reconcile tun0 before reporting applied.
                self.apply_state = DeviceProxyApplyState::Pending;
                self.last_apply_error = None;
            } else {
                self.last_applied_mobile_hints = Some(self.mobile_hints.clone());
                self.applied_effective_revision_sha256 = desired_rev;
                self.apply_state = DeviceProxyApplyState::Applied;
                self.last_apply_error = None;
            }
            return;
        }

        // Host/Core owns LOCAL_PROXY_INSTANCE_ID lifecycle on Android as well:
        // start it once (no_tun = false so NativeTunRuntime waits for TauriVpnService tun_fd),
        // never tear it down on hard hint changes (Android performs in-place ACTION_RECONFIGURE).
        let desired_spec = DesiredStandaloneSpec {
            tun_enabled: true,
            proxy_forward_by_system: false,
            tun_mtu: self.effective_policy.tun_mtu,
        };
        if !self.driver.is_standalone_running() {
            if let Err(err) = self
                .driver
                .start_standalone(&desired_spec, self.config.instance_start_timeout)
                .await
            {
                self.apply_state = DeviceProxyApplyState::Failed;
                self.last_apply_error = Some(err);
                return;
            }
            self.running_spec = Some(desired_spec);
        }

        let apply_outcome = match self
            .driver
            .apply_policy_with_rulesets(
                self.effective_policy.clone(),
                self.active_mode_override,
                &self.active_selected_targets,
                &self.compiled_rule_sets,
            )
            .await
        {
            Ok(outcome) => {
                self.last_applied_policy = Some((
                    self.effective_policy.clone(),
                    self.active_mode_override,
                    self.active_selected_targets.clone(),
                ));
                outcome
            }
            Err(err) => {
                self.apply_state = DeviceProxyApplyState::Failed;
                self.last_apply_error = Some(err);
                return;
            }
        };

        if self.last_applied_mobile_hints.as_ref() == Some(&self.mobile_hints) {
            if let Some(mixed_err) = apply_outcome.mixed_inbound_error {
                self.apply_state = DeviceProxyApplyState::Degraded;
                self.last_apply_error = Some(mixed_err);
            } else {
                self.applied_effective_revision_sha256 = desired_rev;
                self.apply_state = DeviceProxyApplyState::Applied;
                self.last_apply_error = None;
            }
            return;
        }

        // Platform VPN service needs to start or ACTION_RECONFIGURE before reporting applied.
        self.apply_state = DeviceProxyApplyState::Pending;
        self.last_apply_error = None;
    }

    async fn reconcile_standalone(&mut self) {
        let desired_rev = self.desired_effective_revision_sha256.clone();
        if !self.effective_policy.enabled {
            if self.running_spec.is_some() || self.driver.is_standalone_running() {
                match self.driver.stop_standalone().await {
                    Ok(()) => {
                        self.running_spec = None;
                        self.last_applied_policy = None;
                        self.applied_effective_revision_sha256 = desired_rev;
                        self.apply_state = DeviceProxyApplyState::Applied;
                        self.last_apply_error = None;
                    }
                    Err(err) => {
                        self.apply_state = DeviceProxyApplyState::Failed;
                        self.last_apply_error = Some(err);
                    }
                }
            } else {
                self.applied_effective_revision_sha256 = desired_rev;
                self.apply_state = DeviceProxyApplyState::Applied;
                self.last_apply_error = None;
            }
            return;
        }

        let desired_spec = DesiredStandaloneSpec {
            tun_enabled: self.effective_policy.tun_enabled,
            proxy_forward_by_system: cfg!(target_os = "linux") && self.effective_policy.tun_enabled,
            tun_mtu: self.effective_policy.tun_mtu,
        };

        let needs_recreate = !self.driver.is_standalone_running()
            || self.running_spec.as_ref() != Some(&desired_spec);

        if needs_recreate {
            let prev_spec = self.running_spec.clone();
            let prev_applied = self.last_applied_policy.clone();

            if self.driver.is_standalone_running() || self.running_spec.is_some() {
                if let Err(err) = self.driver.stop_standalone().await {
                    self.apply_state = DeviceProxyApplyState::Failed;
                    self.last_apply_error = Some(format!(
                        "failed to stop previous device proxy instance before recreate: {err}"
                    ));
                    return;
                }
                self.running_spec = None;
            }

            if let Err(start_err) = self
                .driver
                .start_standalone(&desired_spec, self.config.instance_start_timeout)
                .await
            {
                self.rollback_after_start_failure(
                    &desired_spec,
                    start_err,
                    prev_spec,
                    prev_applied,
                )
                .await;
                return;
            }
            self.running_spec = Some(desired_spec);
        }

        match self
            .driver
            .apply_policy_with_rulesets(
                self.effective_policy.clone(),
                self.active_mode_override,
                &self.active_selected_targets,
                &self.compiled_rule_sets,
            )
            .await
        {
            Ok(outcome) => {
                self.last_applied_policy = Some((
                    self.effective_policy.clone(),
                    self.active_mode_override,
                    self.active_selected_targets.clone(),
                ));
                if let Some(mixed_err) = outcome.mixed_inbound_error {
                    self.apply_state = DeviceProxyApplyState::Degraded;
                    self.last_apply_error = Some(mixed_err);
                } else {
                    self.applied_effective_revision_sha256 = desired_rev;
                    self.apply_state = DeviceProxyApplyState::Applied;
                    self.last_apply_error = None;
                }
            }
            Err(err) => {
                self.apply_state = DeviceProxyApplyState::Failed;
                self.last_apply_error = Some(err);
            }
        }
    }

    async fn rollback_after_start_failure(
        &mut self,
        failed_spec: &DesiredStandaloneSpec,
        start_err: String,
        prev_spec: Option<DesiredStandaloneSpec>,
        prev_applied: Option<(
            ProxyPolicyBundle,
            Option<RoutingMode>,
            BTreeMap<String, String>,
        )>,
    ) {
        let (rollback_spec, is_mixed_fallback) = match prev_spec {
            Some(old) if old != *failed_spec => (Some(old), false),
            _ if failed_spec.tun_enabled && self.effective_policy.local_inbound.mixed_enabled => (
                Some(DesiredStandaloneSpec {
                    tun_enabled: false,
                    proxy_forward_by_system: false,
                    tun_mtu: failed_spec.tun_mtu,
                }),
                true,
            ),
            _ => (None, false),
        };

        let Some(rb_spec) = rollback_spec else {
            self.running_spec = None;
            self.apply_state = DeviceProxyApplyState::Failed;
            self.last_apply_error = Some(start_err);
            return;
        };

        let _ = self.driver.stop_standalone().await;
        match self
            .driver
            .start_standalone(&rb_spec, self.config.instance_start_timeout)
            .await
        {
            Ok(()) => {
                self.running_spec = Some(rb_spec);
                let restore_res = if is_mixed_fallback {
                    let mut fallback_policy = self.effective_policy.clone();
                    fallback_policy.tun_enabled = false;
                    self.driver
                        .apply_policy_with_rulesets(
                            fallback_policy,
                            self.active_mode_override,
                            &self.active_selected_targets,
                            &self.compiled_rule_sets,
                        )
                        .await
                } else if let Some((prev_policy, prev_mode, prev_targets)) = prev_applied {
                    self.driver
                        .apply_policy_with_rulesets(
                            prev_policy,
                            prev_mode,
                            &prev_targets,
                            &self.compiled_rule_sets,
                        )
                        .await
                } else {
                    Ok(PolicyApplyOutcome {
                        active_revision_sha256: String::new(),
                        mixed_inbound_error: None,
                    })
                };

                match restore_res {
                    Ok(outcome) => {
                        self.apply_state = if is_mixed_fallback {
                            DeviceProxyApplyState::Degraded
                        } else {
                            DeviceProxyApplyState::Failed
                        };
                        let mut msg = format!(
                            "device proxy start failed (tun_enabled={}): {start_err}; rolled back to safe spec",
                            failed_spec.tun_enabled
                        );
                        if let Some(mixed_err) = outcome.mixed_inbound_error {
                            msg.push_str(&format!(" (mixed inbound warning: {mixed_err})"));
                        }
                        self.last_apply_error = Some(msg);
                    }
                    Err(restore_err) => {
                        self.apply_state = DeviceProxyApplyState::Failed;
                        self.last_apply_error = Some(format!(
                            "device proxy start failed: {start_err}; rollback policy restore failed: {restore_err}"
                        ));
                    }
                }
            }
            Err(rb_err) => {
                self.running_spec = None;
                self.apply_state = DeviceProxyApplyState::Failed;
                self.last_apply_error = Some(format!(
                    "device proxy start failed: {start_err}; rollback failed: {rb_err}"
                ));
            }
        }
    }

    fn build_host_snapshot(&self) -> DeviceProxyHostSnapshot {
        DeviceProxyHostSnapshot {
            state_generation: self.state_generation,
            controller_scope: self.persisted.controller_scope.clone(),
            remote_override_enabled: self.is_remote_override_active(),
            has_local_baseline: self.persisted.local_baseline.is_some(),
            visible_native_endpoints: self.visible_native_endpoints.clone(),
            effective_policy: self.effective_policy.clone(),
            local_baseline: self.persisted.local_baseline.clone(),
            remote_policy: None,
            mobile_hints: self.mobile_hints.clone(),
            accepted_sync_seq: self.current_sync_seq(),
            persisted_controller_revision_sha256: self.current_controller_rev(),
            desired_effective_revision_sha256: self.desired_effective_revision_sha256.clone(),
            applied_effective_revision_sha256: self.applied_effective_revision_sha256.clone(),
            apply_state: self.apply_state,
            last_apply_error: self.last_apply_error.clone(),
        }
    }

    fn build_get_state_response(&self) -> GetDeviceProxySyncStateResponse {
        let snapshot = self.build_host_snapshot();
        let snapshot_json = serde_json::to_vec(&snapshot).unwrap_or_else(|_| b"{}".to_vec());
        GetDeviceProxySyncStateResponse {
            state_generation: snapshot.state_generation,
            snapshot_json,
        }
    }
}

async fn fetch_and_parse_subscription(
    ruleset_store: &RuleSetStore,
    sub: &vela_routing::SubscriptionSourceSpec,
) -> SubscriptionFetchOutcome {
    let url = sub.url.trim();
    let fetched = ruleset_store
        .fetch_bytes_limited(
            url,
            vela_routing::DEFAULT_MAX_RULESET_BYTES,
            SUBSCRIPTION_FETCH_TIMEOUT,
        )
        .await;

    let bytes = match fetched {
        Ok(b) => b,
        Err(err) => {
            #[cfg(feature = "proxy-compat")]
            return SubscriptionFetchOutcome {
                subscription_id: sub.id.clone(),
                result: Err(format!("fetch failed: {err:#}")),
            };
            #[cfg(not(feature = "proxy-compat"))]
            return SubscriptionFetchOutcome {
                subscription_id: sub.id.clone(),
                error: format!("fetch failed: {err:#}"),
            };
        }
    };

    let raw_text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            #[cfg(feature = "proxy-compat")]
            return SubscriptionFetchOutcome {
                subscription_id: sub.id.clone(),
                result: Err(format!("subscription response is not valid UTF-8: {err}")),
            };
            #[cfg(not(feature = "proxy-compat"))]
            return SubscriptionFetchOutcome {
                subscription_id: sub.id.clone(),
                error: format!("subscription response is not valid UTF-8: {err}"),
            };
        }
    };

    #[cfg(feature = "proxy-compat")]
    {
        let cleaned = raw_text.trim_start_matches('\u{feff}');
        let opts = vela_proxy_compat::SubscriptionParseOptions {
            format_hint: Some(sub.format.clone()),
            include_regex: sub.include_regex.clone(),
            exclude_regex: sub.exclude_regex.clone(),
            provider_tag: (!sub.name.trim().is_empty()).then(|| sub.name.trim().to_owned()),
        };
        let result = vela_proxy_compat::parse_subscription(cleaned, &opts)
            .map_err(|err| format!("parse failed: {err:#}"));
        SubscriptionFetchOutcome {
            subscription_id: sub.id.clone(),
            result,
        }
    }
    #[cfg(not(feature = "proxy-compat"))]
    {
        let _ = raw_text;
        SubscriptionFetchOutcome {
            subscription_id: sub.id.clone(),
            error: "proxy-compat feature is disabled".to_owned(),
        }
    }
}

async fn run_due_subscriptions_on_channel(
    cmd_tx: &mpsc::Sender<ReconcilerCommand>,
    ruleset_store: &RuleSetStore,
) -> usize {
    let (ack_tx, ack_rx) = oneshot::channel();
    if cmd_tx
        .send(ReconcilerCommand::GetState(ack_tx))
        .await
        .is_err()
    {
        return 0;
    }
    let Ok(resp) = ack_rx.await else {
        return 0;
    };
    let Ok(snap) = serde_json::from_slice::<DeviceProxyHostSnapshot>(&resp.snapshot_json) else {
        return 0;
    };
    let Some(baseline) = snap.local_baseline else {
        return 0;
    };
    let now_ms = unix_now_ms();
    let due: Vec<vela_routing::SubscriptionSourceSpec> = baseline
        .policy
        .subscriptions
        .into_iter()
        .filter(|sub| {
            if !sub.enabled || sub.url.trim().is_empty() || sub.update_interval_secs == 0 {
                return false;
            }
            let interval_ms = sub.update_interval_secs.saturating_mul(1000);
            sub.last_updated_unix_ms
                .is_none_or(|last| now_ms.saturating_sub(last) >= interval_ms)
        })
        .collect();
    if due.is_empty() {
        return 0;
    }
    let mut outcomes = Vec::with_capacity(due.len());
    for sub in &due {
        outcomes.push(fetch_and_parse_subscription(ruleset_store, sub).await);
    }
    let (apply_tx, apply_rx) = oneshot::channel();
    if cmd_tx
        .send(ReconcilerCommand::ApplySubscriptionRefresh(
            outcomes, apply_tx,
        ))
        .await
        .is_err()
    {
        return 0;
    }
    apply_rx
        .await
        .map(|s| s.refreshed_subscriptions)
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn write_json_atomically<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("state file {} has no parent directory", path.display()))?;
    std::fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec_pretty(value)?;
    let tmp_path = parent.join(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("device_proxy_state.json"),
        std::process::id(),
        Uuid::new_v4()
    ));
    let res = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use parking_lot::Mutex;
    use vela_proto::peer_rpc::NativeProxyExitWithdrawal;
    use vela_routing::{LocalInboundConfig, NativeL3OutboundConfig};

    use super::*;
    use crate::instance::runtime_host::mesh_topology_bridge::{
        DiscoveredMeshExit, MeshInstanceTopology, register_guard,
    };

    #[derive(Default)]
    struct MockDriverState {
        running: bool,
        active_spec: Option<DesiredStandaloneSpec>,
        start_calls: Vec<DesiredStandaloneSpec>,
        stop_calls: usize,
        applied_policies: Vec<(
            ProxyPolicyBundle,
            Option<RoutingMode>,
            BTreeMap<String, String>,
        )>,
        last_applied_ruleset_tags: Vec<String>,
        fail_tun_start: bool,
        mixed_inbound_error: Option<String>,
    }

    #[derive(Clone, Default)]
    struct MockDriver {
        state: Arc<Mutex<MockDriverState>>,
        running_flag: Arc<AtomicBool>,
    }

    impl MockDriver {
        fn set_fail_tun_start(&self, fail: bool) {
            self.state.lock().fail_tun_start = fail;
        }

        fn set_mixed_inbound_error(&self, err: Option<String>) {
            self.state.lock().mixed_inbound_error = err;
        }

        fn stop_calls(&self) -> usize {
            self.state.lock().stop_calls
        }

        fn start_calls(&self) -> Vec<DesiredStandaloneSpec> {
            self.state.lock().start_calls.clone()
        }

        fn active_spec(&self) -> Option<DesiredStandaloneSpec> {
            self.state.lock().active_spec.clone()
        }

        fn last_applied(
            &self,
        ) -> Option<(
            ProxyPolicyBundle,
            Option<RoutingMode>,
            BTreeMap<String, String>,
        )> {
            self.state.lock().applied_policies.last().cloned()
        }

        fn last_applied_ruleset_tags(&self) -> Vec<String> {
            self.state.lock().last_applied_ruleset_tags.clone()
        }
    }

    #[async_trait]
    impl DeviceProxyInstanceDriver for MockDriver {
        async fn start_standalone(
            &self,
            spec: &DesiredStandaloneSpec,
            _timeout: Duration,
        ) -> Result<(), String> {
            let mut st = self.state.lock();
            st.start_calls.push(spec.clone());
            if spec.tun_enabled && st.fail_tun_start {
                return Err("injected TUN open permission denied".to_owned());
            }
            st.running = true;
            st.active_spec = Some(spec.clone());
            self.running_flag.store(true, Ordering::Release);
            Ok(())
        }

        async fn stop_standalone(&self) -> Result<(), String> {
            let mut st = self.state.lock();
            st.stop_calls += 1;
            st.running = false;
            st.active_spec = None;
            self.running_flag.store(false, Ordering::Release);
            Ok(())
        }

        fn is_standalone_running(&self) -> bool {
            self.running_flag.load(Ordering::Acquire)
        }

        async fn apply_policy(
            &self,
            policy: ProxyPolicyBundle,
            mode_override: Option<RoutingMode>,
            selected_group_targets: &BTreeMap<String, String>,
        ) -> Result<PolicyApplyOutcome, String> {
            let mut st = self.state.lock();
            let rev = policy.revision_sha256();
            st.applied_policies
                .push((policy, mode_override, selected_group_targets.clone()));
            Ok(PolicyApplyOutcome {
                active_revision_sha256: rev,
                mixed_inbound_error: st.mixed_inbound_error.clone(),
            })
        }

        async fn apply_policy_with_rulesets(
            &self,
            policy: ProxyPolicyBundle,
            mode_override: Option<RoutingMode>,
            selected_group_targets: &BTreeMap<String, String>,
            compiled_rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
        ) -> Result<PolicyApplyOutcome, String> {
            let mut tags: Vec<String> = compiled_rule_sets.keys().cloned().collect();
            tags.sort();
            self.state.lock().last_applied_ruleset_tags = tags;
            self.apply_policy(policy, mode_override, selected_group_targets)
                .await
        }
    }

    fn sample_native_exit(
        id: &str,
        net_id: &str,
        net_name: &str,
        pbk: &str,
        short_id: &str,
    ) -> OutboundEndpointSpec {
        OutboundEndpointSpec {
            id: id.to_owned(),
            name: format!("Exit {id}"),
            kind: OutboundKind::VelaNative,
            region: "HK".to_owned(),
            tags: vec!["vela-native".to_owned()],
            native_peer_ip: None,
            native_member_id: None,
            source_network_id: Some(net_id.to_owned()),
            source_network_name: Some(net_name.to_owned()),
            native_l3: Some(NativeL3OutboundConfig {
                public_endpoints: vec!["203.0.113.10:443".to_owned()],
                reality_public_key: pbk.to_owned(),
                reality_short_id: short_id.to_owned(),
                reality_sni: "www.microsoft.com".to_owned(),
                reality_listen_port: 443,
                parallel_lanes: 2,
                fingerprint: None,
            }),
            external: None,
            weight: 1,
            enabled: true,
        }
    }

    fn enabled_policy(tun_enabled: bool, mixed_enabled: bool) -> ProxyPolicyBundle {
        ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            tun_enabled,
            local_inbound: LocalInboundConfig {
                mixed_enabled,
                mixed_port: 7890,
                ..Default::default()
            },
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: Vec::new(),
                filter: None,
                default_target: None,
                probe_url: vela_routing::default_probe_url(),
                probe_interval_secs: vela_routing::default_probe_interval_secs(),
                latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
                tolerance_ms: 0,
                region_priority: Vec::new(),
            }],
            ..Default::default()
        }
    }

    fn test_config(state_dir: &Path) -> DeviceProxyManagerConfig {
        DeviceProxyManagerConfig {
            state_dir: state_dir.to_path_buf(),
            controller_scope: Some("scope-a".to_owned()),
            mobile_vpn_coordinated: false,
            initial_paused: false,
            instance_start_timeout: Duration::from_secs(5),
            policy_file_override: None,
            ignore_env_policy_file: true,
            subscribe_global_mesh_bridge: false,
        }
    }

    #[tokio::test]
    async fn closing_last_mesh_network_keeps_local_proxy_running_uninterrupted() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mut cfg = test_config(temp.path());
        cfg.subscribe_global_mesh_bridge = true;
        let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
            .await
            .unwrap();

        let baseline = LocalProxyBaseline {
            policy: enabled_policy(false, true),
            selected_group_targets: BTreeMap::new(),
            mode_override: None,
            source: "gui".to_owned(),
            updated_unix_ms: 100,
        };
        let save_resp = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&baseline).unwrap(),
            })
            .await
            .unwrap();
        assert!(save_resp.ok);
        assert!(driver.is_standalone_running());
        let stops_before = driver.stop_calls();

        let mesh_id = Uuid::new_v4();
        let exit = sample_native_exit(
            "native:self-hk",
            &mesh_id.to_string(),
            "self-mesh",
            "pbk-hk-self",
            "01020304",
        );
        let mut sub = mgr.subscribe_state_changes();
        {
            let _guard = register_guard(MeshInstanceTopology {
                instance_id: mesh_id,
                network_name: "self-mesh".to_owned(),
                native_proxy_exits: vec![DiscoveredMeshExit {
                    spec: exit.clone(),
                    ad_generation: 10,
                }],
                ..Default::default()
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let snap = mgr.snapshot().await.unwrap();
                    if snap
                        .visible_native_endpoints
                        .iter()
                        .any(|e| e.id == "native:self-hk")
                    {
                        break;
                    }
                    let _ = sub.changed().await;
                }
            })
            .await
            .unwrap();
        }

        // After dropping the last mesh guard, wait for bridge notification to settle.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(driver.is_standalone_running());
        assert_eq!(
            driver.stop_calls(),
            stops_before,
            "closing the last mesh network must NEVER stop LOCAL_PROXY_INSTANCE_ID"
        );
        let snap = mgr.snapshot().await.unwrap();
        assert!(
            snap.visible_native_endpoints
                .iter()
                .any(|e| e.id == "native:self-hk"),
            "self-managed OSPF exit must remain cached after closing mesh network"
        );
    }

    #[tokio::test]
    async fn controller_sync_never_overrides_local_policy_while_syncing_and_revoking_native_endpoints()
     {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver.clone())
            .await
            .unwrap();

        // Fresh node seeds BypassCn default (disabled by default, PROXY Fallback group).
        let fresh = mgr.snapshot().await.unwrap();
        assert!(!fresh.effective_policy.enabled);
        assert!(!driver.is_standalone_running());
        assert_eq!(fresh.effective_policy.mode, RoutingMode::SmartRule);
        assert_eq!(
            fresh.effective_policy.preset_mode,
            Some(vela_routing::ProxyPresetMode::BypassCn)
        );
        assert_eq!(fresh.effective_policy.default_group, "PROXY");
        assert_eq!(fresh.effective_policy.groups.len(), 1);
        assert_eq!(fresh.effective_policy.groups[0].name, "PROXY");
        assert_eq!(
            fresh.effective_policy.groups[0].kind,
            PolicyGroupKind::Fallback
        );
        assert!(
            fresh
                .effective_policy
                .rule_sets
                .iter()
                .any(|rs| rs.tag == "geosite-cn")
        );

        let mut base_policy = enabled_policy(false, true);
        let local_ep = sample_native_exit("native:hk-1", "net-1", "Office", "pbk-1", "1122");
        let ctrl_ep = sample_native_exit("native:jp-2", "net-1", "Office", "pbk-2", "3344");
        base_policy.endpoints.push(local_ep.clone());
        base_policy.groups[0]
            .candidates
            .push("native:hk-1".to_owned());

        let baseline = LocalProxyBaseline {
            policy: base_policy,
            selected_group_targets: BTreeMap::from([(
                "PROXY".to_owned(),
                "native:hk-1".to_owned(),
            )]),
            mode_override: Some(RoutingMode::GlobalProxy),
            source: "gui".to_owned(),
            updated_unix_ms: 1000,
        };
        mgr.save_local_baseline(SaveLocalProxyBaselineRequest {
            baseline_json: serde_json::to_vec(&baseline).unwrap(),
        })
        .await
        .unwrap();

        // Controller attempts to push remote_override_enabled = true & SmartRule remote_policy,
        // alongside authorized managed_native_endpoints.
        let mut remote_policy = enabled_policy(true, false);
        remote_policy.mode = RoutingMode::MeshOnly;
        let override_payload = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 1,
            controller_scope: "scope-a".to_owned(),
            account_scope: "acct-1".to_owned(),
            binding_generation: 1,
            authoritative_network_ids: vec!["net-1".to_owned()],
            revoked_endpoint_ids: Vec::new(),
            managed_native_endpoints: vec![local_ep.clone(), ctrl_ep.clone()],
            remote_override_enabled: true,
            remote_policy: Some(remote_policy),
            controller_revision_sha256: String::new(),
        }
        .with_computed_revision();
        let resp1 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 1,
                controller_revision_sha256: override_payload.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&override_payload).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(resp1.accepted);

        // Strict node autonomy: remote override MUST be ignored; local GlobalProxy + selected target stay intact,
        // while managed_native_endpoints STILL sync cleanly!
        let snap1 = mgr.snapshot().await.unwrap();
        assert!(!snap1.remote_override_enabled);
        assert!(snap1.remote_policy.is_none());
        assert_eq!(snap1.effective_policy.mode, RoutingMode::GlobalProxy);
        assert!(!snap1.effective_policy.tun_enabled);
        assert_eq!(
            snap1.effective_policy.groups[0].default_target.as_deref(),
            Some("native:hk-1")
        );
        assert!(
            snap1
                .visible_native_endpoints
                .iter()
                .any(|e| e.id == "native:jp-2")
        );
        assert!(
            snap1
                .effective_policy
                .endpoints
                .iter()
                .any(|e| e.id == "native:jp-2")
        );

        // Simulate host restart + controller revoking native:jp-2.
        drop(mgr);
        let driver2 = Arc::new(MockDriver::default());
        let mgr2 = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver2.clone())
            .await
            .unwrap();

        let revoke_payload = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 2,
            controller_scope: "scope-a".to_owned(),
            account_scope: "acct-1".to_owned(),
            binding_generation: 1,
            authoritative_network_ids: vec!["net-1".to_owned()],
            revoked_endpoint_ids: vec!["native:jp-2".to_owned()],
            managed_native_endpoints: vec![local_ep],
            remote_override_enabled: true,
            remote_policy: Some(enabled_policy(true, false)),
            controller_revision_sha256: String::new(),
        }
        .with_computed_revision();
        let resp2 = mgr2
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 2,
                controller_revision_sha256: revoke_payload.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&revoke_payload).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(resp2.accepted);

        let snap2 = mgr2.snapshot().await.unwrap();
        assert!(!snap2.remote_override_enabled);
        assert!(snap2.remote_policy.is_none());
        assert_eq!(snap2.effective_policy.mode, RoutingMode::GlobalProxy);
        assert_eq!(
            snap2.effective_policy.groups[0].default_target.as_deref(),
            Some("native:hk-1")
        );
        assert!(
            !snap2
                .visible_native_endpoints
                .iter()
                .any(|e| e.id == "native:jp-2"),
            "revoked endpoint must be removed immediately"
        );
        assert!(
            !snap2
                .effective_policy
                .endpoints
                .iter()
                .any(|e| e.id == "native:jp-2")
        );
        let (_, mode_ovr, targets) = driver2.last_applied().unwrap();
        assert_eq!(mode_ovr, Some(RoutingMode::GlobalProxy));
        assert_eq!(
            targets.get("PROXY").map(String::as_str),
            Some("native:hk-1")
        );
    }

    #[tokio::test]
    async fn tun_enabled_recreate_and_startup_failure_rollback() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver.clone())
            .await
            .unwrap();

        // 1. Start with tun_enabled = false (mixed only).
        let b_false = LocalProxyBaseline {
            policy: enabled_policy(false, true),
            source: "gui".to_owned(),
            updated_unix_ms: 1,
            ..Default::default()
        };
        let r1 = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&b_false).unwrap(),
            })
            .await
            .unwrap();
        assert!(r1.ok);
        assert_eq!(r1.apply_state, "applied");
        assert_eq!(driver.active_spec().unwrap().tun_enabled, false);

        // 2. Inject tun_enabled = true startup failure -> rolls back to previous tun_enabled = false spec!
        driver.set_fail_tun_start(true);
        let b_true = LocalProxyBaseline {
            policy: enabled_policy(true, true),
            source: "gui".to_owned(),
            updated_unix_ms: 2,
            ..Default::default()
        };
        let r_fail = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&b_true).unwrap(),
            })
            .await
            .unwrap();
        assert!(!r_fail.ok);
        assert_eq!(r_fail.apply_state, "failed");
        assert!(
            r_fail
                .last_apply_error
                .as_deref()
                .unwrap_or_default()
                .contains("rolled back")
        );
        assert_ne!(
            r_fail.applied_effective_revision_sha256,
            r_fail.desired_effective_revision_sha256
        );
        assert!(driver.is_standalone_running());
        assert_eq!(driver.active_spec().unwrap().tun_enabled, false);

        // 3. Clear injected error -> tun_enabled: false -> true succeeds, then true -> false recreates cleanly.
        driver.set_fail_tun_start(false);
        let r_true = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&b_true).unwrap(),
            })
            .await
            .unwrap();
        assert!(r_true.ok);
        assert_eq!(r_true.apply_state, "applied");
        assert_eq!(driver.active_spec().unwrap().tun_enabled, true);

        let r_back = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&b_false).unwrap(),
            })
            .await
            .unwrap();
        assert!(r_back.ok);
        assert_eq!(r_back.apply_state, "applied");
        assert_eq!(driver.active_spec().unwrap().tun_enabled, false);
        assert!(driver.start_calls().len() >= 4);

        // 4. First-time start with tun_enabled = true + mixed_enabled = true fails -> falls back to Degraded no_tun!
        let temp2 = tempfile::tempdir().unwrap();
        let driver2 = Arc::new(MockDriver::default());
        driver2.set_fail_tun_start(true);
        let mgr2 =
            DeviceProxyManager::start_with_driver(test_config(temp2.path()), driver2.clone())
                .await
                .unwrap();
        let r_deg = mgr2
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&b_true).unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(r_deg.apply_state, "degraded");
        assert!(driver2.is_standalone_running());
        assert_eq!(driver2.active_spec().unwrap().tun_enabled, false);
    }

    #[tokio::test]
    async fn controller_authority_and_revocations_purge_ospf_cache_and_block_resurrection() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver)
            .await
            .unwrap();

        let ospf_exit = sample_native_exit("native:corp-hk", "net-corp", "Corp", "pbk-old", "aa11");
        let self_exit =
            sample_native_exit("native:home-jp", "net-home", "Home", "pbk-home", "bb22");
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![
                DiscoveredMeshExit {
                    spec: ospf_exit.clone(),
                    ad_generation: 100,
                },
                DiscoveredMeshExit {
                    spec: self_exit.clone(),
                    ad_generation: 100,
                },
            ],
            ..Default::default()
        })
        .await;
        assert_eq!(
            mgr.snapshot().await.unwrap().visible_native_endpoints.len(),
            2
        );

        // Controller declares net-corp authoritative and revokes native:corp-hk.
        let payload = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 1,
            authoritative_network_ids: vec!["net-corp".to_owned()],
            revoked_endpoint_ids: vec!["native:corp-hk".to_owned()],
            managed_native_endpoints: Vec::new(),
            ..Default::default()
        }
        .with_computed_revision();
        mgr.sync_from_controller(SyncDeviceProxyStateRequest {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 1,
            controller_revision_sha256: payload.controller_revision_sha256.clone(),
            payload_json: serde_json::to_vec(&payload).unwrap(),
            check_only: false,
            rule_sets: Vec::new(),
        })
        .await
        .unwrap();

        let snap = mgr.snapshot().await.unwrap();
        assert_eq!(snap.visible_native_endpoints.len(), 1);
        assert_eq!(snap.visible_native_endpoints[0].id, "native:home-jp");

        // Offline member reconnects and re-gossips revoked exit with higher generation: MUST NOT resurrect!
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: ospf_exit,
                ad_generation: 999,
            }],
            ..Default::default()
        })
        .await;
        let snap_after = mgr.snapshot().await.unwrap();
        assert_eq!(snap_after.visible_native_endpoints.len(), 1);
        assert_eq!(snap_after.visible_native_endpoints[0].id, "native:home-jp");
    }

    #[tokio::test]
    async fn ospf_cache_ignores_zero_peers_and_stale_records_and_honors_withdrawals() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver)
            .await
            .unwrap();

        let exit_v20 = sample_native_exit("native:home-1", "net-home", "Home", "pbk-20", "2020");
        let exit_v10 = sample_native_exit("native:home-1", "net-home", "Home", "pbk-10", "1010");

        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: exit_v20.clone(),
                ad_generation: 20,
            }],
            ..Default::default()
        })
        .await;

        // Zero peers / empty snapshot MUST NOT delete cached exit.
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: false,
            native_proxy_exits: Vec::new(),
            withdrawn_native_exits: Vec::new(),
            ..Default::default()
        })
        .await;
        assert_eq!(
            mgr.snapshot().await.unwrap().visible_native_endpoints.len(),
            1
        );

        // Stale lower-generation ad and stale withdrawal (<= 20) MUST be ignored.
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: exit_v10.clone(),
                ad_generation: 10,
            }],
            withdrawn_native_exits: vec![NativeProxyExitWithdrawal {
                service_id: "native:home-1".to_owned(),
                withdrawn_generation: 20,
                withdrawn_unix_ms: 100,
            }],
            ..Default::default()
        })
        .await;
        let snap_mid = mgr.snapshot().await.unwrap();
        assert_eq!(snap_mid.visible_native_endpoints.len(), 1);
        assert_eq!(
            snap_mid.visible_native_endpoints[0]
                .native_l3
                .as_ref()
                .unwrap()
                .reality_public_key,
            "pbk-20"
        );

        // Newer withdrawal (21 > 20) immediately deletes the cached exit.
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: Vec::new(),
            withdrawn_native_exits: vec![NativeProxyExitWithdrawal {
                service_id: "native:home-1".to_owned(),
                withdrawn_generation: 21,
                withdrawn_unix_ms: 200,
            }],
            ..Default::default()
        })
        .await;
        assert!(
            mgr.snapshot()
                .await
                .unwrap()
                .visible_native_endpoints
                .is_empty()
        );

        // Old ad (20 < 21) cannot resurrect withdrawn exit.
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: exit_v20,
                ad_generation: 20,
            }],
            ..Default::default()
        })
        .await;
        assert!(
            mgr.snapshot()
                .await
                .unwrap()
                .visible_native_endpoints
                .is_empty()
        );
    }

    #[tokio::test]
    async fn sync_seq_monotonicity_idempotency_and_conflict_rejection() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver)
            .await
            .unwrap();

        // Unknown schema_version rejected.
        let bad_schema = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: 1,
                sync_seq: 1,
                controller_revision_sha256: "rev".to_owned(),
                payload_json: b"{}".to_vec(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(!bad_schema.accepted);

        let p5 = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 5,
            authoritative_network_ids: vec!["net-a".to_owned()],
            ..Default::default()
        }
        .with_computed_revision();
        let r5 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 5,
                controller_revision_sha256: p5.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&p5).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(r5.accepted);
        assert_eq!(r5.accepted_sync_seq, 5);

        // Out-of-order sync_seq < current rejected.
        let p4 = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 4,
            ..Default::default()
        }
        .with_computed_revision();
        let r4 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 4,
                controller_revision_sha256: p4.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&p4).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(!r4.accepted);
        assert_eq!(r4.accepted_sync_seq, 5);

        // Same sync_seq + same revision accepted idempotently.
        let r5_dup = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 5,
                controller_revision_sha256: p5.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&p5).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(r5_dup.accepted);

        // Same sync_seq + different revision rejected.
        let p5_conflict = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 5,
            authoritative_network_ids: vec!["net-different".to_owned()],
            ..Default::default()
        }
        .with_computed_revision();
        let r5_conflict = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 5,
                controller_revision_sha256: p5_conflict.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&p5_conflict).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(!r5_conflict.accepted);

        // check_only accurately reports need_full_payload.
        let check_hit = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 5,
                controller_revision_sha256: p5.controller_revision_sha256.clone(),
                payload_json: Vec::new(),
                check_only: true,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(check_hit.accepted);
        assert!(!check_hit.need_full_payload);

        let check_miss = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 6,
                controller_revision_sha256: "next-rev".to_owned(),
                payload_json: Vec::new(),
                check_only: true,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(!check_miss.accepted);
        assert!(check_miss.need_full_payload);
    }

    #[tokio::test]
    async fn mixed_inbound_bind_error_surfaces_degraded_and_error_message() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        driver.set_mixed_inbound_error(Some(
            "mixed inbound bind failed on port 7890: Address already in use".to_owned(),
        ));
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver)
            .await
            .unwrap();

        let resp = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(false, true),
                    source: "gui".to_owned(),
                    updated_unix_ms: 1,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(resp.apply_state, "degraded");
        assert!(
            resp.last_apply_error
                .as_deref()
                .unwrap_or_default()
                .contains("7890")
        );
        assert_ne!(
            resp.applied_effective_revision_sha256,
            resp.desired_effective_revision_sha256
        );
    }

    #[tokio::test]
    async fn controller_scope_change_clears_controller_state_but_keeps_local_and_ospf_cache() {
        let temp = tempfile::tempdir().unwrap();
        let machine_id = Uuid::new_v4();
        let scope_acct_a = compute_controller_scope(
            &["udp://127.0.0.1:22020/acctA".to_owned()],
            None,
            machine_id,
        );
        let scope_acct_b = compute_controller_scope(
            &["udp://127.0.0.1:22020/acctB".to_owned()],
            None,
            machine_id,
        );
        assert_ne!(scope_acct_a, scope_acct_b);
        assert_eq!(compute_controller_scope(&[], None, machine_id), None);

        // Start bound to Account A.
        let mut cfg_a = test_config(temp.path());
        cfg_a.controller_scope = scope_acct_a.clone();
        let mgr_a = DeviceProxyManager::start_with_driver(cfg_a, Arc::new(MockDriver::default()))
            .await
            .unwrap();
        mgr_a
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(false, true),
                    mode_override: Some(RoutingMode::GlobalProxy),
                    source: "gui".to_owned(),
                    updated_unix_ms: 10,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        mgr_a
            .inject_mesh_snapshot(AggregatedMeshTopology {
                has_running_mesh_instance: true,
                native_proxy_exits: vec![DiscoveredMeshExit {
                    spec: sample_native_exit("native:self-1", "net-self", "Self", "pbk-s", "0102"),
                    ad_generation: 5,
                }],
                ..Default::default()
            })
            .await;
        let payload_a = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 3,
            remote_override_enabled: true,
            remote_policy: Some(enabled_policy(false, false)),
            managed_native_endpoints: vec![sample_native_exit(
                "native:ctrl-a",
                "net-ctrl",
                "Ctrl",
                "pbk-ca",
                "cc01",
            )],
            ..Default::default()
        }
        .with_computed_revision();
        mgr_a
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 3,
                controller_revision_sha256: payload_a.controller_revision_sha256.clone(),
                payload_json: serde_json::to_vec(&payload_a).unwrap(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        let snap_a = mgr_a.snapshot().await.unwrap();
        assert!(!snap_a.remote_override_enabled);
        assert!(
            snap_a
                .visible_native_endpoints
                .iter()
                .any(|e| e.id == "native:ctrl-a")
        );
        drop(mgr_a);

        // Restart bound to Account B on same controller URL -> controller_state cleared,
        // local_baseline and self-managed OSPF cache preserved!
        let mut cfg_b = test_config(temp.path());
        cfg_b.controller_scope = scope_acct_b.clone();
        let mgr_b = DeviceProxyManager::start_with_driver(cfg_b, Arc::new(MockDriver::default()))
            .await
            .unwrap();
        let snap_b = mgr_b.snapshot().await.unwrap();
        assert_eq!(snap_b.controller_scope, scope_acct_b);
        assert!(!snap_b.remote_override_enabled);
        assert_eq!(snap_b.accepted_sync_seq, 0);
        assert!(snap_b.has_local_baseline);
        assert_eq!(snap_b.effective_policy.mode, RoutingMode::GlobalProxy);
        assert_eq!(snap_b.visible_native_endpoints.len(), 1);
        assert_eq!(snap_b.visible_native_endpoints[0].id, "native:self-1");
    }

    #[tokio::test]
    async fn headless_policy_file_mode_consumes_and_preserves_self_managed_ospf_exits() {
        let temp = tempfile::tempdir().unwrap();
        let policy_path = temp.path().join("policy.json");
        std::fs::write(
            &policy_path,
            serde_json::to_vec_pretty(&enabled_policy(false, true)).unwrap(),
        )
        .unwrap();

        let mut cfg = test_config(temp.path());
        cfg.controller_scope = None;
        cfg.policy_file_override = Some(policy_path);
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
            .await
            .unwrap();

        assert!(driver.is_standalone_running());
        let initial = mgr.snapshot().await.unwrap();
        assert_eq!(
            initial.local_baseline.as_ref().unwrap().source,
            "policy_file"
        );

        let ospf_exit = sample_native_exit("native:lab-hk", "net-lab", "Lab", "pbk-lab", "abcd");
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: ospf_exit,
                ad_generation: 42,
            }],
            ..Default::default()
        })
        .await;

        // Stop mesh -> exit MUST remain in effective policy & cache!
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: false,
            native_proxy_exits: Vec::new(),
            ..Default::default()
        })
        .await;
        let snap = mgr.snapshot().await.unwrap();
        assert!(
            snap.effective_policy
                .endpoints
                .iter()
                .any(|e| e.id == "native:lab-hk")
        );
        assert!(
            snap.effective_policy.groups[0]
                .candidates
                .contains(&"native:lab-hk".to_owned())
        );
        assert!(driver.is_standalone_running());
    }

    #[tokio::test]
    async fn android_mobile_coordinated_pending_ack_and_hot_apply() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = test_config(temp.path());
        cfg.mobile_vpn_coordinated = true;
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
            .await
            .unwrap();

        // Enabling proxy on Android starts LOCAL_PROXY_INSTANCE_ID in Host/Core
        // and marks Pending for platform VPN coordination.
        let r1 = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(true, true),
                    source: "gui".to_owned(),
                    updated_unix_ms: 1,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(r1.apply_state, "pending");
        assert!(
            driver.is_standalone_running(),
            "DeviceProxyManager must start LOCAL_PROXY_INSTANCE_ID on Android so mobile_vpn sees it"
        );

        // Android VPN service attaches tun_fd and reports VPN applied.
        mgr.notify_android_vpn_applied(r1.desired_effective_revision_sha256.clone(), None)
            .await
            .unwrap();
        let snap1 = mgr.snapshot().await.unwrap();
        assert_eq!(snap1.apply_state, DeviceProxyApplyState::Applied);
        assert_eq!(
            snap1.applied_effective_revision_sha256,
            r1.desired_effective_revision_sha256
        );

        // Changing routing mode without altering MobileProxyHints hot-applies immediately!
        let mut p2 = enabled_policy(true, true);
        p2.mode = RoutingMode::GlobalProxy;
        let r2 = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: p2,
                    source: "gui".to_owned(),
                    updated_unix_ms: 2,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(r2.apply_state, "applied");
        assert_eq!(
            r2.applied_effective_revision_sha256,
            r2.desired_effective_revision_sha256
        );

        // Changing a hard MobileProxyHint (bypass_lan) keeps LOCAL_PROXY_INSTANCE_ID running
        // without recreating it and marks Pending for Android ACTION_RECONFIGURE.
        let mut p3 = enabled_policy(true, true);
        p3.mode = RoutingMode::GlobalProxy;
        p3.bypass_lan = !p3.bypass_lan;
        let r3 = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: p3,
                    source: "gui".to_owned(),
                    updated_unix_ms: 3,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(r3.apply_state, "pending");
        assert!(driver.is_standalone_running());
        assert_eq!(
            driver.start_calls().len(),
            1,
            "hard hint change on Android must not stop/recreate LOCAL_PROXY_INSTANCE_ID"
        );

        // Disabling proxy stops LOCAL_PROXY_INSTANCE_ID and waits for VPN teardown ack.
        let mut p4 = enabled_policy(true, true);
        p4.enabled = false;
        let r4 = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: p4,
                    source: "gui".to_owned(),
                    updated_unix_ms: 4,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(r4.apply_state, "pending");
        assert!(!driver.is_standalone_running());
        mgr.notify_android_vpn_applied(r4.desired_effective_revision_sha256.clone(), None)
            .await
            .unwrap();
        let snap4 = mgr.snapshot().await.unwrap();
        assert_eq!(snap4.apply_state, DeviceProxyApplyState::Applied);
    }

    #[tokio::test]
    async fn initial_paused_prevents_startup_restore_from_starting_standalone_proxy() {
        let temp = tempfile::tempdir().unwrap();

        // Persist an enabled local baseline first.
        {
            let mut cfg = test_config(temp.path());
            cfg.mobile_vpn_coordinated = true;
            let driver = Arc::new(MockDriver::default());
            let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
                .await
                .unwrap();
            mgr.save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(true, true),
                    source: "gui".to_owned(),
                    updated_unix_ms: 1,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
            assert!(driver.is_standalone_running());
        }

        // Cold-start with initial_paused = true: must NOT start standalone proxy.
        let mut paused_cfg = test_config(temp.path());
        paused_cfg.mobile_vpn_coordinated = true;
        paused_cfg.initial_paused = true;
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(paused_cfg, driver.clone())
            .await
            .unwrap();

        assert!(
            !driver.is_standalone_running(),
            "initial_paused=true must prevent startup_restore from starting standalone proxy"
        );
        assert!(driver.start_calls().is_empty());
        let snap = mgr.snapshot().await.unwrap();
        assert!(snap.effective_policy.enabled);
        assert_eq!(snap.apply_state, DeviceProxyApplyState::Pending);
        assert!(snap.applied_effective_revision_sha256.is_empty());
    }

    #[tokio::test]
    async fn suspend_and_resume_mobile_runtime_reset_hints_and_restart_pending() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = test_config(temp.path());
        cfg.mobile_vpn_coordinated = true;
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
            .await
            .unwrap();

        let save = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(true, true),
                    source: "gui".to_owned(),
                    updated_unix_ms: 1,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert!(driver.is_standalone_running());
        mgr.notify_android_vpn_applied(save.desired_effective_revision_sha256.clone(), None)
            .await
            .unwrap();
        assert_eq!(
            mgr.snapshot().await.unwrap().apply_state,
            DeviceProxyApplyState::Applied
        );

        let mut sub = mgr.subscribe_state_changes();
        let gen_before_suspend = *sub.borrow_and_update();

        // Suspend stops standalone proxy, clears applied state/hints, and notifies listeners.
        mgr.suspend_mobile_runtime().await.unwrap();
        assert!(!driver.is_standalone_running());
        let snap_suspended = mgr.snapshot().await.unwrap();
        assert_eq!(snap_suspended.apply_state, DeviceProxyApplyState::Pending);
        assert!(snap_suspended.applied_effective_revision_sha256.is_empty());
        assert!(snap_suspended.state_generation > gen_before_suspend);

        // Resume restarts standalone proxy and MUST stay Pending (never stale Applied).
        let gen_before_resume = snap_suspended.state_generation;
        mgr.resume_mobile_runtime().await.unwrap();
        assert!(driver.is_standalone_running());
        assert_eq!(driver.start_calls().len(), 2);
        let snap_resumed = mgr.snapshot().await.unwrap();
        assert_eq!(snap_resumed.apply_state, DeviceProxyApplyState::Pending);
        assert!(snap_resumed.applied_effective_revision_sha256.is_empty());
        assert!(snap_resumed.state_generation > gen_before_resume);

        // Subsequent VPN applied ack transitions cleanly back to Applied.
        mgr.notify_android_vpn_applied(
            snap_resumed.desired_effective_revision_sha256.clone(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            mgr.snapshot().await.unwrap().apply_state,
            DeviceProxyApplyState::Applied
        );
    }

    #[tokio::test]
    async fn notify_android_vpn_applied_refuses_applied_when_enabled_but_stopped_or_paused() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = test_config(temp.path());
        cfg.mobile_vpn_coordinated = true;
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(cfg, driver.clone())
            .await
            .unwrap();

        let save = mgr
            .save_local_baseline(SaveLocalProxyBaselineRequest {
                baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                    policy: enabled_policy(true, true),
                    source: "gui".to_owned(),
                    updated_unix_ms: 1,
                    ..Default::default()
                })
                .unwrap(),
            })
            .await
            .unwrap();
        assert!(driver.is_standalone_running());

        // Simulate external instance teardown (e.g. shutdown_all_instances) leaving driver stopped.
        driver.stop_standalone().await.unwrap();
        assert!(!driver.is_standalone_running());

        mgr.notify_android_vpn_applied(save.desired_effective_revision_sha256.clone(), None)
            .await
            .unwrap();
        let snap = mgr.snapshot().await.unwrap();
        assert_eq!(
            snap.apply_state,
            DeviceProxyApplyState::Pending,
            "notify_android_vpn_applied must NOT mark Applied when enabled && !is_standalone_running()"
        );
        assert_ne!(
            snap.applied_effective_revision_sha256,
            save.desired_effective_revision_sha256
        );

        // Also verify paused runtime refuses Applied even with matching revision.
        mgr.suspend_mobile_runtime().await.unwrap();
        mgr.notify_android_vpn_applied(save.desired_effective_revision_sha256.clone(), None)
            .await
            .unwrap();
        let snap_paused = mgr.snapshot().await.unwrap();
        assert_eq!(snap_paused.apply_state, DeviceProxyApplyState::Pending);
        assert!(snap_paused.applied_effective_revision_sha256.is_empty());

        // Explicit errors must still surface as Failed.
        mgr.notify_android_vpn_applied(
            save.desired_effective_revision_sha256.clone(),
            Some("vpn_reconfigure_failed".to_owned()),
        )
        .await
        .unwrap();
        let snap_err = mgr.snapshot().await.unwrap();
        assert_eq!(snap_err.apply_state, DeviceProxyApplyState::Failed);
        assert_eq!(
            snap_err.last_apply_error.as_deref(),
            Some("vpn_reconfigure_failed")
        );
    }

    #[tokio::test]
    async fn controller_sync_ingests_ruleset_blobs_and_reports_missing_ruleset_tags() {
        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver.clone())
            .await
            .unwrap();

        let cn_domain_payload = b"full:baidu.com\n+.qq.com\n".to_vec();
        let cn_domain_sha = hex_encode(&Sha256::digest(&cn_domain_payload));
        let cn_ip_payload = b"114.114.114.0/24\n".to_vec();
        let cn_ip_sha = hex_encode(&Sha256::digest(&cn_ip_payload));

        let mut local_policy = enabled_policy(false, true);
        local_policy.dns.rules.clear();
        local_policy.rule_sets = vec![
            vela_routing::RuleSetSpec {
                tag: "geosite-cn".to_owned(),
                format: vela_routing::RuleSetFormat::PlainDomain,
                sha256: Some(cn_domain_sha.clone()),
                enabled: true,
                ..Default::default()
            },
            vela_routing::RuleSetSpec {
                tag: "geoip-cn".to_owned(),
                format: vela_routing::RuleSetFormat::PlainIpCidr,
                sha256: Some(cn_ip_sha.clone()),
                enabled: true,
                ..Default::default()
            },
        ];
        mgr.save_local_baseline(SaveLocalProxyBaselineRequest {
            baseline_json: serde_json::to_vec(&LocalProxyBaseline {
                policy: local_policy,
                source: "gui".to_owned(),
                updated_unix_ms: 1,
                ..Default::default()
            })
            .unwrap(),
        })
        .await
        .unwrap();

        let payload = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 1,
            ..Default::default()
        }
        .with_computed_revision();
        let payload_bytes = serde_json::to_vec(&payload).unwrap();

        // 1. Initial sync without blobs reports both tags missing.
        let r1 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 1,
                controller_revision_sha256: payload.controller_revision_sha256.clone(),
                payload_json: payload_bytes.clone(),
                check_only: false,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(r1.accepted);
        assert_eq!(
            r1.missing_ruleset_tags,
            vec!["geosite-cn".to_owned(), "geoip-cn".to_owned()]
        );

        // 2. check_only reflects the same missing tags.
        let chk = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 1,
                controller_revision_sha256: payload.controller_revision_sha256.clone(),
                payload_json: Vec::new(),
                check_only: true,
                rule_sets: Vec::new(),
            })
            .await
            .unwrap();
        assert!(chk.accepted);
        assert!(!chk.need_full_payload);
        assert_eq!(
            chk.missing_ruleset_tags,
            vec!["geosite-cn".to_owned(), "geoip-cn".to_owned()]
        );

        // 3. Follow-up idempotent sync supplies valid geosite-cn + bad sha256 geoip-cn.
        let r2 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 1,
                controller_revision_sha256: payload.controller_revision_sha256.clone(),
                payload_json: Vec::new(),
                check_only: false,
                rule_sets: vec![
                    vela_proto::api::manage::RuleSetBlobRef {
                        tag: "geosite-cn".to_owned(),
                        sha256: cn_domain_sha,
                        payload: cn_domain_payload,
                        format: "plain_domain".to_owned(),
                    },
                    vela_proto::api::manage::RuleSetBlobRef {
                        tag: "geoip-cn".to_owned(),
                        sha256: "wrong-sha".to_owned(),
                        payload: cn_ip_payload.clone(),
                        format: "plain_ip_cidr".to_owned(),
                    },
                ],
            })
            .await
            .unwrap();
        assert!(r2.accepted);
        assert_eq!(r2.missing_ruleset_tags, vec!["geoip-cn".to_owned()]);
        assert_eq!(
            driver.last_applied_ruleset_tags(),
            vec!["geosite-cn".to_owned()]
        );

        // 4. Delivering valid geoip-cn clears missing_ruleset_tags and forwards both to driver.
        let r3 = mgr
            .sync_from_controller(SyncDeviceProxyStateRequest {
                schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
                sync_seq: 1,
                controller_revision_sha256: payload.controller_revision_sha256.clone(),
                payload_json: Vec::new(),
                check_only: false,
                rule_sets: vec![vela_proto::api::manage::RuleSetBlobRef {
                    tag: "geoip-cn".to_owned(),
                    sha256: cn_ip_sha,
                    payload: cn_ip_payload,
                    format: "plain_ip_cidr".to_owned(),
                }],
            })
            .await
            .unwrap();
        assert!(r3.accepted);
        assert!(r3.missing_ruleset_tags.is_empty());
        assert_eq!(
            driver.last_applied_ruleset_tags(),
            vec!["geoip-cn".to_owned(), "geosite-cn".to_owned()]
        );
    }

    #[cfg(feature = "proxy-compat")]
    #[tokio::test]
    async fn refresh_local_sources_and_test_local_rule_preserve_overrides_and_stale_on_error() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let temp = tempfile::tempdir().unwrap();
        let driver = Arc::new(MockDriver::default());
        let mgr = DeviceProxyManager::start_with_driver(test_config(temp.path()), driver.clone())
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_sub = Arc::new(AtomicBool::new(false));
        let fail_sub_srv = fail_sub.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let fail_flag = fail_sub_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    match path {
                        "/sub.yaml" => {
                            if fail_flag.load(Ordering::Acquire) {
                                let _ = sock
                                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            }
                            let yaml = concat!(
                                "proxies:\n",
                                "  - name: HK-Node-1\n",
                                "    type: trojan\n",
                                "    server: 198.51.100.20\n",
                                "    port: 443\n",
                                "    password: secret\n",
                                "proxy-groups:\n",
                                "  - name: PROXY\n",
                                "    type: select\n",
                                "    proxies:\n",
                                "      - HK-Node-1\n",
                                "rules:\n",
                                "  - DOMAIN-SUFFIX,example.org,PROXY\n",
                                "  - MATCH,PROXY\n",
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                yaml.len(),
                                yaml
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/cn.txt" => {
                            let body = "full:baidu.com\n+.qq.com\n";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        // Inject a visible native exit to verify subscription refresh injects it into PROXY group.
        mgr.ruleset_store().set_allow_loopback_for_test(true);
        mgr.inject_mesh_snapshot(AggregatedMeshTopology {
            has_running_mesh_instance: true,
            native_proxy_exits: vec![DiscoveredMeshExit {
                spec: sample_native_exit("native:hk-exit", "net-home", "Home", "pbk-hk", "aa01"),
                ad_generation: 10,
            }],
            ..Default::default()
        })
        .await;

        let mut policy = enabled_policy(false, true);
        policy.override_rules = vec![vela_routing::RuleSpec {
            id: "ovr-corp".to_owned(),
            name: "Keep Override".to_owned(),
            enabled: true,
            matcher: vela_routing::RuleMatch {
                domain_suffix: vec!["corp.internal".to_owned()],
                ..Default::default()
            },
            target: "DIRECT".to_owned(),
            ..Default::default()
        }];
        policy.rule_sets = vec![vela_routing::RuleSetSpec {
            tag: "geosite-cn".to_owned(),
            format: vela_routing::RuleSetFormat::PlainDomain,
            url: Some(format!("http://{addr}/cn.txt")),
            enabled: true,
            ..Default::default()
        }];
        policy.subscriptions = vec![vela_routing::SubscriptionSourceSpec {
            id: "sub-main".to_owned(),
            name: "MainSub".to_owned(),
            url: format!("http://{addr}/sub.yaml"),
            enabled: true,
            format: "clash".to_owned(),
            rule_mode: vela_routing::SubscriptionRuleMode::FullProfile,
            update_interval_secs: 60,
            ..Default::default()
        }];
        mgr.save_local_baseline_value(LocalProxyBaseline {
            policy,
            source: "gui".to_owned(),
            updated_unix_ms: 1,
            ..Default::default()
        })
        .await
        .unwrap();

        let refresh = mgr.refresh_local_sources(None, None).await.unwrap();
        assert_eq!(refresh.refreshed_subscriptions, 1);
        assert_eq!(refresh.refreshed_rulesets, 1);
        assert_eq!(refresh.policy.override_rules.len(), 1);
        assert_eq!(refresh.policy.override_rules[0].id, "ovr-corp");
        assert!(
            refresh
                .policy
                .endpoints
                .iter()
                .any(|e| e.name == "HK-Node-1")
        );
        let proxy_group = refresh
            .policy
            .groups
            .iter()
            .find(|g| g.name == "PROXY")
            .unwrap();
        assert!(
            proxy_group
                .candidates
                .contains(&"native:hk-exit".to_owned()),
            "visible native exit must be injected into FullProfile PROXY group"
        );

        // Periodic due check skips freshly-refreshed subscription (update_interval_secs = 60).
        let due_skipped = mgr.run_due_subscription_refreshes_once().await;
        assert_eq!(due_skipped, 0);

        // Failing refresh preserves existing endpoints and records last_error.
        fail_sub.store(true, Ordering::Release);
        let failed = mgr
            .refresh_local_sources(None, Some("sub-main".to_owned()))
            .await
            .unwrap();
        assert_eq!(failed.refreshed_subscriptions, 0);
        assert!(!failed.warnings.is_empty());
        assert!(
            failed
                .policy
                .endpoints
                .iter()
                .any(|e| e.name == "HK-Node-1"),
            "stale subscription endpoints must survive fetch error"
        );
        assert!(failed.policy.subscriptions[0].last_error.is_some());

        // Dry-run rule test uses cached geosite-cn rule-set & override rule.
        let mut test_policy = failed.policy.clone();
        test_policy.rules.insert(
            0,
            vela_routing::RuleSpec {
                id: "r-cn".to_owned(),
                name: "CN Direct".to_owned(),
                enabled: true,
                matcher: vela_routing::RuleMatch {
                    rule_set: vec!["geosite-cn".to_owned()],
                    ..Default::default()
                },
                target: "DIRECT".to_owned(),
                ..Default::default()
            },
        );
        let res_cn = mgr
            .test_local_rule(LocalRuleTestReq {
                policy: Some(test_policy.clone()),
                domain: Some("www.qq.com".to_owned()),
                dst_port: Some(443),
                proto: Some("tcp".to_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(res_cn.decision, "direct");
        assert_eq!(res_cn.used_cached_rulesets, vec!["geosite-cn".to_owned()]);
        assert!(res_cn.missing_rulesets.is_empty());

        let res_overseas = mgr
            .test_local_rule(LocalRuleTestReq {
                policy: Some(test_policy),
                domain: Some("docs.example.org".to_owned()),
                dst_port: Some(443),
                proto: Some("tcp".to_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(res_overseas.decision, "endpoint");
        assert_eq!(res_overseas.outbound_name.as_deref(), Some("HK-Node-1"));
        assert_eq!(res_overseas.group_chain, vec!["PROXY".to_owned()]);

        srv.abort();
    }
}
