//! Per-instance unified proxy routing, sing-box-style DnsRouter, FakeIP L3 NAT,
//! and optional `vela-proxy-compat` (`proxy-compat` feature) runtime bridge.

use std::collections::{BTreeMap, HashMap, VecDeque};
#[cfg(feature = "reality")]
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
#[cfg(feature = "proxy-compat")]
use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(feature = "proxy-compat")]
use std::sync::atomic::AtomicUsize;
#[cfg(all(not(feature = "reality"), feature = "proxy-compat"))]
use std::sync::atomic::Ordering;
#[cfg(feature = "reality")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
#[cfg(feature = "reality")]
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vela_core::{
    config::PeerId,
    host::packet::HostPacket,
    instance::{CorePacketPlane, PacketRouteAction, PacketRouteHook, PacketRouteHookRegistration},
    packet::ZCPacket,
};
use vela_routing::{
    BuiltinBypassContext, CompiledRuleSet, ConnectionMeta, DnsRouter, FakeIpL3Nat,
    FastPolicyDecision, FlowKey, L3RewriteAction, OutboundKind, PolicyRouter, ProxyPolicyBundle,
    RoutingMode, SniffedProtocol, sniff_ip_packet,
};
#[cfg(feature = "web-client")]
use vela_routing::{DEFAULT_MAX_RULESET_BYTES, RuleSetData, RuleSetFormat, verify_sha256};

use crate::common::{config::ConfigLoader as _, global_ctx::ArcGlobalCtx};

#[cfg(feature = "proxy-compat")]
use vela_proxy_compat::stack::{CompatNetStack, CompatOutboundTarget, CompatStackConfig};

use super::dns_upstream::UnifiedDnsUpstreamResolver;
use super::ruleset_store::{RuleSetStore, effective_ruleset_specs};
use super::tc_nat::TcNatRuntime;
use super::udp_direct::UdpDirectRelay;

#[derive(Clone, Debug)]
struct ExitEnforcementEntry {
    report: vela_proto::web::ExitEnforcementReport,
    #[cfg(feature = "reality")]
    instance_seq: u64,
}

static EXIT_ENFORCEMENT_INSTALL_ONCE: Once = Once::new();
#[cfg(feature = "reality")]
static NEXT_EXIT_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
static EXIT_ENFORCEMENT_REGISTRY: Lazy<RwLock<BTreeMap<String, ExitEnforcementEntry>>> =
    Lazy::new(|| RwLock::new(BTreeMap::new()));
static PROXY_HOST_STATE_DIR: Lazy<RwLock<Option<PathBuf>>> = Lazy::new(|| RwLock::new(None));
#[cfg(feature = "reality")]
static PROXY_HOST_MACHINE_ID: Lazy<RwLock<Option<uuid::Uuid>>> = Lazy::new(|| RwLock::new(None));
static LOCAL_PROXY_CONTROLLERS: Lazy<DashMap<uuid::Uuid, Arc<ProxyPlaneController>>> =
    Lazy::new(DashMap::new);
static DEVICE_PROXY_READINESS_WAITER: Lazy<
    Mutex<Option<tokio::sync::oneshot::Sender<Result<(), String>>>>,
> = Lazy::new(|| Mutex::new(None));
#[cfg(feature = "reality")]
static EXIT_SERVICE_LOCKS: Lazy<DashMap<String, Arc<tokio::sync::Mutex<()>>>> =
    Lazy::new(DashMap::new);
#[cfg(feature = "reality")]
static ACTIVE_EXIT_SERVERS: Lazy<DashMap<String, (u64, Arc<vela_reality::NativeL3ExitServer>)>> =
    Lazy::new(DashMap::new);
#[cfg(feature = "reality")]
static NATIVE_EXIT_STATE_FILE_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub(crate) fn set_proxy_host_identity(state_dir: Option<PathBuf>, machine_id: Option<uuid::Uuid>) {
    if let Some(dir) = state_dir {
        *PROXY_HOST_STATE_DIR.write() = Some(dir);
    }
    #[cfg(feature = "reality")]
    if let Some(id) = machine_id {
        *PROXY_HOST_MACHINE_ID.write() = Some(id);
    }
    #[cfg(not(feature = "reality"))]
    let _ = machine_id;
}

pub(crate) fn exit_enforcement_reports() -> Vec<vela_proto::web::ExitEnforcementReport> {
    EXIT_ENFORCEMENT_REGISTRY
        .read()
        .values()
        .map(|entry| entry.report.clone())
        .collect()
}

pub(crate) fn install_exit_enforcement_provider() {
    #[cfg(feature = "web-client")]
    EXIT_ENFORCEMENT_INSTALL_ONCE.call_once(|| {
        vela_core::management::set_exit_enforcement_provider(Arc::new(exit_enforcement_reports));
    });
    #[cfg(not(feature = "web-client"))]
    let _ = &EXIT_ENFORCEMENT_INSTALL_ONCE;
}

#[cfg(feature = "reality")]
fn record_exit_enforcement(
    service_id: String,
    revocation_epoch: u64,
    state: &str,
    last_error: Option<String>,
    instance_seq: u64,
    require_matching_seq: bool,
) {
    {
        let mut guard = EXIT_ENFORCEMENT_REGISTRY.write();
        if require_matching_seq {
            if let Some(existing) = guard.get(&service_id) {
                if existing.instance_seq != instance_seq {
                    return;
                }
            }
        }
        guard.insert(
            service_id.clone(),
            ExitEnforcementEntry {
                report: vela_proto::web::ExitEnforcementReport {
                    service_id,
                    revocation_epoch,
                    state: state.to_owned(),
                    last_error,
                },
                instance_seq,
            },
        );
    }
    #[cfg(feature = "web-client")]
    vela_core::management::notify_exit_enforcement_changed();
}

pub(crate) fn register_device_proxy_readiness_waiter()
-> tokio::sync::oneshot::Receiver<Result<(), String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    *DEVICE_PROXY_READINESS_WAITER.lock() = Some(tx);
    rx
}

pub(crate) fn notify_device_proxy_ready(result: Result<(), String>) {
    if let Some(tx) = DEVICE_PROXY_READINESS_WAITER.lock().take() {
        let _ = tx.send(result);
    }
}

pub(crate) fn get_local_proxy_controller(inst_id: uuid::Uuid) -> Option<Arc<ProxyPlaneController>> {
    LOCAL_PROXY_CONTROLLERS
        .get(&inst_id)
        .map(|entry| entry.value().clone())
}

#[cfg_attr(not(feature = "management-rpc"), allow(dead_code))]
pub(crate) fn query_local_proxy_runtime(
    inst_id: uuid::Uuid,
    include_connections: bool,
) -> Option<vela_routing::ProxyRuntimeSnapshot> {
    let controller = get_local_proxy_controller(inst_id)?;
    Some(controller.query_runtime_snapshot(include_connections))
}

#[cfg_attr(not(feature = "management-rpc"), allow(dead_code))]
pub(crate) async fn trigger_local_proxy_probe(
    inst_id: uuid::Uuid,
    group_name: Option<&str>,
    endpoint_id: Option<&str>,
) -> Option<Vec<vela_routing::EndpointRuntimeSnapshot>> {
    let controller = get_local_proxy_controller(inst_id)?;
    Some(controller.trigger_probe(group_name, endpoint_id).await)
}

pub(crate) async fn apply_policy_to_local_proxy_controller(
    inst_id: uuid::Uuid,
    bundle: ProxyPolicyBundle,
    mode_override: Option<RoutingMode>,
    selected_group_targets: &BTreeMap<String, String>,
) -> Result<(String, Result<(), String>), String> {
    apply_policy_to_local_proxy_controller_with_rulesets(
        inst_id,
        bundle,
        mode_override,
        selected_group_targets,
        None,
    )
    .await
}

#[cfg_attr(not(feature = "management-rpc"), allow(dead_code))]
pub(crate) async fn apply_policy_to_local_proxy_controller_with_rulesets(
    inst_id: uuid::Uuid,
    bundle: ProxyPolicyBundle,
    mode_override: Option<RoutingMode>,
    selected_group_targets: &BTreeMap<String, String>,
    compiled_rule_sets: Option<&HashMap<String, Arc<CompiledRuleSet>>>,
) -> Result<(String, Result<(), String>), String> {
    let controller = get_local_proxy_controller(inst_id).ok_or_else(|| {
        format!("local proxy plane controller is not ready for instance {inst_id}")
    })?;
    if let Some(sets) = compiled_rule_sets {
        controller.merge_compiled_rule_sets(sets);
    }
    Ok(controller
        .apply_policy_bundle_with_overrides(bundle, mode_override, selected_group_targets)
        .await)
}

#[cfg(feature = "reality")]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

pub(super) struct ProxyPlaneRuntime {
    global_ctx: ArcGlobalCtx,
    #[allow(dead_code)]
    cancel: CancellationToken,
    tc_nat: Arc<TcNatRuntime>,
    state: Mutex<Option<ActiveProxyPlane>>,
}

#[cfg(feature = "reality")]
struct ActiveExitServerHandle {
    service_id: String,
    revocation_epoch: u64,
    instance_seq: u64,
    server: Arc<vela_reality::NativeL3ExitServer>,
    extra_tasks: Vec<tokio::task::JoinHandle<()>>,
}

struct ActiveProxyPlane {
    inst_id: uuid::Uuid,
    is_local_proxy: bool,
    controller: Arc<ProxyPlaneController>,
    _hook_guard: PacketRouteHookRegistration,
    #[cfg(feature = "reality")]
    exit_handle: Option<ActiveExitServerHandle>,
}

pub(crate) struct ProxyPlaneController {
    global_ctx: ArcGlobalCtx,
    #[cfg_attr(not(feature = "proxy-compat"), allow(dead_code))]
    is_local_proxy: bool,
    packet_plane: Arc<CorePacketPlane>,
    tc_nat: Arc<TcNatRuntime>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    l3_nat: Arc<FakeIpL3Nat>,
    udp_direct: Arc<UdpDirectRelay>,
    #[cfg(feature = "reality")]
    native_l3: Arc<vela_reality::NativeL3ClientPool>,
    #[cfg(feature = "reality")]
    native_l3_exit: Option<Arc<vela_reality::NativeL3ExitServer>>,
    ruleset_store: Arc<RuleSetStore>,
    rule_sets: Mutex<HashMap<String, Arc<CompiledRuleSet>>>,
    reload_lock: tokio::sync::Mutex<()>,
    in_flight_resolves: Arc<Mutex<std::collections::HashSet<(String, bool)>>>,
    proxy_underlay: Mutex<(Vec<IpAddr>, Vec<String>)>,
    peer_id_cache: DashMap<IpAddr, (PeerId, Instant)>,
    #[cfg(feature = "proxy-compat")]
    compat_stack: Mutex<Option<CompatNetStack>>,
    #[cfg(feature = "proxy-compat")]
    compat_mtu: AtomicUsize,
    #[cfg(feature = "proxy-compat")]
    cancel: CancellationToken,
    #[cfg(feature = "proxy-compat")]
    mixed_inbound: tokio::sync::Mutex<
        Option<(
            vela_routing::LocalInboundConfig,
            vela_proxy_compat::MixedInboundServer,
        )>,
    >,
}

#[cfg(feature = "proxy-compat")]
struct RuntimeMeshStreamDialer {
    dns: Arc<DnsRouter>,
    #[cfg(feature = "reality")]
    native_l3: Arc<vela_reality::NativeL3ClientPool>,
}

#[cfg(feature = "proxy-compat")]
impl RuntimeMeshStreamDialer {
    fn new(
        dns: Arc<DnsRouter>,
        #[cfg(feature = "reality")] native_l3: Arc<vela_reality::NativeL3ClientPool>,
    ) -> Self {
        Self {
            dns,
            #[cfg(feature = "reality")]
            native_l3,
        }
    }
}

#[cfg(feature = "proxy-compat")]
#[async_trait]
impl vela_proxy_compat::MeshStreamDialer for RuntimeMeshStreamDialer {
    async fn dial_native(
        &self,
        endpoint_id: &str,
        target: &vela_proxy_compat::TargetAddr,
    ) -> anyhow::Result<vela_proxy_compat::BoxedTransport> {
        #[cfg(feature = "reality")]
        {
            let l4_target = match target {
                vela_proxy_compat::TargetAddr::Ip(ip, port) => {
                    vela_reality::NativeL4Target::Ip(SocketAddr::new(*ip, *port))
                }
                vela_proxy_compat::TargetAddr::Domain(host, port) => {
                    vela_reality::NativeL4Target::Domain(host.clone(), *port)
                }
            };
            let stream = self
                .native_l3
                .open_l4_stream(endpoint_id, l4_target, Duration::from_secs(10))
                .await?;
            Ok(Box::new(stream))
        }
        #[cfg(not(feature = "reality"))]
        {
            let _ = (endpoint_id, target);
            anyhow::bail!("native L4 stream dialer requires reality feature")
        }
    }

    async fn dial_mesh(
        &self,
        target: &vela_proxy_compat::TargetAddr,
        resolved_ip: Option<IpAddr>,
    ) -> anyhow::Result<vela_proxy_compat::BoxedTransport> {
        let (ip, port) = match target {
            vela_proxy_compat::TargetAddr::Ip(ip, port) => (*ip, *port),
            vela_proxy_compat::TargetAddr::Domain(host, port) => {
                let ip = if let Some(ip) = resolved_ip {
                    ip
                } else {
                    let mut ips = self.dns.resolve_real_ips(host, false).await;
                    if ips.is_empty() {
                        ips = self.dns.resolve_real_ips(host, true).await;
                    }
                    ips.into_iter()
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("mesh domain '{host}' did not resolve"))?
                };
                (ip, *port)
            }
        };
        let dst_addr = SocketAddr::new(ip, port);

        #[cfg(feature = "smoltcp")]
        if let Some(packet_plane) = super::mesh_topology_bridge::find_mesh_packet_plane(ip) {
            match packet_plane
                .data_plane_tcp_connect(dst_addr, Duration::from_secs(8))
                .await
            {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(err) => {
                    let kind = err.kind();
                    if cfg!(target_os = "android")
                        || matches!(
                            kind,
                            vela_core::gateway::DataPlaneErrorKind::ConnectionRefused
                                | vela_core::gateway::DataPlaneErrorKind::DeadlineExceeded
                        )
                    {
                        return Err(anyhow::anyhow!(
                            "in-process mesh TCP connect to {dst_addr} failed ({kind:?}): {err}"
                        ));
                    }
                    tracing::debug!(
                        target: "vela::proxy_plane",
                        %dst_addr,
                        ?kind,
                        %err,
                        "in-process mesh data-plane TCP connect falling back to OS socket"
                    );
                }
            }
        } else if cfg!(target_os = "android") {
            return Err(anyhow::anyhow!(
                "no active mesh packet plane owns {dst_addr}; refusing raw OS socket fallback on Android"
            ));
        }

        if cfg!(target_os = "android") {
            return Err(anyhow::anyhow!(
                "in-process mesh TCP dialer unavailable for {dst_addr} on Android"
            ));
        }

        let stream = tokio::time::timeout(
            Duration::from_secs(8),
            tokio::net::TcpStream::connect(dst_addr),
        )
        .await
        .map_err(|_| anyhow::anyhow!("mesh TCP connect to {dst_addr} timed out"))??;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

impl ProxyPlaneRuntime {
    pub(super) fn new(
        global_ctx: ArcGlobalCtx,
        cancel: CancellationToken,
        tc_nat: Arc<TcNatRuntime>,
    ) -> Self {
        Self {
            global_ctx,
            cancel,
            tc_nat,
            state: Mutex::new(None),
        }
    }

    pub(super) async fn start(&self, packet_plane: Arc<CorePacketPlane>) -> anyhow::Result<()> {
        install_exit_enforcement_provider();
        let inst_id = self.global_ctx.get_id();
        let is_local_proxy = super::mesh_topology_bridge::is_local_proxy_instance(&self.global_ctx);
        let router = Arc::new(PolicyRouter::new());
        let dns = Arc::new(DnsRouter::new());
        #[cfg(all(feature = "magic-dns", feature = "tun"))]
        dns.set_magic_dns_upstream(Some(Arc::new(
            crate::instance::dns_server::process_bridge::ProcessMagicDnsUpstream,
        )));
        let l3_nat = Arc::new(FakeIpL3Nat::new());

        // Populate built-in mesh & underlay anti-loop context from both this instance and
        // any live Mesh instances registered in the process-wide `MeshTopologyBridge`.
        let initial_ctx = build_merged_bypass_context(&self.global_ctx, &[], &[]);
        dns.update_magic_dns_zones(initial_ctx.magic_dns_zones.clone());
        router.update_bypass_context(initial_ctx);

        // Lightweight dual-stack UDP direct NAT relay so mobile/desktop 0.0.0.0/0 & ::/0 TUNs
        // forward direct UDP (QUIC, voice, games) natively without dropping.
        let (udp_tx, mut udp_rx) = mpsc::channel::<Vec<u8>>(2048);
        let udp_direct = Arc::new(UdpDirectRelay::new_with_cancel(udp_tx, self.cancel.clone()));
        {
            let pp = packet_plane.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = udp_rx.recv() => {
                            let Some(raw) = maybe else { break; };
                            pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&raw));
                        }
                    }
                }
            });
        }

        // Pure-L3 REALITY outbound client pool (zero mesh coupling, zero second virtual subnet).
        #[cfg(feature = "reality")]
        let native_l3 = {
            let (l3_tx, mut l3_rx) = mpsc::channel::<vela_reality::L3InboundPacket>(4096);
            let pool = Arc::new(vela_reality::NativeL3ClientPool::new(l3_tx));
            let pp = packet_plane.clone();
            let nat = l3_nat.clone();
            let router_rx = router.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = l3_rx.recv() => {
                            let Some(in_pkt) = maybe else { break; };
                            router_rx.record_traffic(
                                &in_pkt.endpoint_id,
                                0,
                                in_pkt.payload.len() as u64,
                            );
                            let mut raw = in_pkt.payload;
                            let vnet_offset = if in_pkt.flags.is_vnet_gso() { 10usize } else { 0usize };
                            if raw.len() > vnet_offset {
                                let _ = nat.rewrite_inbound(&mut raw[vnet_offset..]);
                            }
                            let mut host_pkt = HostPacket::copy_from_payload(&raw);
                            if in_pkt.flags.is_vnet_gso() {
                                host_pkt.set_vnet_gso(true);
                            }
                            let _ = pp.send_inbound_to_nic(host_pkt).await;
                        }
                    }
                }
            });
            pool
        };

        #[cfg(feature = "reality")]
        dns.set_upstream_resolver(Some(Arc::new(UnifiedDnsUpstreamResolver::new_with_native(
            router.clone(),
            Some(native_l3.clone()),
        ))));
        #[cfg(not(feature = "reality"))]
        dns.set_upstream_resolver(Some(Arc::new(UnifiedDnsUpstreamResolver::new(
            router.clone(),
        ))));

        // Pure-L3 REALITY exit server when running with a `reality://...?mode=l3` listener.
        #[cfg(feature = "reality")]
        let exit_handle = match start_native_l3_exit_server(
            &self.global_ctx,
            &packet_plane,
            &self.cancel,
        )
        .await
        {
            Ok(handle) => handle,
            Err(err) => {
                if is_local_proxy {
                    notify_device_proxy_ready(Err(err.clone()));
                }
                return Err(anyhow::anyhow!(err));
            }
        };
        #[cfg(feature = "reality")]
        let native_l3_exit = exit_handle.as_ref().map(|h| h.server.clone());

        #[cfg(feature = "proxy-compat")]
        let initial_compat_mtu = {
            let flag_mtu = self.global_ctx.get_flags().mtu as usize;
            if (1280..=9000).contains(&flag_mtu) {
                flag_mtu
            } else {
                CompatStackConfig::default().mtu
            }
        };

        let ruleset_state_dir = PROXY_HOST_STATE_DIR
            .read()
            .clone()
            .or_else(|| crate::common::resolve_proxy_state_dir(None, None).ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let ruleset_store = Arc::new(RuleSetStore::new(ruleset_state_dir));

        let controller = Arc::new(ProxyPlaneController {
            global_ctx: self.global_ctx.clone(),
            is_local_proxy,
            packet_plane: packet_plane.clone(),
            tc_nat: self.tc_nat.clone(),
            router: router.clone(),
            dns: dns.clone(),
            l3_nat,
            udp_direct,
            #[cfg(feature = "reality")]
            native_l3,
            #[cfg(feature = "reality")]
            native_l3_exit,
            ruleset_store,
            rule_sets: Mutex::new(HashMap::new()),
            reload_lock: tokio::sync::Mutex::new(()),
            in_flight_resolves: Arc::new(Mutex::new(std::collections::HashSet::new())),
            proxy_underlay: Mutex::new((Vec::new(), Vec::new())),
            peer_id_cache: DashMap::new(),
            #[cfg(feature = "proxy-compat")]
            compat_stack: Mutex::new(None),
            #[cfg(feature = "proxy-compat")]
            compat_mtu: AtomicUsize::new(initial_compat_mtu),
            #[cfg(feature = "proxy-compat")]
            cancel: self.cancel.clone(),
            #[cfg(feature = "proxy-compat")]
            mixed_inbound: tokio::sync::Mutex::new(None),
        });

        let hook_guard = packet_plane
            .install_packet_route_hook(controller.clone())
            .await;

        // Subscribe to process-wide `MeshTopologyBridge` AND `PolicyRouter` state transitions so
        // anti-loop context, MagicDNS zones, and the Linux eBPF dataplane stay synchronized in real time.
        {
            let ctrl = controller.clone();
            let cancel = self.cancel.clone();
            let mut topo_rx = super::mesh_topology_bridge::subscribe();
            let mut router_rx = router.subscribe_changes();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = topo_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                            ctrl.refresh_bypass_context_from_bridge();
                            ctrl.sync_linux_bpf_dataplane().await;
                        }
                        res = router_rx.changed() => {
                            if res.is_err() {
                                break;
                            }
                            if ctrl.router.is_enabled() {
                                ctrl.tc_nat
                                    .attach_unified_dataplane(
                                        ctrl.router.clone(),
                                        ctrl.dns.clone(),
                                        #[cfg(feature = "reality")]
                                        Some(ctrl.native_l3.clone()),
                                        true,
                                    )
                                    .await;
                            }
                            ctrl.sync_linux_bpf_dataplane().await;
                        }
                    }
                }
            });
        }

        // Background periodic rule-set refresh: warm up missing remote rule-sets shortly after
        // startup (once policy & mixed inbound are online), then check every 30 minutes against
        // each spec's `update_interval_secs` and atomically reload DnsRouter + PolicyRouter + eBPF.
        {
            let ctrl = controller.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(8)) => {
                        ctrl.refresh_due_rulesets_and_reload(false).await;
                    }
                }
                let mut tick = tokio::time::interval(Duration::from_secs(30 * 60));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tick.tick() => {
                            ctrl.refresh_due_rulesets_and_reload(false).await;
                        }
                    }
                }
            });
        }

        if is_local_proxy {
            #[cfg(feature = "web-client")]
            vela_core::management::register_proxy_policy_handler(inst_id, controller.clone());
            LOCAL_PROXY_CONTROLLERS.insert(inst_id, controller.clone());
        }

        *self.state.lock() = Some(ActiveProxyPlane {
            inst_id,
            is_local_proxy,
            controller,
            _hook_guard: hook_guard,
            #[cfg(feature = "reality")]
            exit_handle,
        });

        if is_local_proxy {
            notify_device_proxy_ready(Ok(()));
        }

        Ok(())
    }

    pub(super) async fn shutdown(&self) {
        let active = self.state.lock().take();
        if let Some(active) = active {
            if active.is_local_proxy {
                #[cfg(feature = "web-client")]
                vela_core::management::unregister_proxy_policy_handler(active.inst_id);
                LOCAL_PROXY_CONTROLLERS.remove(&active.inst_id);
            }
            #[cfg(feature = "proxy-compat")]
            if let Some((_, srv)) = active.controller.mixed_inbound.lock().await.take() {
                srv.shutdown();
            }
            active
                .controller
                .packet_plane
                .set_local_native_proxy_exit_ad(None);
            #[cfg(feature = "reality")]
            {
                if let Some(exit_handle) = active.exit_handle {
                    for task in &exit_handle.extra_tasks {
                        task.abort();
                    }
                    // Wait for all active TCP lanes, inline L4 forwarders, and UDP sessions to
                    // exit and release sockets BEFORE reporting stopped enforcement state.
                    let service_lock = EXIT_SERVICE_LOCKS
                        .entry(exit_handle.service_id.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                        .clone();
                    let _service_guard = service_lock.lock().await;
                    exit_handle.server.shutdown_and_wait().await;
                    ACTIVE_EXIT_SERVERS.remove_if(&exit_handle.service_id, |_, v| {
                        v.0 == exit_handle.instance_seq
                    });
                    record_exit_enforcement(
                        exit_handle.service_id,
                        exit_handle.revocation_epoch,
                        "stopped",
                        None,
                        exit_handle.instance_seq,
                        true,
                    );
                }
                active.controller.native_l3.shutdown_and_wait().await;
            }
            active.controller.packet_plane.clear_packet_route_hook();
        }
    }

    #[allow(dead_code)]
    pub(super) fn is_enabled(&self) -> bool {
        self.state
            .lock()
            .as_ref()
            .is_some_and(|a| a.controller.router.is_enabled())
    }

    #[allow(dead_code)]
    pub(super) fn hijack_port_53(&self) -> bool {
        self.state
            .lock()
            .as_ref()
            .is_some_and(|a| a.controller.router.hijack_port_53())
    }

    #[allow(dead_code)]
    pub(super) fn disallowed_applications(&self) -> Vec<String> {
        self.state
            .lock()
            .as_ref()
            .map(|a| {
                a.controller
                    .router
                    .bundle_snapshot()
                    .disallowed_applications
            })
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub(super) fn direct_bypass_cidrs(&self) -> Vec<String> {
        self.state
            .lock()
            .as_ref()
            .map(|a| effective_direct_bypass_cidrs(&a.controller.router.bundle_snapshot()))
            .unwrap_or_default()
    }
}

fn effective_direct_bypass_cidrs(bundle: &ProxyPolicyBundle) -> Vec<String> {
    if bundle.direct_bypass_cidrs.is_empty() {
        return Vec::new();
    }
    let fakeip_active = bundle.dns.mode == vela_routing::DnsMode::FakeIp;
    if !fakeip_active {
        return bundle.direct_bypass_cidrs.clone();
    }
    #[cfg(all(feature = "management-rpc", feature = "tun"))]
    {
        let mut holes = Vec::new();
        for srv in &bundle.dns.servers {
            if let vela_routing::DnsServerSpec::FakeIp {
                inet4_range,
                inet6_range,
                ..
            } = srv
            {
                if !inet4_range.trim().is_empty() {
                    holes.push(inet4_range.clone());
                }
                if !inet6_range.trim().is_empty() {
                    holes.push(inet6_range.clone());
                }
            }
        }
        crate::instance::factory::mobile_tun::subtract_cidrs_from_list(
            &bundle.direct_bypass_cidrs,
            &holes,
        )
    }
    #[cfg(not(all(feature = "management-rpc", feature = "tun")))]
    {
        bundle.direct_bypass_cidrs.clone()
    }
}

impl ProxyPlaneController {
    fn refresh_bypass_context_from_bridge(&self) {
        let (extra_ips, extra_domains) = self.proxy_underlay.lock().clone();
        let ctx = build_merged_bypass_context(&self.global_ctx, &extra_ips, &extra_domains);
        self.dns.update_magic_dns_zones(ctx.magic_dns_zones.clone());
        self.router.update_bypass_context(ctx);
    }

    async fn sync_linux_bpf_dataplane(&self) {
        let (extra_ips, extra_domains) = self.proxy_underlay.lock().clone();
        let ctx = build_merged_bypass_context(&self.global_ctx, &extra_ips, &extra_domains);
        let bundle = self.router.bundle_snapshot();
        let direct_cidrs = effective_direct_bypass_cidrs(&bundle);
        let (fakeip_v4, fakeip_v6) = self.dns.fakeip_ranges();
        let dns_mode = self.dns.mode();
        let bpf_ip_plan = self.router.extract_bpf_ip_policy();
        let snap = self.router.runtime_snapshot(false);
        self.tc_nat
            .sync_unified_dataplane(super::tc_nat::UnifiedDataplaneSyncInput {
                mesh_cidrs: ctx.mesh_cidrs,
                direct_cidrs,
                local_host_ips: Vec::new(),
                fakeip_v4,
                fakeip_v6,
                dns_mode,
                default_group: bundle.default_group,
                bpf_ip_plan,
                snapshot: snap,
            })
            .await;
    }

    #[cfg_attr(not(feature = "management-rpc"), allow(dead_code))]
    pub(crate) fn merge_compiled_rule_sets(
        &self,
        compiled: &HashMap<String, Arc<CompiledRuleSet>>,
    ) {
        if compiled.is_empty() {
            return;
        }
        let mut sets = self.rule_sets.lock();
        for (tag, rs) in compiled {
            sets.insert(tag.clone(), Arc::clone(rs));
        }
    }

    async fn refresh_due_rulesets_and_reload(&self, force: bool) {
        if !self.router.is_enabled() {
            return;
        }
        let bundle = self.router.bundle_snapshot();
        let specs = effective_ruleset_specs(&bundle);
        if !specs
            .iter()
            .any(|s| s.enabled && s.url.as_deref().is_some_and(|u| !u.trim().is_empty()))
        {
            return;
        }
        let local_proxy_addr: Option<SocketAddr> = {
            #[cfg(feature = "proxy-compat")]
            {
                let guard = self.mixed_inbound.lock().await;
                guard.as_ref().and_then(|(cfg, srv)| {
                    if !cfg.auth_username.is_empty() || !cfg.auth_password.is_empty() {
                        return None;
                    }
                    srv.bound_addrs()
                        .iter()
                        .copied()
                        .find(|a| a.is_ipv4())
                        .or_else(|| srv.bound_addrs().first().copied())
                        .map(|a| {
                            if a.ip().is_unspecified() {
                                if a.is_ipv6() {
                                    SocketAddr::new(
                                        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                                        a.port(),
                                    )
                                } else {
                                    SocketAddr::new(
                                        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                                        a.port(),
                                    )
                                }
                            } else {
                                a
                            }
                        })
                })
            }
            #[cfg(not(feature = "proxy-compat"))]
            {
                None
            }
        };
        let (updated, errors) = self
            .ruleset_store
            .refresh_due_rulesets_with_proxy(&specs, force, local_proxy_addr)
            .await;
        for err in errors {
            tracing::warn!(target: "vela::proxy_plane", "{err}");
        }
        if updated == 0 {
            return;
        }
        let _reload_guard = self.reload_lock.lock().await;
        if !self.router.is_enabled() {
            return;
        }
        // Re-snapshot the latest bundle AFTER multi-second network downloads so background
        // rule-set refreshes never revert concurrent policy/mode/group mutations.
        let latest_bundle = self.router.bundle_snapshot();
        let latest_specs = effective_ruleset_specs(&latest_bundle);
        let (resolved, _) = self.ruleset_store.resolve_for_specs(&latest_specs);
        let merged = {
            let mut sets = self.rule_sets.lock();
            sets.extend(resolved);
            sets.clone()
        };
        let (extra_ips, extra_domains) = self.proxy_underlay.lock().clone();
        let merged_ctx = build_merged_bypass_context(&self.global_ctx, &extra_ips, &extra_domains);
        let prev_fakeip_ranges = self.dns.fakeip_ranges();
        self.dns.apply_config_compiled(
            latest_bundle.dns.clone(),
            &merged,
            &merged_ctx.underlay_domains,
        );
        if self.dns.fakeip_ranges() != prev_fakeip_ranges {
            self.l3_nat.clear();
        }
        self.router.apply_bundle_compiled(latest_bundle, &merged);
        self.sync_linux_bpf_dataplane().await;
        tracing::info!(
            target: "vela::proxy_plane",
            updated_rulesets = updated,
            "atomically reloaded DnsRouter, PolicyRouter, and eBPF dataplane after rule-set refresh"
        );
    }

    #[cfg(feature = "proxy-compat")]
    fn ensure_compat_stack<R>(&self, f: impl FnOnce(&CompatNetStack) -> R) -> Option<R> {
        // CompatNetStack is lazily spawned ONLY when a packet actually arrives on TUN
        // (e.g., local host traffic via policy routing table 20260, dual-NIC LAN forwarding,
        // or TCP/53 DNS). Single-arm LAN traffic handled by TC-BPF TPROXY never hits TUN
        // and therefore incurs zero CompatNetStack overhead.
        let mut guard = self.compat_stack.lock();
        let stack = guard.get_or_insert_with(|| {
            let (tx_ret, mut rx_ret) = mpsc::channel::<bytes::BytesMut>(1024);
            let pp = self.packet_plane.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = rx_ret.recv() => {
                            let Some(raw) = maybe else { break; };
                            if !pp.send_inbound_to_nic(HostPacket::from_nic_bytes_mut(raw)).await {
                                break;
                            }
                        }
                    }
                }
            });
            let stack_cfg = CompatStackConfig {
                tx_headroom: HostPacket::nic_payload_offset(),
                mtu: self.compat_mtu.load(Ordering::Relaxed),
                ..CompatStackConfig::default()
            };
            CompatNetStack::spawn_with_dialer(
                stack_cfg,
                self.dns.clone(),
                Some(self.router.clone()),
                Some(Arc::new(RuntimeMeshStreamDialer::new(
                    self.dns.clone(),
                    #[cfg(feature = "reality")]
                    self.native_l3.clone(),
                ))),
                tx_ret,
            )
        });
        Some(f(stack))
    }

    #[inline]
    async fn resolve_peer_id_cached(&self, peer_ip: IpAddr) -> Option<PeerId> {
        let now = Instant::now();
        if let Some(entry) = self.peer_id_cache.get(&peer_ip) {
            if entry.1 > now {
                return Some(entry.0);
            }
        }
        let peer_id = self.packet_plane.resolve_peer_id_by_ip(peer_ip).await?;
        self.peer_id_cache
            .insert(peer_ip, (peer_id, now + Duration::from_secs(5)));
        Some(peer_id)
    }

    #[cfg(feature = "proxy-compat")]
    #[inline]
    fn compat_stack_has_relay(
        &self,
        src: IpAddr,
        dst: IpAddr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        self.compat_stack
            .lock()
            .as_ref()
            .is_some_and(|s| s.has_tcp_relay(src, dst, src_port, dst_port))
    }

    #[cfg(feature = "proxy-compat")]
    fn feed_compat_packet(&self, packet: HostPacket, target: CompatOutboundTarget) -> bool {
        if !packet.is_vnet_gso() {
            return self
                .ensure_compat_stack(|s| s.try_feed_bytes(packet.into_payload_bytes(), target))
                .unwrap_or(false);
        }
        // Linux IFF_VNET_HDR GSO super-packet: split into MTU segments so external compat stack
        // never silently drops bulk TCP/UDP traffic.
        let mut segs = VecDeque::new();
        vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
        let mut ok = !segs.is_empty();
        self.ensure_compat_stack(|s| {
            for seg in segs {
                if !s.try_feed_bytes(bytes::Bytes::copy_from_slice(seg.payload()), target.clone()) {
                    ok = false;
                }
            }
        });
        ok
    }

    async fn reconcile_mixed_inbound(&self) -> Result<(), String> {
        let enabled = self.router.is_enabled();
        let desired = self.router.bundle_snapshot().local_inbound;
        let effective =
            resolve_effective_mixed_inbound_config(enabled, &desired, cfg!(target_os = "android"));

        #[cfg(feature = "proxy-compat")]
        {
            let mut guard = self.mixed_inbound.lock().await;

            let Some(effective) = effective else {
                if let Some((_, old)) = guard.take() {
                    old.shutdown();
                }
                return Ok(());
            };

            if let Some((cur_cfg, _)) = guard.as_ref() {
                if *cur_cfg == effective {
                    return Ok(());
                }
            }
            if let Some((_, old)) = guard.take() {
                old.shutdown();
            }
            match vela_proxy_compat::MixedInboundServer::start_with_mesh_dialer(
                effective.clone(),
                self.router.clone(),
                self.dns.clone(),
                Some(Arc::new(RuntimeMeshStreamDialer::new(
                    self.dns.clone(),
                    #[cfg(feature = "reality")]
                    self.native_l3.clone(),
                ))),
            )
            .await
            {
                Ok(srv) => {
                    *guard = Some((effective, srv));
                    Ok(())
                }
                Err(err) => {
                    let msg = format!(
                        "mixed inbound bind failed on port {}: {}",
                        effective.mixed_port, err
                    );
                    tracing::warn!(
                        port = effective.mixed_port,
                        allow_lan = effective.allow_lan,
                        ?err,
                        "failed to start mixed HTTP/SOCKS5 inbound listener"
                    );
                    Err(msg)
                }
            }
        }
        #[cfg(not(feature = "proxy-compat"))]
        {
            if let Some(effective) = effective {
                return Err(format!(
                    "mixed inbound bind failed on port {}: proxy-compat feature is disabled",
                    effective.mixed_port
                ));
            }
            Ok(())
        }
    }
}

fn resolve_effective_mixed_inbound_config(
    enabled: bool,
    desired: &vela_routing::LocalInboundConfig,
    is_android: bool,
) -> Option<vela_routing::LocalInboundConfig> {
    if !enabled {
        return None;
    }
    if is_android {
        let has_inbound_auth =
            !desired.auth_username.is_empty() || !desired.auth_password.is_empty();
        let system_http_proxy_enabled =
            desired.system_http_proxy == Some(true) && !has_inbound_auth;
        let effective_mixed_enabled = desired.mixed_enabled || system_http_proxy_enabled;
        if !effective_mixed_enabled {
            return None;
        }
        let effective_port = if desired.mixed_port == 0 {
            7890
        } else {
            desired.mixed_port
        };
        let effective_allow_lan = if desired.mixed_enabled {
            desired.allow_lan
        } else {
            false
        };
        return Some(vela_routing::LocalInboundConfig {
            mixed_enabled: true,
            mixed_port: effective_port,
            allow_lan: effective_allow_lan,
            auth_username: desired.auth_username.clone(),
            auth_password: desired.auth_password.clone(),
            system_http_proxy: desired.system_http_proxy,
        });
    }
    if !desired.mixed_enabled || desired.mixed_port == 0 {
        return None;
    }
    Some(desired.clone())
}

#[cfg(feature = "proxy-compat")]
#[inline]
fn is_local_proxy_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == std::net::Ipv4Addr::new(172, 19, 0, 2),
        IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2),
    }
}

#[async_trait]
impl PacketRouteHook for ProxyPlaneController {
    async fn intercept_outbound(
        &self,
        mut packet: HostPacket,
        source: IpAddr,
        destination: IpAddr,
    ) -> (Option<HostPacket>, PacketRouteAction) {
        // 0. Standalone pure-L3 REALITY exit server return path:
        //    WAN -> TC-BPF DNAT -> Exit TUN (dst in 100.127.0.0/16 or fd7e:5645:4c41:e000::/64)
        //    -> restore client's original local TUN IP -> back down owning client's REALITY lane.
        #[cfg(feature = "reality")]
        if let Some(exit_srv) = &self.native_l3_exit {
            if is_native_l3_exit_slot_ip(destination) {
                if packet.is_vnet_gso() && packet.payload().len() > u16::MAX as usize {
                    let mut segs = VecDeque::new();
                    vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
                    let mut any = false;
                    for seg in segs {
                        if exit_srv
                            .dispatch_return_packet_async(
                                vela_reality::L3FrameFlags::RAW_IP,
                                seg.payload().to_vec(),
                            )
                            .await
                        {
                            any = true;
                        }
                    }
                    if any {
                        return (None, PacketRouteAction::Consumed);
                    }
                } else {
                    let flags = if packet.is_vnet_gso() {
                        vela_reality::L3FrameFlags::VNET_GSO
                    } else {
                        vela_reality::L3FrameFlags::RAW_IP
                    };
                    if exit_srv
                        .dispatch_return_packet_async(flags, packet.payload().to_vec())
                        .await
                    {
                        return (None, PacketRouteAction::Consumed);
                    }
                }
            }
        }

        if !self.router.is_enabled() {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }

        // Skip virtio-net GSO header offset when inspecting IP bytes.
        let vnet_offset = if packet.is_vnet_gso() {
            10usize
        } else {
            0usize
        };
        let payload = packet.payload();
        if payload.len() <= vnet_offset {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }
        let ip_bytes = &payload[vnet_offset..];
        let (proto, src_port, dst_port) = extract_proto_and_ports(ip_bytes);

        // 1. Fast-path UDP port 53 DNS hijack (zero bundle clone, zero full packet sniff).
        if proto == 17 && dst_port == 53 && !packet.is_vnet_gso() && self.router.hijack_port_53() {
            if let Some(dns_query) = extract_udp_payload(ip_bytes) {
                let dns = self.dns.clone();
                let pp = self.packet_plane.clone();
                let q = dns_query.to_vec();
                tokio::spawn(async move {
                    if let Ok(resp) = dns.handle_wire_query(&q).await {
                        let max_udp_payload = match destination {
                            IpAddr::V4(_) => 65_507usize,
                            IpAddr::V6(_) => 65_527usize,
                        };
                        let wire_resp = if resp.len() > max_udp_payload {
                            truncate_dns_reply_tc(&resp)
                        } else {
                            resp
                        };
                        if let Some(reply_pkt) = build_udp_reply_ip_packet(
                            destination,
                            source,
                            dst_port,
                            src_port,
                            &wire_resp,
                        ) {
                            pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&reply_pkt));
                        }
                    }
                });
                return (None, PacketRouteAction::Consumed);
            }
        }

        // 1.5. TCP port 53 DNS hijack to the virtual local proxy DNS IP via CompatNetStack
        //      (speaks RFC 1035 DNS-over-TCP directly to `self.dns` instead of falling into
        //      `Direct` OS TCP connect which bypasses `tun0` and times out).
        #[cfg(feature = "proxy-compat")]
        if proto == 6
            && dst_port == 53
            && self.router.hijack_port_53()
            && is_local_proxy_dns_ip(destination)
        {
            let _ = self.feed_compat_packet(packet, CompatOutboundTarget::LocalDns);
            return (None, PacketRouteAction::Consumed);
        }

        // 1.6. Existing CompatNetStack TCP flows: once SYN established a local smoltcp relay,
        //      deliver subsequent ACK / ClientHello / data / FIN packets directly to it so
        //      first-payload SNI sniffing and re-routing inside `CompatNetStack` always see
        //      the payload and never diverge from SYN-time routing.
        #[cfg(feature = "proxy-compat")]
        if proto == 6 && self.compat_stack_has_relay(source, destination, src_port, dst_port) {
            let _ = self.feed_compat_packet(packet, CompatOutboundTarget::Direct);
            return (None, PacketRouteAction::Consumed);
        }

        let flow = FlowKey {
            proto,
            src_ip: source,
            dst_ip: destination,
            src_port,
            dst_port,
        };

        // 2. Steady-state O(1) flow-table hit: skips DNS reverse lookup, sniffer, and rule scan.
        let decision = if let Some(cached) = self.router.lookup_flow(flow) {
            cached
        } else {
            let mut domain = self.dns.lookup_domain_by_ip(destination);
            let mut sniff_protocol = None;
            if domain.is_none() && self.router.sniffer_enabled() && !packet.is_vnet_gso() {
                if let Some(sniffed) = sniff_ip_packet(ip_bytes) {
                    if sniffed.protocol != SniffedProtocol::Dns {
                        domain = sniffed.domain;
                        sniff_protocol = Some(match sniffed.protocol {
                            SniffedProtocol::Tls => "tls".to_owned(),
                            SniffedProtocol::Http => "http".to_owned(),
                            SniffedProtocol::Quic => "quic".to_owned(),
                            SniffedProtocol::Dns => "dns".to_owned(),
                        });
                    }
                }
            }
            let meta = ConnectionMeta {
                proto,
                src_ip: Some(source),
                dst_ip: Some(destination),
                src_port,
                dst_port,
                domain,
                inbound: Some("tun".to_owned()),
                sniff_protocol,
                ..Default::default()
            };
            self.router.route_fast(&meta, Some(flow))
        };

        match decision {
            FastPolicyDecision::Mesh => {
                #[cfg(feature = "proxy-compat")]
                if self.is_local_proxy && proto == 6 {
                    let _ = self.feed_compat_packet(packet, CompatOutboundTarget::Mesh);
                    return (None, PacketRouteAction::Consumed);
                }
                (Some(packet), PacketRouteAction::DefaultMesh)
            }
            FastPolicyDecision::Reject => (None, PacketRouteAction::Consumed),
            FastPolicyDecision::Direct => {
                #[cfg(feature = "proxy-compat")]
                if proto == 6 {
                    let _ = self.feed_compat_packet(packet, CompatOutboundTarget::Direct);
                    return (None, PacketRouteAction::Consumed);
                }
                if proto == 17 {
                    if !packet.is_vnet_gso() {
                        if self.udp_direct.handle_outbound_ip_packet(ip_bytes) {
                            return (None, PacketRouteAction::Consumed);
                        }
                    } else {
                        let mut segs = VecDeque::new();
                        vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
                        let mut any = false;
                        for seg in segs {
                            if self.udp_direct.handle_outbound_ip_packet(seg.payload()) {
                                any = true;
                            }
                        }
                        if any {
                            return (None, PacketRouteAction::Consumed);
                        }
                    }
                }
                if (proto == 1 || proto == 58)
                    && self.udp_direct.handle_outbound_icmp_packet(ip_bytes)
                {
                    return (None, PacketRouteAction::Consumed);
                }
                (Some(packet), PacketRouteAction::DefaultMesh)
            }
            FastPolicyDecision::Endpoint(endpoint) => match endpoint.kind {
                OutboundKind::VelaNative => {
                    // 1. Mobile Native v2 Inline-L4 fast path for TCP (zero TCP-over-TCP via smoltcp).
                    //    MUST run BEFORE `l3_nat.rewrite_outbound` so `compat_stack` receives the
                    //    original FakeIP destination, recovers the domain via `dns.lookup_domain_by_ip`,
                    //    dials Native v2 Inline-L4 by domain (remote DNS resolution on the exit),
                    //    and replies with matching FakeIP source IP directly into `tun0`.
                    #[cfg(all(
                        target_os = "android",
                        feature = "proxy-compat",
                        feature = "reality"
                    ))]
                    if proto == 6 && self.native_l3.has_endpoint(&endpoint.id) {
                        let _ = self.feed_compat_packet(
                            packet,
                            CompatOutboundTarget::Native(Arc::clone(&endpoint)),
                        );
                        return (None, PacketRouteAction::Consumed);
                    }

                    // 2. Pure-L3 native proxy_exit fast path (Linux TCP/UDP/ICMP & mobile UDP/ICMP):
                    //    if packet targets FakeIP, rewrite L3 dst in-place.
                    if self
                        .dns
                        .fakeip_pool()
                        .is_some_and(|pool| pool.contains(destination))
                    {
                        let slice = &mut packet.mut_payload()[vnet_offset..];
                        match self.l3_nat.rewrite_outbound(slice, &endpoint.id) {
                            L3RewriteAction::Rewritten { .. } | L3RewriteAction::NotFakeIp => {}
                            L3RewriteAction::NeedsResolve => {
                                // Trigger async unpolluted resolution via DnsRouter (deduplicated per
                                // `(host, want_v6)` so packet bursts never fan out into a resolve storm).
                                if let Some(host) = self.dns.lookup_domain_by_ip(destination) {
                                    let want_v6 = destination.is_ipv6();
                                    let dedup_key = (host.clone(), want_v6);
                                    if self.in_flight_resolves.lock().insert(dedup_key.clone()) {
                                        let dns = self.dns.clone();
                                        let nat = self.l3_nat.clone();
                                        let ep_id = endpoint.id.clone();
                                        let in_flight = self.in_flight_resolves.clone();
                                        tokio::spawn(async move {
                                            struct ResolveGuard {
                                                set: Arc<
                                                    Mutex<
                                                        std::collections::HashSet<(String, bool)>,
                                                    >,
                                                >,
                                                key: (String, bool),
                                            }
                                            impl Drop for ResolveGuard {
                                                fn drop(&mut self) {
                                                    self.set.lock().remove(&self.key);
                                                }
                                            }
                                            let _guard = ResolveGuard {
                                                set: in_flight,
                                                key: dedup_key,
                                            };
                                            let resolved =
                                                dns.resolve_real_ips(&host, want_v6).await;
                                            if let Some(first) = resolved.into_iter().next() {
                                                nat.insert_resolved(
                                                    destination,
                                                    &ep_id,
                                                    first,
                                                    Duration::from_secs(120),
                                                );
                                            }
                                        });
                                    }
                                }
                                return (None, PacketRouteAction::Consumed);
                            }
                        }
                    }

                    // 3. Direct pure-L3 REALITY outbound fast path (standalone proxy_exit, zero mesh coupling).
                    #[cfg(feature = "reality")]
                    if self.native_l3.has_endpoint(&endpoint.id) {
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        flow.hash(&mut hasher);
                        let flow_hash = hasher.finish();
                        if packet.is_vnet_gso() && packet.payload().len() > u16::MAX as usize {
                            let mut segs = VecDeque::new();
                            vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
                            let mut sent_bytes = 0u64;
                            for seg in segs {
                                let len = seg.payload().len() as u64;
                                if self.native_l3.try_send_packet(
                                    &endpoint.id,
                                    flow_hash,
                                    vela_reality::L3FrameFlags::RAW_IP,
                                    bytes::Bytes::copy_from_slice(seg.payload()),
                                ) {
                                    sent_bytes += len;
                                }
                            }
                            if sent_bytes > 0 {
                                self.router.record_traffic(&endpoint.id, sent_bytes, 0);
                                return (None, PacketRouteAction::Consumed);
                            }
                        } else {
                            let flags = if packet.is_vnet_gso() {
                                vela_reality::L3FrameFlags::VNET_GSO
                            } else {
                                vela_reality::L3FrameFlags::RAW_IP
                            };
                            let raw_len = packet.payload().len() as u64;
                            if self.native_l3.try_send_packet(
                                &endpoint.id,
                                flow_hash,
                                flags,
                                bytes::Bytes::copy_from_slice(packet.payload()),
                            ) {
                                self.router.record_traffic(&endpoint.id, raw_len, 0);
                                return (None, PacketRouteAction::Consumed);
                            }
                        }
                    }

                    // 2. Fallback: in-mesh legacy `proxy_exit` peer route.
                    if let Some(peer_ip) = endpoint.native_peer_ip {
                        if let Some(peer_id) = self.resolve_peer_id_cached(peer_ip).await {
                            self.router.record_traffic(
                                &endpoint.id,
                                packet.payload().len() as u64,
                                0,
                            );
                            return (
                                Some(packet),
                                PacketRouteAction::RouteToPeer {
                                    peer_id,
                                    is_exit_node: true,
                                },
                            );
                        }
                    }
                    (Some(packet), PacketRouteAction::DefaultMesh)
                }
                OutboundKind::External => {
                    #[cfg(feature = "proxy-compat")]
                    if endpoint.external.is_some() {
                        if proto == 6 {
                            let _ = self.feed_compat_packet(
                                packet,
                                CompatOutboundTarget::External(Arc::clone(&endpoint)),
                            );
                            return (None, PacketRouteAction::Consumed);
                        }
                        // Fast-reject QUIC (UDP/443) for TCP-only external outbounds with ICMP Port
                        // Unreachable so Chrome/OkHttp/YouTube fall back to TCP/TLS in <1ms instead
                        // of stalling 1~3s waiting for QUIC handshake timeout.
                        if proto == 17 && dst_port == 443 && !packet.is_vnet_gso() {
                            if let Some(icmp) =
                                super::udp_direct::build_icmp_port_unreachable_for_udp(ip_bytes)
                            {
                                self.packet_plane
                                    .inject_inbound_to_nic(HostPacket::copy_from_payload(&icmp));
                            }
                            return (None, PacketRouteAction::Consumed);
                        }
                    }
                    (None, PacketRouteAction::Consumed)
                }
                OutboundKind::Mesh => {
                    #[cfg(feature = "proxy-compat")]
                    if self.is_local_proxy && proto == 6 {
                        let _ = self.feed_compat_packet(packet, CompatOutboundTarget::Mesh);
                        return (None, PacketRouteAction::Consumed);
                    }
                    (Some(packet), PacketRouteAction::DefaultMesh)
                }
                OutboundKind::Direct => (Some(packet), PacketRouteAction::DefaultMesh),
                OutboundKind::Reject => (None, PacketRouteAction::Consumed),
            },
        }
    }

    fn rewrite_inbound(&self, packet: &mut ZCPacket) {
        if !self.router.is_enabled() {
            return;
        }
        let vnet_offset = if packet.is_vnet_gso() {
            10usize
        } else {
            0usize
        };
        let payload = packet.mut_payload();
        if payload.len() > vnet_offset {
            let _ = self.l3_nat.rewrite_inbound(&mut payload[vnet_offset..]);
        }
    }
}

impl ProxyPlaneController {
    pub(crate) async fn apply_policy_bundle_with_overrides(
        &self,
        bundle: ProxyPolicyBundle,
        mode_override: Option<RoutingMode>,
        selected_group_targets: &BTreeMap<String, String>,
    ) -> (String, Result<(), String>) {
        self.router.set_enabled_override(None);
        self.router.set_mode_override(mode_override);
        let (rev, mixed_res) = self.apply_policy_bundle(bundle).await;
        for (group_name, target_id) in selected_group_targets {
            let _ = self.router.select_group_target(group_name, target_id);
        }
        (rev, mixed_res)
    }

    pub(crate) async fn apply_policy_bundle(
        &self,
        bundle: ProxyPolicyBundle,
    ) -> (String, Result<(), String>) {
        let specs = effective_ruleset_specs(&bundle);
        let (disk_sets, _) = self.ruleset_store.resolve_for_specs(&specs);
        let rule_sets_snapshot = {
            let mut sets = self.rule_sets.lock();
            sets.extend(disk_sets);
            sets.clone()
        };
        let mut bootstrap_domains = Vec::new();
        let mut underlay_ips = Vec::new();
        for peer in self.global_ctx.config.get_peers() {
            if let Some(host) = peer.uri.host_str() {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    underlay_ips.push(ip);
                } else {
                    bootstrap_domains.push(host.to_owned());
                }
            }
        }
        #[cfg(feature = "reality")]
        let mut native_l3_targets = Vec::new();
        for ep in &bundle.endpoints {
            if let Some(ext) = &ep.external {
                if let Ok(ip) = ext.server.parse::<IpAddr>() {
                    underlay_ips.push(ip);
                } else if !ext.server.is_empty() {
                    bootstrap_domains.push(ext.server.clone());
                }
            }
            if let Some(l3) = &ep.native_l3 {
                for raw_ep in &l3.public_endpoints {
                    if let Some(host) = extract_endpoint_host(raw_ep) {
                        if let Ok(ip) = host.parse::<IpAddr>() {
                            underlay_ips.push(ip);
                        } else if !host.is_empty() {
                            bootstrap_domains.push(host);
                        }
                    }
                }
                #[cfg(feature = "reality")]
                if ep.enabled && ep.kind == OutboundKind::VelaNative {
                    if let (Ok(pub_key), Ok(short_id)) = (
                        vela_reality::decode_key_32(&l3.reality_public_key, "reality_public_key"),
                        vela_reality::decode_short_id(&l3.reality_short_id),
                    ) {
                        let fp = l3
                            .fingerprint
                            .as_deref()
                            .and_then(|s| vela_reality::FingerprintProfile::parse(s).ok())
                            .unwrap_or(vela_reality::FingerprintProfile::Chrome);
                        native_l3_targets.push(vela_reality::NativeL3EndpointTarget {
                            id: ep.id.clone(),
                            public_endpoints: l3.public_endpoints.clone(),
                            reality_public_key: pub_key,
                            reality_short_id: short_id,
                            reality_sni: if l3.reality_sni.is_empty() {
                                "www.microsoft.com".to_owned()
                            } else {
                                l3.reality_sni.clone()
                            },
                            reality_listen_port: if l3.reality_listen_port == 0 {
                                443
                            } else {
                                l3.reality_listen_port
                            },
                            parallel_lanes: (l3.parallel_lanes as usize).clamp(1, 8),
                            fingerprint: fp,
                        });
                    }
                }
            }
        }
        #[cfg(feature = "reality")]
        self.native_l3.sync_endpoints(native_l3_targets);
        *self.proxy_underlay.lock() = (underlay_ips.clone(), bootstrap_domains.clone());
        let merged_ctx =
            build_merged_bypass_context(&self.global_ctx, &underlay_ips, &bootstrap_domains);
        let merged_bootstrap_domains = merged_ctx.underlay_domains.clone();
        self.dns
            .update_magic_dns_zones(merged_ctx.magic_dns_zones.clone());
        self.router.update_bypass_context(merged_ctx);
        let bypass_cidrs = effective_direct_bypass_cidrs(&bundle);
        #[cfg(feature = "proxy-compat")]
        if let Some(mtu) = bundle.tun_mtu {
            if (1280..=9000).contains(&mtu) {
                self.compat_mtu.store(mtu as usize, Ordering::Relaxed);
                if let Some(stack) = self.compat_stack.lock().as_ref() {
                    stack.set_mtu(mtu as usize);
                }
            }
        }
        let prev_fakeip_ranges = self.dns.fakeip_ranges();
        self.dns.apply_config_compiled(
            bundle.dns.clone(),
            &rule_sets_snapshot,
            &merged_bootstrap_domains,
        );
        if self.dns.fakeip_ranges() != prev_fakeip_ranges {
            self.l3_nat.clear();
        }
        let new_rev = self
            .router
            .apply_bundle_compiled(bundle, &rule_sets_snapshot);
        let mixed_res = self.reconcile_mixed_inbound().await;
        self.tc_nat.update_direct_bypass_cidrs(bypass_cidrs).await;
        (new_rev, mixed_res)
    }

    #[allow(dead_code)]
    pub(crate) fn query_runtime_snapshot(
        &self,
        include_connections: bool,
    ) -> vela_routing::ProxyRuntimeSnapshot {
        self.router.runtime_snapshot(include_connections)
    }

    #[allow(dead_code)]
    pub(crate) async fn trigger_probe(
        &self,
        group_name: Option<&str>,
        endpoint_id: Option<&str>,
    ) -> Vec<vela_routing::EndpointRuntimeSnapshot> {
        // 1. Measure real end-to-end RTT for standalone pure-L3 VelaNative exits.
        #[cfg(feature = "reality")]
        {
            let bundle = self.router.bundle_snapshot();
            let native_ids: Vec<String> = bundle
                .endpoints
                .iter()
                .filter(|ep| {
                    ep.enabled
                        && ep.kind == OutboundKind::VelaNative
                        && self.native_l3.has_endpoint(&ep.id)
                        && endpoint_id.is_none_or(|want| want == ep.id)
                })
                .map(|ep| ep.id.clone())
                .collect();
            for ep_id in native_ids {
                let rtt = self
                    .native_l3
                    .measure_rtt(&ep_id, Duration::from_secs(3))
                    .await;
                let rtt_ms = rtt.map(|d| d.as_millis().min(u32::MAX as u128) as u32);
                self.router
                    .update_endpoint_health(&ep_id, rtt_ms.is_some(), rtt_ms);
            }
        }

        // 2. Measure external compatible proxy endpoints (VLESS / Trojan / SS / VMess / Hy2 / TUIC).
        #[cfg(feature = "proxy-compat")]
        {
            let scheduler = vela_routing::ProbeScheduler::new(
                self.router.clone(),
                Arc::new(vela_proxy_compat::CompatEndpointProber),
            );
            scheduler.probe_now(group_name, endpoint_id).await
        }
        #[cfg(not(feature = "proxy-compat"))]
        {
            let _ = (group_name, endpoint_id);
            self.router.runtime_snapshot(false).endpoints
        }
    }
}

#[cfg(feature = "web-client")]
#[async_trait]
impl vela_core::management::ProxyPolicyHandler for ProxyPlaneController {
    async fn sync_proxy_policy(
        &self,
        request: vela_proto::api::manage::SyncProxyPolicyRequest,
    ) -> anyhow::Result<vela_proto::api::manage::SyncProxyPolicyResponse> {
        let current_rev = self.router.active_revision();
        if request.check_only {
            let matches = !request.policy_revision_sha256.is_empty()
                && request.policy_revision_sha256 == current_rev;
            return Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
                accepted: matches,
                need_full_payload: !matches,
                active_revision_sha256: current_rev,
                error_msg: None,
            });
        }

        let bundle: ProxyPolicyBundle = serde_json::from_slice(&request.policy_bundle_json)?;
        for blob in &request.rule_sets {
            if !blob.sha256.is_empty() && !verify_sha256(&blob.payload, &blob.sha256) {
                return Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
                    accepted: false,
                    need_full_payload: false,
                    active_revision_sha256: current_rev,
                    error_msg: Some(format!("ruleset '{}' sha256 mismatch", blob.tag)),
                });
            }
        }
        let ingest_errors = self.ruleset_store.ingest_blobs(&request.rule_sets);
        if !ingest_errors.is_empty() {
            tracing::warn!(
                target: "vela::proxy_plane",
                errors = ?ingest_errors,
                "some SyncProxyPolicy rule-set blobs failed disk cache ingestion"
            );
        }
        {
            let mut sets = self.rule_sets.lock();
            for blob in &request.rule_sets {
                if blob.payload.is_empty() {
                    continue;
                }
                let fmt = RuleSetFormat::parse(&blob.format);
                if let Ok(parsed) = RuleSetData::parse_by_format_limited(
                    fmt,
                    &blob.payload,
                    DEFAULT_MAX_RULESET_BYTES,
                ) {
                    sets.insert(
                        blob.tag.clone(),
                        Arc::new(CompiledRuleSet::from_data(&parsed)),
                    );
                }
            }
        }
        let (new_rev, mixed_res) = self.apply_policy_bundle(bundle).await;

        Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
            accepted: true,
            need_full_payload: false,
            active_revision_sha256: new_rev,
            error_msg: mixed_res.err(),
        })
    }

    async fn query_proxy_runtime(
        &self,
        request: vela_proto::api::manage::QueryProxyRuntimeRequest,
    ) -> anyhow::Result<vela_proto::api::manage::QueryProxyRuntimeResponse> {
        let snap = self.query_runtime_snapshot(request.include_connections);
        Ok(vela_proto::api::manage::QueryProxyRuntimeResponse {
            enabled: snap.enabled,
            mode: snap.mode.as_str().to_owned(),
            active_revision_sha256: snap.revision_sha256,
            proxy_compat_supported: cfg!(feature = "proxy-compat"),
            groups: snap
                .groups
                .into_iter()
                .map(|g| vela_proto::api::manage::ProxyGroupRuntime {
                    name: g.name,
                    kind: g.kind.as_str().to_owned(),
                    active_target: g.active_target,
                    manual_selection: g.manual_selection,
                    candidates: g.candidates,
                })
                .collect(),
            endpoints: snap
                .endpoints
                .into_iter()
                .map(|e| vela_proto::api::manage::ProxyEndpointRuntime {
                    id: e.id,
                    name: e.name,
                    kind: e.kind.as_str().to_owned(),
                    region: e.region,
                    tags: e.tags,
                    alive: e.alive,
                    rtt_ms: e.rtt_ms,
                    tx_bytes: e.tx_bytes,
                    rx_bytes: e.rx_bytes,
                })
                .collect(),
            connections: snap
                .connections
                .into_iter()
                .map(|c| vela_proto::api::manage::ProxyConnectionSummary {
                    id: c.id,
                    protocol: c.protocol,
                    src_addr: c.src_addr,
                    dst_host: c.dst_host,
                    dst_ip: c.dst_ip,
                    dst_port: u32::from(c.dst_port),
                    matched_rule: c.matched_rule,
                    outbound_id: c.outbound_id,
                    outbound_kind: c.outbound_kind.as_str().to_owned(),
                    tx_bytes: c.tx_bytes,
                    rx_bytes: c.rx_bytes,
                    started_unix_ms: c.started_unix_ms,
                })
                .collect(),
        })
    }

    async fn select_proxy_group_target(
        &self,
        request: vela_proto::api::manage::SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<vela_proto::api::manage::SelectProxyGroupTargetResponse> {
        let mut mixed_err = None;
        if let Some(mode_str) = &request.mode_override {
            match mode_str.trim().to_ascii_lowercase().as_str() {
                "enable" | "enabled" | "on" => self.router.set_enabled_override(Some(true)),
                "disable" | "disabled" | "off" => self.router.set_enabled_override(Some(false)),
                "default" | "reset" => self.router.set_enabled_override(None),
                _ => {
                    let mode = RoutingMode::parse(mode_str);
                    self.router.set_mode_override(mode);
                }
            }
            mixed_err = self.reconcile_mixed_inbound().await.err();
        }
        if request.group_name.is_empty() {
            return Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: mixed_err.is_none(),
                active_target: String::new(),
                error_msg: mixed_err,
            });
        }
        match self
            .router
            .select_group_target(&request.group_name, &request.target_id)
        {
            Ok(active) => Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: true,
                active_target: active,
                error_msg: mixed_err,
            }),
            Err(err) => Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: false,
                active_target: String::new(),
                error_msg: Some(err),
            }),
        }
    }

    async fn trigger_proxy_probe(
        &self,
        request: vela_proto::api::manage::TriggerProxyProbeRequest,
    ) -> anyhow::Result<vela_proto::api::manage::TriggerProxyProbeResponse> {
        let endpoints = self
            .trigger_probe(
                request.group_name.as_deref(),
                request.endpoint_id.as_deref(),
            )
            .await;

        Ok(vela_proto::api::manage::TriggerProxyProbeResponse {
            endpoints: endpoints
                .into_iter()
                .map(|e| vela_proto::api::manage::ProxyEndpointRuntime {
                    id: e.id,
                    name: e.name,
                    kind: e.kind.as_str().to_owned(),
                    region: e.region,
                    tags: e.tags,
                    alive: e.alive,
                    rtt_ms: e.rtt_ms,
                    tx_bytes: e.tx_bytes,
                    rx_bytes: e.rx_bytes,
                })
                .collect(),
        })
    }
}

fn build_merged_bypass_context(
    global_ctx: &ArcGlobalCtx,
    extra_underlay_ips: &[IpAddr],
    extra_underlay_domains: &[String],
) -> BuiltinBypassContext {
    let mut mesh_cidrs = Vec::new();
    if !super::mesh_topology_bridge::is_local_proxy_instance(global_ctx) {
        if let Some(v4) = global_ctx
            .get_ipv4()
            .or_else(|| global_ctx.config.get_ipv4())
        {
            if let Ok(c) = cidr::Ipv4Cidr::new(v4.network().first_address(), v4.network_length()) {
                mesh_cidrs.push(cidr::IpCidr::V4(c));
            }
        }
        if let Some(v6) = global_ctx
            .get_ipv6()
            .or_else(|| global_ctx.config.get_ipv6())
        {
            if let Ok(c) = cidr::Ipv6Cidr::new(v6.network().first_address(), v6.network_length()) {
                mesh_cidrs.push(cidr::IpCidr::V6(c));
            }
        }
        for pc in global_ctx.config.get_proxy_cidrs() {
            mesh_cidrs.push(cidr::IpCidr::V4(pc.cidr));
        }
    }

    let mut underlay_ips: Vec<IpAddr> = extra_underlay_ips.to_vec();
    let mut underlay_domains: Vec<String> = extra_underlay_domains.to_vec();
    let bridge = super::mesh_topology_bridge::snapshot();
    let mut magic_dns_zones = Vec::new();
    let flags = global_ctx.get_flags();
    if bridge.has_running_mesh_instance || flags.accept_dns {
        magic_dns_zones.push("et.net".to_owned());
        magic_dns_zones.push("vela".to_owned());
        #[allow(deprecated)]
        let custom_zone = flags
            .tld_dns_zone
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !custom_zone.is_empty() && !magic_dns_zones.contains(&custom_zone) {
            magic_dns_zones.push(custom_zone);
        }
    }

    for &c in &bridge.mesh_cidrs {
        if !mesh_cidrs.contains(&c) {
            mesh_cidrs.push(c);
        }
    }
    for &ip in &bridge.underlay_ips {
        if !underlay_ips.contains(&ip) {
            underlay_ips.push(ip);
        }
    }
    for d in &bridge.underlay_domains {
        if !underlay_domains.contains(d) {
            underlay_domains.push(d.clone());
        }
    }
    for z in &bridge.magic_dns_zones {
        if !magic_dns_zones.contains(z) {
            magic_dns_zones.push(z.clone());
        }
    }

    BuiltinBypassContext {
        mesh_cidrs,
        underlay_ips,
        underlay_domains,
        magic_dns_zones,
        ..Default::default()
    }
}

fn extract_proto_and_ports(pkt: &[u8]) -> (u8, u16, u16) {
    if pkt.is_empty() {
        return (0, 0, 0);
    }
    let (proto, l4) = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return (0, 0, 0);
            }
            (pkt[9], &pkt[ihl..])
        }
        6 if pkt.len() >= 40 => (pkt[6], &pkt[40..]),
        _ => return (0, 0, 0),
    };
    if matches!(proto, 6 | 17) && l4.len() >= 4 {
        (
            proto,
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        )
    } else {
        (proto, 0, 0)
    }
}

fn extract_udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let l4 = match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            pkt.get(ihl..)?
        }
        6 if pkt.len() >= 40 => pkt.get(40..)?,
        _ => return None,
    };
    l4.get(8..)
}

/// Build a compact RFC 1035 truncated (`TC=1`) UDP DNS response when a DoT/DoH/TCP answer
/// exceeds the maximum UDP datagram payload size, prompting the stub resolver to retry over TCP.
fn truncate_dns_reply_tc(resp: &[u8]) -> Vec<u8> {
    if resp.len() < 12 {
        return resp.to_vec();
    }
    let mut end = 12usize;
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    if qdcount == 1 {
        let mut pos = 12usize;
        while pos < resp.len() {
            let len = resp[pos] as usize;
            if len == 0 {
                if pos + 5 <= resp.len() {
                    end = pos + 5;
                }
                break;
            }
            if (len & 0xc0) != 0 {
                if pos + 6 <= resp.len() {
                    end = pos + 6;
                }
                break;
            }
            pos = match pos.checked_add(1 + len) {
                Some(next) if next <= resp.len() => next,
                _ => break,
            };
        }
    }
    let mut out = resp[..end.min(512)].to_vec();
    out[2] |= 0x02; // TC = 1
    out[6..12].fill(0); // ANCOUNT = NSCOUNT = ARCOUNT = 0
    out
}

fn build_udp_reply_ip_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let udp_len_usize = 8usize.checked_add(payload.len())?;
            let total_len_usize = 20usize.checked_add(udp_len_usize)?;
            let total_len = u16::try_from(total_len_usize).ok()?;
            let udp_len = u16::try_from(udp_len_usize).ok()?;
            let mut pkt = vec![0u8; total_len_usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let udp_len_usize = 8usize.checked_add(payload.len())?;
            let udp_len = u16::try_from(udp_len_usize).ok()?;
            let total_len_usize = 40usize.checked_add(udp_len_usize)?;
            let mut pkt = vec![0u8; total_len_usize];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            // Compute required IPv6 UDP checksum
            let mut pseudo = Vec::with_capacity(total_len_usize);
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let mut csum = internet_checksum(&pseudo);
            if csum == 0 {
                csum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn extract_endpoint_host(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("reality://")
        .or_else(|| raw.trim().strip_prefix("tcp://"))
        .unwrap_or(raw.trim());
    let host_port = stripped.split('?').next().unwrap_or(stripped).trim();
    if host_port.is_empty() {
        return None;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split(']').next().map(ToOwned::to_owned);
    }
    if host_port.matches(':').count() == 1 {
        return host_port.split(':').next().map(ToOwned::to_owned);
    }
    Some(host_port.to_owned())
}

#[cfg(feature = "reality")]
#[inline]
fn is_native_l3_exit_slot_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && o[1] == 127
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7e && s[1] == 0x5645 && s[2] == 0x4c41 && s[3] == 0xe000
        }
    }
}

#[cfg(feature = "reality")]
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct NativeExitStateFile {
    networks: BTreeMap<String, PersistedNetworkExitState>,
}

#[cfg(feature = "reality")]
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct PersistedNetworkExitState {
    service_id: String,
    last_ad_generation: u64,
    active: bool,
    withdrawn_generation: u64,
    withdrawn_unix_ms: u64,
}

#[cfg(feature = "reality")]
fn native_exit_state_file_path() -> Option<PathBuf> {
    let dir = PROXY_HOST_STATE_DIR
        .read()
        .clone()
        .or_else(|| crate::common::resolve_proxy_state_dir(None, None).ok())?;
    Some(dir.join("native_exit_state.json"))
}

#[cfg(feature = "reality")]
fn load_native_exit_state_file(path: &std::path::Path) -> NativeExitStateFile {
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).unwrap_or_default(),
        Err(_) => NativeExitStateFile::default(),
    }
}

#[cfg(feature = "reality")]
fn save_native_exit_state_file(path: &std::path::Path, state: &NativeExitStateFile) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec_pretty(state) else {
        return;
    };
    let tmp_path = parent.join(format!(
        ".native_exit_state.json.tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        tracing::warn!(path = %path.display(), ?err, "failed to persist native_exit_state.json");
    }
}

#[cfg(feature = "reality")]
fn next_monotonic_generation(prev_ad: u64, prev_withdrawn: u64) -> u64 {
    let prev = prev_ad.max(prev_withdrawn);
    prev.saturating_add(1).max(unix_now_ms())
}

#[cfg(feature = "reality")]
fn persist_active_exit_generation(
    network_id: &str,
    service_id: &str,
) -> (u64, Vec<vela_proto::peer_rpc::NativeProxyExitWithdrawal>) {
    let _guard = NATIVE_EXIT_STATE_FILE_LOCK.lock();
    let now = unix_now_ms();
    let Some(path) = native_exit_state_file_path() else {
        return (now.max(1), Vec::new());
    };
    let mut file = load_native_exit_state_file(&path);
    let mut extra_withdrawals = Vec::new();
    let next_gen = if let Some(prev) = file.networks.get(network_id) {
        if !prev.service_id.is_empty() && prev.service_id != service_id && prev.active {
            let w_gen =
                next_monotonic_generation(prev.last_ad_generation, prev.withdrawn_generation);
            extra_withdrawals.push(vela_proto::peer_rpc::NativeProxyExitWithdrawal {
                service_id: prev.service_id.clone(),
                withdrawn_generation: w_gen,
                withdrawn_unix_ms: now,
            });
        }
        next_monotonic_generation(prev.last_ad_generation, prev.withdrawn_generation)
    } else {
        now.max(1)
    };
    let prev_withdrawn = file
        .networks
        .get(network_id)
        .filter(|prev| prev.service_id == service_id)
        .map(|prev| (prev.withdrawn_generation, prev.withdrawn_unix_ms))
        .unwrap_or((0, 0));
    file.networks.insert(
        network_id.to_owned(),
        PersistedNetworkExitState {
            service_id: service_id.to_owned(),
            last_ad_generation: next_gen,
            active: true,
            withdrawn_generation: prev_withdrawn.0,
            withdrawn_unix_ms: prev_withdrawn.1,
        },
    );
    save_native_exit_state_file(&path, &file);
    (next_gen, extra_withdrawals)
}

#[cfg(feature = "reality")]
fn persist_disabled_exit_withdrawal(
    network_id: &str,
    explicit_service_id: Option<&str>,
) -> Option<vela_proto::peer_rpc::NativeProxyExitWithdrawal> {
    let _guard = NATIVE_EXIT_STATE_FILE_LOCK.lock();
    let path = native_exit_state_file_path()?;
    let mut file = load_native_exit_state_file(&path);
    let entry = file.networks.get_mut(network_id)?;
    let now = unix_now_ms();
    if entry.active {
        let w_gen = next_monotonic_generation(entry.last_ad_generation, entry.withdrawn_generation);
        entry.active = false;
        entry.withdrawn_generation = w_gen;
        entry.withdrawn_unix_ms = now;
        let service_id = if !entry.service_id.is_empty() {
            entry.service_id.clone()
        } else {
            explicit_service_id.unwrap_or_default().to_owned()
        };
        let withdrawal = vela_proto::peer_rpc::NativeProxyExitWithdrawal {
            service_id,
            withdrawn_generation: w_gen,
            withdrawn_unix_ms: now,
        };
        save_native_exit_state_file(&path, &file);
        return (!withdrawal.service_id.is_empty()).then_some(withdrawal);
    }
    if entry.withdrawn_generation > 0 && !entry.service_id.is_empty() {
        return Some(vela_proto::peer_rpc::NativeProxyExitWithdrawal {
            service_id: entry.service_id.clone(),
            withdrawn_generation: entry.withdrawn_generation,
            withdrawn_unix_ms: entry.withdrawn_unix_ms,
        });
    }
    None
}

#[cfg(feature = "reality")]
fn derive_reality_public_key_b64(private_key: &[u8; 32]) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let secret = x25519_dalek::StaticSecret::from(*private_key);
    let public = x25519_dalek::PublicKey::from(&secret);
    URL_SAFE_NO_PAD.encode(public.as_bytes())
}

#[cfg(feature = "reality")]
fn derive_stable_service_id(global_ctx: &ArcGlobalCtx) -> String {
    let stable_node_id = PROXY_HOST_MACHINE_ID
        .read()
        .map(|id| id.to_string())
        .or_else(|| {
            let state_dir = PROXY_HOST_STATE_DIR.read().clone();
            crate::common::resolve_machine_id(&crate::common::MachineIdOptions {
                explicit_machine_id: None,
                state_dir,
            })
            .ok()
            .map(|id| id.to_string())
        })
        .unwrap_or_else(|| {
            let hostname = global_ctx.get_hostname();
            if hostname.trim().is_empty() {
                "node".to_owned()
            } else {
                hostname.trim().to_owned()
            }
        });
    format!("native:{}:{}", global_ctx.get_id(), stable_node_id)
}

#[cfg(feature = "reality")]
fn parse_bool_query_flag(raw: Option<&str>, default: bool) -> bool {
    let Some(val) = raw else {
        return default;
    };
    match val.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" => false,
        "1" | "true" | "on" | "yes" => true,
        _ => default,
    }
}

#[cfg(feature = "reality")]
fn normalize_public_endpoint(raw: &str, default_port: u16) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("reality://")
        .or_else(|| trimmed.strip_prefix("tcp://"))
        .unwrap_or(trimmed);
    let host_port = stripped.split('?').next().unwrap_or(stripped).trim();
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        if host_port.contains("]:") {
            return Some(host_port.to_owned());
        }
        return Some(format!("{host_port}:{default_port}"));
    }
    if let Ok(ip) = host_port.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V4(v4) => format!("{v4}:{default_port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{default_port}"),
        });
    }
    if host_port.contains(':') {
        Some(host_port.to_owned())
    } else {
        Some(format!("{host_port}:{default_port}"))
    }
}

#[cfg(feature = "reality")]
fn is_public_unicast_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64))
}

#[cfg(feature = "reality")]
fn is_public_unicast_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xfe00) == 0xfc00)
}

#[cfg(feature = "reality")]
async fn discover_public_exit_endpoints(
    global_ctx: &ArcGlobalCtx,
    packet_plane: &Arc<CorePacketPlane>,
    port: u16,
) -> Vec<String> {
    use vela_core::connectivity::composite::ConnectorRuntime as _;
    use vela_core::socket::{NetNamespace, SocketContext};

    let mut out = Vec::new();
    let mut push_unique = |ep: String| {
        if !out.contains(&ep) {
            out.push(ep);
        }
    };

    for mapped in global_ctx.runtime_mapped_listeners() {
        if let Some(host) = mapped.host_str() {
            let trimmed = host.trim_matches(|c| c == '[' || c == ']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => {
                        push_unique(format!("{v4}:{port}"));
                    }
                    IpAddr::V6(v6) if !v6.is_unspecified() && !v6.is_loopback() => {
                        push_unique(format!("[{v6}]:{port}"));
                    }
                    _ => {}
                }
            } else if !trimmed.is_empty() {
                push_unique(format!("{trimmed}:{port}"));
            }
        }
    }

    if let Some(lease_v6) = packet_plane.public_ipv6_addr().await {
        let ip = lease_v6.address();
        if is_public_unicast_ipv6(ip) {
            push_unique(format!("[{ip}]:{port}"));
        }
    }

    let context = SocketContext::default()
        .with_socket_mark(global_ctx.get_flags().socket_mark)
        .with_netns(global_ctx.net_ns.name().map(NetNamespace::new))
        .with_uplink(global_ctx.uplink_config());
    let ip_list = crate::host_runtime::native_host_runtime()
        .collect_ip_addrs(&context)
        .await;
    if let Some(pub_v4) = ip_list.public_ipv4 {
        let ip = std::net::Ipv4Addr::from(pub_v4);
        if is_public_unicast_ipv4(ip) {
            push_unique(format!("{ip}:{port}"));
        }
    }
    if let Some(pub_v6) = ip_list.public_ipv6 {
        let ip = std::net::Ipv6Addr::from(pub_v6);
        if is_public_unicast_ipv6(ip) {
            push_unique(format!("[{ip}]:{port}"));
        }
    }
    for raw_v4 in ip_list.interface_ipv4s {
        let ip = std::net::Ipv4Addr::from(raw_v4);
        if is_public_unicast_ipv4(ip) {
            push_unique(format!("{ip}:{port}"));
        }
    }
    for raw_v6 in ip_list.interface_ipv6s {
        let ip = std::net::Ipv6Addr::from(raw_v6);
        if is_public_unicast_ipv6(ip) {
            push_unique(format!("[{ip}]:{port}"));
        }
    }
    out
}

#[cfg(feature = "reality")]
async fn start_native_l3_exit_server(
    global_ctx: &ArcGlobalCtx,
    packet_plane: &Arc<CorePacketPlane>,
    cancel: &CancellationToken,
) -> Result<Option<ActiveExitServerHandle>, String> {
    let network_id = global_ctx.get_id().to_string();
    let l3_url = global_ctx.config.get_listeners().and_then(|listeners| {
        listeners.into_iter().find(|u| {
            u.scheme() == "reality" && u.query_pairs().any(|(k, v)| k == "mode" && v == "l3")
        })
    });

    let Some(l3_url) = l3_url else {
        packet_plane.set_local_native_proxy_exit_ad(None);
        if let Some(withdrawal) = persist_disabled_exit_withdrawal(&network_id, None) {
            packet_plane.set_local_withdrawn_native_exits(vec![withdrawal]);
        }
        return Ok(None);
    };

    let query: HashMap<String, String> = l3_url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let service_id = query
        .get("service_id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| derive_stable_service_id(global_ctx));
    let revocation_epoch = query
        .get("revocation_epoch")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let advertise = parse_bool_query_flag(query.get("advertise").map(String::as_str), true);
    let region = query
        .get("region")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let display_name = query
        .get("name")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| global_ctx.get_hostname());
    let instance_seq = NEXT_EXIT_INSTANCE_SEQ.fetch_add(1, Ordering::AcqRel);

    let priv_raw = query
        .get("private_key")
        .or_else(|| query.get("priv"))
        .map(String::as_str)
        .unwrap_or_default();
    let sid_raw = query
        .get("short_id")
        .or_else(|| query.get("sids"))
        .or_else(|| query.get("sid"))
        .map(String::as_str)
        .unwrap_or_default();
    let dest = query
        .get("dest")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "www.microsoft.com:443".to_owned());

    let private_key = match vela_reality::decode_key_32(priv_raw, "private_key") {
        Ok(key) => key,
        Err(err) => {
            let msg = format!("invalid private_key in reality mode=l3 listener: {err}");
            record_exit_enforcement(
                service_id,
                revocation_epoch,
                "failed",
                Some(msg.clone()),
                instance_seq,
                false,
            );
            return Err(msg);
        }
    };
    let short_id_hex_list: Vec<String> = sid_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let short_ids: Vec<Vec<u8>> = short_id_hex_list
        .iter()
        .filter_map(|s| vela_reality::decode_short_id(s).ok())
        .collect();
    if short_ids.is_empty() {
        let msg = "missing or invalid short_id in reality mode=l3 listener".to_owned();
        record_exit_enforcement(
            service_id,
            revocation_epoch,
            "failed",
            Some(msg.clone()),
            instance_seq,
            false,
        );
        return Err(msg);
    }
    let advertised_short_id = short_id_hex_list.first().cloned().unwrap_or_default();
    let server_name = query
        .get("sni")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            dest.split(':')
                .next()
                .unwrap_or("www.microsoft.com")
                .to_owned()
        });
    let port = l3_url.port().unwrap_or(443);
    let host = l3_url.host_str().unwrap_or("0.0.0.0");
    let bind_addr = format!("{host}:{port}");
    let parallel_lanes = query
        .get("lanes")
        .or_else(|| query.get("parallel_lanes"))
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            let from_flags = global_ctx.get_flags().parallel_reality_lanes;
            if from_flags == 0 { 2 } else { from_flags }
        })
        .clamp(1, 8);
    let explicit_endpoints: Vec<String> = query
        .get("endpoints")
        .map(|raw| {
            raw.split(',')
                .filter_map(|ep| normalize_public_endpoint(ep, port))
                .collect()
        })
        .unwrap_or_default();

    // Serialize transitions per service_id so any previous exit server completes
    // `shutdown_and_wait()` and releases its sockets BEFORE binding the replacement listener.
    let service_lock = EXIT_SERVICE_LOCKS
        .entry(service_id.clone())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone();
    let _service_guard = service_lock.lock().await;

    if let Some((_, (_, prev_srv))) = ACTIVE_EXIT_SERVERS.remove(&service_id) {
        prev_srv.shutdown_and_wait().await;
    }

    let tcp_listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            let msg = format!(
                "failed to bind standalone native L3 REALITY exit listener on {bind_addr}: {err}"
            );
            tracing::error!(bind_addr = %bind_addr, service_id = %service_id, %err, "native L3 exit bind failed");
            record_exit_enforcement(
                service_id,
                revocation_epoch,
                "failed",
                Some(msg.clone()),
                instance_seq,
                false,
            );
            return Err(msg);
        }
    };

    let (egress_tx, mut egress_rx) =
        mpsc::channel::<(vela_reality::L3FrameFlags, bytes::Bytes)>(4096);
    let cfg = vela_reality::RealityServerConfig {
        dest,
        server_names: vec![server_name.clone()],
        private_key,
        short_ids,
        max_time_diff_secs: 120,
        max_fallback_conns: 128,
        padding: false,
        ktls: true,
    };
    let srv = Arc::new(vela_reality::NativeL3ExitServer::new(cfg, egress_tx));
    let _ = srv.spawn_accept_loop(tcp_listener);
    if let Ok(udp_sock) = tokio::net::UdpSocket::bind(&bind_addr).await {
        let _ = srv.spawn_udp_loop(udp_sock);
    }

    // Also bind IPv6 shadow listener when listening on IPv4 wildcard and IPv6 is enabled.
    if host == "0.0.0.0" && global_ctx.get_flags().enable_ipv6 {
        if let Ok(v6_sock) = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) {
            let _ = v6_sock.set_only_v6(true);
            let _ = v6_sock.set_reuse_address(true);
            let _ = v6_sock.set_nonblocking(true);
            let addr6 = std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, port, 0, 0);
            if v6_sock.bind(&addr6.into()).is_ok() && v6_sock.listen(1024).is_ok() {
                if let Ok(v6_listener) = tokio::net::TcpListener::from_std(v6_sock.into()) {
                    let _ = srv.spawn_accept_loop(v6_listener);
                }
            }
        }
        if let Ok(v6_udp) = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) {
            let _ = v6_udp.set_only_v6(true);
            let _ = v6_udp.set_reuse_address(true);
            let _ = v6_udp.set_nonblocking(true);
            let addr6 = std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, port, 0, 0);
            if v6_udp.bind(&addr6.into()).is_ok() {
                if let Ok(v6_udp_sock) = tokio::net::UdpSocket::from_std(v6_udp.into()) {
                    let _ = srv.spawn_udp_loop(v6_udp_sock);
                }
            }
        }
    }

    ACTIVE_EXIT_SERVERS.insert(service_id.clone(), (instance_seq, srv.clone()));
    record_exit_enforcement(
        service_id.clone(),
        revocation_epoch,
        "active",
        None,
        instance_seq,
        false,
    );

    let mut extra_tasks = Vec::new();
    let pp = packet_plane.clone();
    let cancel_clone = cancel.clone();
    extra_tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_clone.cancelled() => break,
                maybe = egress_rx.recv() => {
                    let Some((flags, payload)) = maybe else { break; };
                    let mut pkt = HostPacket::copy_from_payload(&payload);
                    if flags.is_vnet_gso() {
                        pkt.set_vnet_gso(true);
                    }
                    let _ = pp.send_inbound_to_nic(pkt).await;
                }
            }
        }
    }));

    // Publish OSPF advertisement (self-managed mode) or withdraw previously advertised exit.
    if advertise {
        // NEVER broadcast private_key: derive X25519 public key via x25519_dalek.
        let reality_public_key = derive_reality_public_key_b64(&private_key);
        let initial_endpoints = if !explicit_endpoints.is_empty() {
            explicit_endpoints.clone()
        } else {
            discover_public_exit_endpoints(global_ctx, packet_plane, port).await
        };
        let (ad_generation, extra_withdrawals) =
            persist_active_exit_generation(&network_id, &service_id);
        if !extra_withdrawals.is_empty() {
            packet_plane.set_local_withdrawn_native_exits(extra_withdrawals);
        } else {
            packet_plane.set_local_withdrawn_native_exits(Vec::new());
        }

        let base_ad = vela_proto::peer_rpc::NativeProxyExitAd {
            public_endpoints: initial_endpoints.clone(),
            reality_public_key,
            reality_short_id: advertised_short_id,
            reality_sni: server_name,
            reality_listen_port: u32::from(port),
            parallel_lanes,
            region,
            display_name,
            service_id: service_id.clone(),
            ad_generation,
        };
        if !base_ad.public_endpoints.is_empty() {
            packet_plane.set_local_native_proxy_exit_ad(Some(base_ad.clone()));
        }

        if explicit_endpoints.is_empty() {
            let ctx = global_ctx.clone();
            let pp_refresh = packet_plane.clone();
            let cancel_refresh = cancel.clone();
            let mut events = global_ctx.subscribe();
            let net_id_refresh = network_id.clone();
            let svc_id_refresh = service_id.clone();
            let mut last_endpoints = initial_endpoints;
            let mut current_ad = base_ad;
            extra_tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(60));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    let should_refresh = tokio::select! {
                        _ = cancel_refresh.cancelled() => break,
                        _ = tick.tick() => true,
                        evt = events.recv() => {
                            match evt {
                                Ok(
                                    crate::common::global_ctx::GlobalCtxEvent::PublicIpv6Changed(_, _)
                                    | crate::common::global_ctx::GlobalCtxEvent::ListenerPortMappingEstablished { .. }
                                    | crate::common::global_ctx::GlobalCtxEvent::DhcpIpv4Changed(_, _)
                                    | crate::common::global_ctx::GlobalCtxEvent::DhcpIpv6Changed(_, _)
                                    | crate::common::global_ctx::GlobalCtxEvent::ListenerAdded(_),
                                ) => true,
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                _ => false,
                            }
                        }
                    };
                    if !should_refresh {
                        continue;
                    }
                    let discovered = discover_public_exit_endpoints(&ctx, &pp_refresh, port).await;
                    if !discovered.is_empty() && discovered != last_endpoints {
                        let (next_gen, _) =
                            persist_active_exit_generation(&net_id_refresh, &svc_id_refresh);
                        current_ad.public_endpoints = discovered.clone();
                        current_ad.ad_generation = next_gen;
                        last_endpoints = discovered;
                        pp_refresh.set_local_native_proxy_exit_ad(Some(current_ad.clone()));
                    }
                }
            }));
        }
    } else {
        packet_plane.set_local_native_proxy_exit_ad(None);
        if let Some(withdrawal) = persist_disabled_exit_withdrawal(&network_id, Some(&service_id)) {
            packet_plane.set_local_withdrawn_native_exits(vec![withdrawal]);
        }
    }

    tracing::info!(
        bind_addr = %bind_addr,
        service_id = %service_id,
        revocation_epoch,
        advertise,
        "started standalone pure-L3 REALITY exit server"
    );
    Ok(Some(ActiveExitServerHandle {
        service_id,
        revocation_epoch,
        instance_seq,
        server: srv,
        extra_tasks,
    }))
}

#[cfg(all(test, feature = "reality"))]
mod exit_tests {
    use super::*;
    use crate::common::{config::TomlConfigLoader, global_ctx::GlobalCtx};

    #[test]
    fn derived_public_key_matches_reality_keypair_and_never_equals_private() {
        let kp = vela_reality::RealityKeypair::generate();
        let derived = derive_reality_public_key_b64(&kp.private_key);
        assert_eq!(derived, kp.public_key_b64());
        assert_ne!(derived, kp.private_key_b64());
    }

    #[test]
    fn native_exit_state_monotonic_generation_and_withdrawal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("native_exit_state.json");
        let mut state = NativeExitStateFile::default();
        let gen1 = next_monotonic_generation(0, 0);
        state.networks.insert(
            "net-1".to_owned(),
            PersistedNetworkExitState {
                service_id: "native:net-1:node-a".to_owned(),
                last_ad_generation: gen1,
                active: true,
                withdrawn_generation: 0,
                withdrawn_unix_ms: 0,
            },
        );
        save_native_exit_state_file(&path, &state);

        let loaded = load_native_exit_state_file(&path);
        let entry = loaded.networks.get("net-1").unwrap();
        assert_eq!(entry.service_id, "native:net-1:node-a");
        assert_eq!(entry.last_ad_generation, gen1);
        assert!(entry.active);

        let gen2 = next_monotonic_generation(entry.last_ad_generation, entry.withdrawn_generation);
        assert!(gen2 > gen1);
    }

    #[test]
    fn derive_stable_service_id_is_deterministic_across_calls() {
        let cfg = TomlConfigLoader::default();
        let ctx = Arc::new(GlobalCtx::new(cfg));
        let first = derive_stable_service_id(&ctx);
        let second = derive_stable_service_id(&ctx);
        assert_eq!(first, second);
        assert!(first.starts_with(&format!("native:{}:", ctx.get_id())));
    }

    #[tokio::test]
    async fn exit_server_propagates_bind_error_and_reports_enforcement_lifecycle() {
        use crate::instance::test_instance::TestInstance;
        use vela_core::process_runtime::CoreProcessRuntime;

        let kp = vela_reality::RealityKeypair::generate();
        let occupant = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupant.local_addr().unwrap().port();
        let service_id = format!("native:test-exit-{}", uuid::Uuid::new_v4());

        let make_cfg = || {
            let cfg = TomlConfigLoader::default();
            let mut flags = cfg.get_flags();
            flags.no_tun = true;
            flags.member_role = "proxy_exit".to_owned();
            flags.enable_ipv6 = false;
            cfg.set_flags(flags);
            let url = format!(
                "reality://127.0.0.1:{port}?dest=www.microsoft.com:443&private_key={}&short_id={}&mode=l3&service_id={service_id}&revocation_epoch=9&advertise=0",
                kp.private_key_b64(),
                kp.short_id_hex()
            );
            cfg.set_listeners(vec![url.parse().unwrap()]);
            cfg
        };

        // 1. Occupied port MUST fail startup and record failed ExitEnforcementReport.
        let mut failing =
            TestInstance::new_with_process_runtime(make_cfg(), CoreProcessRuntime::new());
        let err = failing.run().await.unwrap_err();
        assert!(
            format!("{err:#}").contains("failed to bind"),
            "unexpected error: {err:#}"
        );
        let failed_report = exit_enforcement_reports()
            .into_iter()
            .find(|r| r.service_id == service_id)
            .expect("failed enforcement report should be recorded");
        assert_eq!(failed_report.state, "failed");
        assert_eq!(failed_report.revocation_epoch, 9);
        assert!(failed_report.last_error.is_some());
        failing.clear_resources().await;

        // 2. Releasing port allows startup and records active enforcement report.
        drop(occupant);
        let mut active =
            TestInstance::new_with_process_runtime(make_cfg(), CoreProcessRuntime::new());
        active.run().await.unwrap();
        let active_report = exit_enforcement_reports()
            .into_iter()
            .find(|r| r.service_id == service_id)
            .expect("active enforcement report should be recorded");
        assert_eq!(active_report.state, "active");
        assert_eq!(active_report.revocation_epoch, 9);
        assert_eq!(active_report.last_error, None);

        // 3. Shutdown awaits shutdown_and_wait(), records stopped, and frees port immediately.
        active.clear_resources().await;
        let stopped_report = exit_enforcement_reports()
            .into_iter()
            .find(|r| r.service_id == service_id)
            .expect("stopped enforcement report should be recorded");
        assert_eq!(stopped_report.state, "stopped");
        assert_eq!(stopped_report.revocation_epoch, 9);
        assert_eq!(stopped_report.last_error, None);
        let rebound = tokio::net::TcpListener::bind(("127.0.0.1", port)).await;
        assert!(
            rebound.is_ok(),
            "TCP port must be immediately re-bindable after shutdown_and_wait"
        );
    }
}

#[cfg(test)]
mod proxy_plane_unit_tests {
    use super::*;
    use crate::common::{config::TomlConfigLoader, global_ctx::GlobalCtx};

    #[test]
    fn effective_direct_bypass_cidrs_skips_fakeip_holes_in_real_ip_mode() {
        let mut bundle = ProxyPolicyBundle::default();
        bundle.direct_bypass_cidrs = vec![
            "10.0.0.0/8".to_owned(),
            "198.18.0.0/15".to_owned(),
            "fc00::/7".to_owned(),
        ];
        bundle.dns.mode = vela_routing::DnsMode::RealIp;
        bundle.dns.store_fakeip = true;

        let real_ip_cidrs = effective_direct_bypass_cidrs(&bundle);
        assert_eq!(real_ip_cidrs, bundle.direct_bypass_cidrs);

        // Switching to FakeIp mode subtracts the configured FakeIP ranges.
        bundle.dns.mode = vela_routing::DnsMode::FakeIp;
        let fake_ip_cidrs = effective_direct_bypass_cidrs(&bundle);
        assert_ne!(fake_ip_cidrs, bundle.direct_bypass_cidrs);
        assert!(fake_ip_cidrs.contains(&"10.0.0.0/8".to_owned()));
        assert!(!fake_ip_cidrs.contains(&"198.18.0.0/15".to_owned()));
        assert!(!fake_ip_cidrs.contains(&"fc00::/7".to_owned()));
    }

    #[test]
    fn resolve_effective_mixed_inbound_config_matches_mobile_proxy_hints() {
        let sys_proxy_only = vela_routing::LocalInboundConfig {
            mixed_enabled: false,
            mixed_port: 0,
            allow_lan: true,
            auth_username: String::new(),
            auth_password: String::new(),
            system_http_proxy: Some(true),
        };

        // Android enables loopback-only port 7890 when system_http_proxy == Some(true) and no auth.
        let android_eff = resolve_effective_mixed_inbound_config(true, &sys_proxy_only, true)
            .expect("Android should enable mixed inbound for system_http_proxy");
        assert!(android_eff.mixed_enabled);
        assert_eq!(android_eff.mixed_port, 7890);
        assert!(!android_eff.allow_lan);

        // Non-Android ignores system_http_proxy when mixed_enabled is false.
        assert!(resolve_effective_mixed_inbound_config(true, &sys_proxy_only, false).is_none());

        // Disabled router always disables mixed inbound.
        assert!(resolve_effective_mixed_inbound_config(false, &sys_proxy_only, true).is_none());

        // Auth suppresses automatic system_http_proxy activation on Android.
        let mut with_auth = sys_proxy_only.clone();
        with_auth.auth_username = "vela".to_owned();
        assert!(resolve_effective_mixed_inbound_config(true, &with_auth, true).is_none());

        // Explicit mixed_enabled preserves custom port and allow_lan on Android.
        let explicit = vela_routing::LocalInboundConfig {
            mixed_enabled: true,
            mixed_port: 8899,
            allow_lan: true,
            auth_username: String::new(),
            auth_password: String::new(),
            system_http_proxy: Some(true),
        };
        let android_explicit = resolve_effective_mixed_inbound_config(true, &explicit, true)
            .expect("explicit mixed_enabled should be active");
        assert_eq!(android_explicit.mixed_port, 8899);
        assert!(android_explicit.allow_lan);
    }

    #[test]
    fn build_merged_bypass_context_omits_magic_dns_zones_in_pure_proxy_mode() {
        let cfg = TomlConfigLoader::default();
        cfg.set_id(
            uuid::Uuid::parse_str(super::super::mesh_topology_bridge::LOCAL_PROXY_INSTANCE_ID_STR)
                .unwrap(),
        );
        let mut flags = cfg.get_flags();
        flags.accept_dns = false;
        cfg.set_flags(flags);
        let ctx = Arc::new(GlobalCtx::new(cfg));

        // Pure proxy mode (no running Mesh in bridge, accept_dns = false) leaves magic_dns_zones empty.
        let bridge_has_mesh =
            super::super::mesh_topology_bridge::snapshot().has_running_mesh_instance;
        let pure_bypass = build_merged_bypass_context(&ctx, &[], &[]);
        if !bridge_has_mesh {
            assert!(
                pure_bypass.magic_dns_zones.is_empty(),
                "expected empty magic_dns_zones in pure proxy mode, got {:?}",
                pure_bypass.magic_dns_zones
            );
        }

        // Enabling accept_dns populates default MagicDNS zones and normalized custom tld_dns_zone.
        let cfg_dns = TomlConfigLoader::default();
        let mut flags_dns = cfg_dns.get_flags();
        flags_dns.accept_dns = true;
        #[allow(deprecated)]
        {
            flags_dns.tld_dns_zone = "Office.Local.".to_owned();
        }
        cfg_dns.set_flags(flags_dns);
        let ctx_dns = Arc::new(GlobalCtx::new(cfg_dns));
        let dns_bypass = build_merged_bypass_context(&ctx_dns, &[], &[]);
        assert!(dns_bypass.magic_dns_zones.contains(&"et.net".to_owned()));
        assert!(dns_bypass.magic_dns_zones.contains(&"vela".to_owned()));
        assert!(
            dns_bypass
                .magic_dns_zones
                .contains(&"office.local".to_owned())
        );
    }

    #[test]
    fn udp_reply_builder_rejects_oversized_payload_and_truncates_dns_with_tc() {
        let huge = vec![0x42u8; 65_530];
        assert!(
            build_udp_reply_ip_packet(
                IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 2)),
                IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 1)),
                53,
                53000,
                &huge,
            )
            .is_none()
        );
        assert!(
            build_udp_reply_ip_packet(
                IpAddr::V6("fdfe:dcba:9876::2".parse().unwrap()),
                IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()),
                53,
                53000,
                &huge,
            )
            .is_none()
        );

        let mut big_dns = vec![0u8; 65_535];
        big_dns[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        big_dns[2] = 0x81;
        big_dns[3] = 0x80;
        big_dns[5] = 1; // QDCOUNT = 1
        big_dns[7] = 50; // ANCOUNT = 50
        let q = b"\x07example\x03com\x00\x00\x01\x00\x01";
        big_dns[12..12 + q.len()].copy_from_slice(q);
        let tc = truncate_dns_reply_tc(&big_dns);
        assert_eq!(tc.len(), 12 + q.len());
        assert_eq!(&tc[0..2], &0x1234u16.to_be_bytes());
        assert_ne!(tc[2] & 0x02, 0, "TC bit must be set");
        assert_eq!(&tc[6..12], &[0; 6]);
        assert!(
            build_udp_reply_ip_packet(
                IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 2)),
                IpAddr::V4(std::net::Ipv4Addr::new(172, 19, 0, 1)),
                53,
                53000,
                &tc,
            )
            .is_some()
        );
    }
}
