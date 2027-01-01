// Windows Release 模式下禁止弹出额外控制台窗口，切勿删除。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[global_allocator]
static GLOBAL_ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(target_os = "android")]
mod android_management;
#[cfg(target_os = "android")]
mod android_tun_lease;
mod elevate;
#[cfg(target_os = "android")]
mod local_client_lifecycle;

#[cfg(target_os = "linux")]
mod linux_tray;

use anyhow::Context;
use std::ops::Deref;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, RwLockReadGuard};
use uuid::Uuid;
use vela::common::config::ConfigSource;
#[cfg(target_os = "android")]
use vela::instance::factory::{NativeCoreInstance, subscribe_native_instance_event};
use vela::proto::api::config::{ConfigPatchAction, VpnPortalClientPatch};
use vela::proto::api::instance::{
    GetVpnPortalInfoRequest, InstanceIdentifier, VpnPortalInfo, VpnPortalRpc,
    VpnPortalRpcClientFactory, instance_identifier,
};
use vela::proto::api::manage::{
    CollectNetworkInfoResponse, GetDeviceProxySyncStateRequest, GetNetworkInterfacesResponse,
    ProxyEndpointRuntime, ProxyPolicyRpc, ProxyPolicyRpcClientFactory, QueryProxyRuntimeRequest,
    QueryProxyRuntimeResponse, SaveLocalProxyBaselineRequest, SelectProxyGroupTargetRequest,
    SelectProxyGroupTargetResponse, SyncProxyPolicyRequest, SyncProxyPolicyResponse,
    TriggerProxyProbeRequest, ValidateConfigResponse, VpnPortalClientConfig,
};
use vela::proto::rpc_types::controller::BaseController;
use vela::web_client::{self, WebClient};
use vela::{
    common::config::{NetworkConfig, NetworkConfigExt},
    common::{
        config::{ConfigLoader, FileLoggerConfig, LoggingConfig, TomlConfigLoader},
        log,
    },
    instance::factory::{MobileTunConfig, NativeInstanceManager, native_instance_manager},
    proto::rpc::standalone::{runtime_rpc_dialer, runtime_rpc_listener},
    rpc_service::ApiRpcServer,
    utils::panic::setup_panic_handler,
};
use vela_core::management::application_client::{ManagementStatus, OperationOutcome};
use vela_core::management::remote_client::{
    GetNetworkMetasResponse, ListNetworkInstanceIdsJsonResp, RemoteClientError, RemoteClientManager,
};
use vela_core::{
    connectivity::protocol::raw::TunnelDialer as _, socket::SocketListener, tunnel::Tunnel,
};

use tauri::{AppHandle, Emitter, Manager as _};

#[cfg(not(target_os = "android"))]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

static INSTANCE_MANAGER: once_cell::sync::Lazy<RwLock<Option<Arc<NativeInstanceManager>>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

static RPC_RING_UUID: once_cell::sync::Lazy<uuid::Uuid> =
    once_cell::sync::Lazy::new(uuid::Uuid::new_v4);

static CLIENT_MANAGER: once_cell::sync::Lazy<RwLock<Option<manager::GUIClientManager>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

type BoxedTunnelListener = Box<dyn SocketListener<Accepted = Box<dyn Tunnel>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RpcServerKind {
    Ring,
    Tcp,
}

struct RpcServer {
    kind: RpcServerKind,
    _server: ApiRpcServer<BoxedTunnelListener>,
    bind_url: Option<url::Url>,
}
static RPC_SERVER: once_cell::sync::Lazy<Mutex<Option<RpcServer>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));

static WEB_CLIENT: once_cell::sync::Lazy<RwLock<Option<WebClient>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

static CURRENT_CONTROLLER_URL: once_cell::sync::Lazy<RwLock<Option<String>>> =
    once_cell::sync::Lazy::new(|| RwLock::new(None));

static DEVICE_PROXY_STATE_LISTENER_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn ensure_device_proxy_state_listener(app: AppHandle) {
    if DEVICE_PROXY_STATE_LISTENER_STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let mut rx = vela::subscribe_device_proxy_state_changes();
    tauri::async_runtime::spawn(async move {
        while rx.changed().await.is_ok() {
            let rev = *rx.borrow_and_update();
            let _ = app.emit("managed_proxy_state_changed", rev);
        }
    });
}

fn read_persisted_proxy_controller_scope(state_dir: &std::path::Path) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct ScopeHeader {
        #[serde(default)]
        controller_scope: Option<String>,
    }
    let raw = std::fs::read(state_dir.join("device_proxy_state.json")).ok()?;
    serde_json::from_slice::<ScopeHeader>(&raw)
        .ok()
        .and_then(|header| header.controller_scope)
}

#[cfg(target_os = "android")]
static LOCAL_CLIENT_LIFECYCLE: local_client_lifecycle::LocalClientLifecycle =
    local_client_lifecycle::LocalClientLifecycle::new();

// 独立的托管组网暂停门控：与本地代理平面解耦，开启代理时不会被动拉起托管组网，
// 代理运行期间也可随时独立关闭组网并由心跳即时告知控制器暂停下发。
static MANAGED_MESH_PAUSED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(cfg!(target_os = "android"));

#[cfg(target_os = "android")]
async fn stop_current_android_networks() -> Result<(), String> {
    if let Some(lease) = ANDROID_TUN_LEASES.current() {
        ANDROID_TUN_LEASES.cancel_matching(lease.instance_id, &lease.request_id);
    }
    let manager = INSTANCE_MANAGER.read().await.clone();
    if let Some(manager) = manager {
        let _mutation = manager.mutation_lock().lock_owned().await;
        if let Some(lease) = ANDROID_TUN_LEASES.current() {
            ANDROID_TUN_LEASES.cancel_matching(lease.instance_id, &lease.request_id);
            detach_android_tun_locked(&lease).await?;
        }
        // 仅关闭系统网卡仍会残留节点会话与转发任务；此处停止全部本地数据面实例（含专属代理实例），保留 GUI 配置与独立管理连接。
        manager
            .shutdown_all_instances()
            .await
            .map_err(|error| error.to_string())?;
        vela::suspend_global_device_proxy_mobile_runtime()
            .await
            .map_err(|error| error.to_string())?;
        if !manager.instance_ids().is_empty() {
            return Err("local VPN instances are still stopping".to_owned());
        }
    } else {
        if let Some(lease) = ANDROID_TUN_LEASES.current() {
            ANDROID_TUN_LEASES.cancel_matching(lease.instance_id, &lease.request_id);
            detach_android_tun_locked(&lease).await?;
        }
        vela::suspend_global_device_proxy_mobile_runtime()
            .await
            .map_err(|error| error.to_string())?;
    }
    if ANDROID_TUN_LEASES.current().is_some() {
        return Err("Android VPN TUN cleanup is incomplete".to_owned());
    }
    Ok(())
}

#[tauri::command]
async fn stop_local_client() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        MANAGED_MESH_PAUSED.store(true, std::sync::atomic::Ordering::Release);
        let result = LOCAL_CLIENT_LIFECYCLE
            .stop(
                std::time::Duration::from_secs(15),
                stop_current_android_networks(),
            )
            .await;
        if let Some(manager) = INSTANCE_MANAGER.read().await.clone() {
            manager.notify_runtime_control_changed();
        }
        result
    }
    #[cfg(not(target_os = "android"))]
    Err("local client suspension is only supported on Android".to_owned())
}

#[tauri::command]
async fn set_managed_mesh_paused(paused: bool) -> Result<(), String> {
    let previous = MANAGED_MESH_PAUSED.swap(paused, std::sync::atomic::Ordering::AcqRel);
    if previous != paused {
        if let Some(manager) = INSTANCE_MANAGER.read().await.clone() {
            manager.notify_runtime_control_changed();
        }
    }
    Ok(())
}

#[tauri::command]
async fn resume_local_client() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        LOCAL_CLIENT_LIFECYCLE.resume().await?;
        vela::resume_global_device_proxy_mobile_runtime()
            .await
            .map_err(|error| error.to_string())
    }
    #[cfg(not(target_os = "android"))]
    Err("local client suspension is only supported on Android".to_owned())
}

#[tauri::command]
fn is_local_client_enabled() -> bool {
    #[cfg(target_os = "android")]
    {
        LOCAL_CLIENT_LIFECYCLE.is_enabled()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

async fn validated_local_vpn_status(
    app: AppHandle,
) -> Result<Option<tauri_plugin_vpnservice::VpnStatus>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_vpnservice::VpnserviceExt;

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            if LOCAL_CLIENT_LIFECYCLE.is_paused() {
                return Ok(None);
            }
            let Some(manager) = INSTANCE_MANAGER.read().await.clone() else {
                return Ok(None);
            };
            let _mutation = manager.mutation_lock().lock_owned().await;
            let Some(lease) = ANDROID_TUN_LEASES.current() else {
                return Ok(None);
            };
            let has_running_member = || {
                let mut members = lease.bound_members::<NativeCoreInstance>();
                if members.is_empty() {
                    members.extend(lease.bound_instance::<NativeCoreInstance>());
                }
                members.into_iter().any(|bound| {
                    bound.state() == vela_core::instance::CoreInstanceState::Running
                        && manager
                            .instance(bound.instance_id())
                            .is_some_and(|current| Arc::ptr_eq(&current, &bound))
                })
            };
            if LOCAL_CLIENT_LIFECYCLE.is_paused() || lease.is_cancelled() || !has_running_member() {
                return Ok(None);
            }
            let snapshot = tokio::task::spawn_blocking(move || {
                app.vpnservice()
                    .get_vpn_status(tauri_plugin_vpnservice::VoidRequest {})
            })
            .await
            .map_err(|_| "local VPN status query task failed".to_owned())?
            .map_err(|_| "local VPN status is unavailable".to_owned())?;
            let valid = snapshot.running
                && snapshot.established == Some(true)
                && snapshot.state.as_deref() == Some("established")
                && snapshot.request_id.as_deref() == Some(lease.request_id.as_str())
                && snapshot
                    .instance_id
                    .as_deref()
                    .and_then(|id| id.parse::<Uuid>().ok())
                    == Some(lease.instance_id)
                && ANDROID_TUN_LEASES.is_current(&lease)
                && !lease.is_cancelled()
                && !LOCAL_CLIENT_LIFECYCLE.is_paused()
                && has_running_member();
            Ok(valid.then_some(snapshot))
        })
        .await
        .map_err(|_| "local VPN status query timed out".to_owned())?
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(None)
    }
}

#[tauri::command]
async fn is_local_vpn_connected(app: AppHandle) -> Result<bool, String> {
    Ok(validated_local_vpn_status(app).await?.is_some())
}

#[tauri::command]
async fn get_local_vpn_status(
    app: AppHandle,
) -> Result<Option<tauri_plugin_vpnservice::VpnStatus>, String> {
    validated_local_vpn_status(app).await
}

#[tauri::command]
async fn list_installed_apps(
    app: AppHandle,
) -> Result<Vec<tauri_plugin_vpnservice::InstalledAppInfo>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_vpnservice::VpnserviceExt;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                app.vpnservice()
                    .list_installed_apps(tauri_plugin_vpnservice::VoidRequest {})
            }),
        )
        .await
        .map_err(|_| "installed apps query timed out".to_owned())?
        .map_err(|_| "installed apps query task failed".to_owned())?
        .map(|resp| resp.apps)
        .map_err(|e| format!("failed to list installed apps: {e}"))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(Vec::new())
    }
}

#[cfg(not(target_os = "android"))]
static GUI_EXITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(not(target_os = "android"))]
static GUI_EXIT_READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(not(target_os = "android"))]
async fn stop_local_instances() -> anyhow::Result<()> {
    let manager = INSTANCE_MANAGER.write().await.take();
    drop(RPC_SERVER.lock().await.take());
    drop(WEB_CLIENT.write().await.take());
    *CURRENT_CONTROLLER_URL.write().await = None;
    if let Some(manager) = manager {
        let _mutation = manager.mutation_lock().lock_owned().await;
        let stopped = manager.shutdown_all_instances().await;
        manager.wait().await;
        stopped?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn listen_for_exit_signals(app: AppHandle) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let (mut terminate, mut interrupt) = tauri::async_runtime::block_on(async {
        Ok::<_, std::io::Error>((
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        ))
    })?;
    tauri::async_runtime::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {},
            _ = interrupt.recv() => {},
        }
        app.exit(0);
    });
    Ok(())
}

static GUI_CONFIG_MUTATION: once_cell::sync::Lazy<Mutex<()>> =
    once_cell::sync::Lazy::new(|| Mutex::new(()));

macro_rules! get_client_manager {
    () => {{
        let guard = CLIENT_MANAGER
            .try_read()
            .map_err(|_| "Failed to acquire read lock for client manager")?;
        RwLockReadGuard::try_map(guard, |cm| cm.as_ref())
            .map_err(|_| "RPC connection not initialized".to_string())
    }};
}

fn collect_enabled_tun_ids(instance_manager: &NativeInstanceManager) -> Result<Vec<Uuid>, String> {
    let mut ids: Vec<Uuid> = {
        let client_manager = get_client_manager!()?;
        client_manager
            .get_enabled_instances_with_tun_ids()
            .collect()
    };
    if !ids.contains(&vela::LOCAL_PROXY_INSTANCE_ID)
        && instance_manager
            .instance(vela::LOCAL_PROXY_INSTANCE_ID)
            .is_some_and(|inst| inst.state() == vela_core::instance::CoreInstanceState::Running)
    {
        ids.push(vela::LOCAL_PROXY_INSTANCE_ID);
    }
    Ok(ids)
}

#[tauri::command]
fn easytier_version() -> Result<String, String> {
    Ok(vela::VERSION.to_string())
}

#[tauri::command]
fn set_dock_visibility(app: tauri::AppHandle, visible: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use tauri::ActivationPolicy;
        app.set_activation_policy(if visible {
            ActivationPolicy::Regular
        } else {
            ActivationPolicy::Accessory
        })
        .map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (app, visible);
    Ok(())
}

#[tauri::command]
fn parse_network_config(cfg: NetworkConfig) -> Result<String, String> {
    let toml = cfg.gen_config().map_err(|e| e.to_string())?;
    Ok(toml.dump())
}

#[tauri::command]
fn generate_network_config(toml_config: String) -> Result<NetworkConfig, String> {
    let config = TomlConfigLoader::new_from_str(&toml_config).map_err(|e| e.to_string())?;
    let cfg = NetworkConfig::new_from_config(&config).map_err(|e| e.to_string())?;
    Ok(cfg)
}

#[tauri::command]
async fn run_network_instance(
    app: AppHandle,
    cfg: NetworkConfig,
    save: bool,
) -> Result<OperationOutcome, String> {
    let client_manager = get_client_manager!()?;
    let toml_config = cfg.gen_config().map_err(|e| e.to_string())?;
    let _mutation = GUI_CONFIG_MUTATION.lock().await;
    let source = match client_manager
        .handle_get_network_config_with_source(manager::GuiHost(app.clone()), toml_config.get_id())
        .await
    {
        Ok((_, source)) => source,
        Err(RemoteClientError::NotFound(_)) => ConfigSource::User,
        Err(error) => return Err(error.to_string()),
    };
    if source == ConfigSource::Web {
        return Err("managed network lifecycle is controlled by its controller".to_owned());
    }
    let _ = save;
    client_manager
        .run_network(
            &manager::GuiHost(app),
            cfg,
            manager::PersistedConfigSource::from_runtime_source(source),
        )
        .await
}

#[tauri::command]
fn get_management_status() -> Result<ManagementStatus, String> {
    Ok(get_client_manager!()?.management_status())
}

#[tauri::command]
async fn collect_network_info(
    app: AppHandle,
    instance_id: Option<String>,
) -> Result<CollectNetworkInfoResponse, String> {
    let instance_id = instance_id
        .map(|id| id.parse::<Uuid>())
        .transpose()
        .map_err(|e: uuid::Error| e.to_string())?;
    get_client_manager!()?
        .handle_collect_network_info(manager::GuiHost(app), instance_id.map(|id| vec![id]))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_network_interfaces(
    app: AppHandle,
    instance_id: Option<String>,
) -> Result<GetNetworkInterfacesResponse, String> {
    let instance_id = instance_id
        .map(|id| id.parse::<uuid::Uuid>())
        .transpose()
        .map_err(|error| error.to_string())?;
    get_client_manager!()?
        .handle_get_network_interfaces(manager::GuiHost(app), instance_id)
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_vpn_portal_info(instance_id: String) -> Result<Option<VpnPortalInfo>, String> {
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let client = client_manager
        .rpc_manager
        .rpc_client()
        .scoped_client::<VpnPortalRpcClientFactory<BaseController>>(1, 1, "".to_string());
    let response = client
        .get_vpn_portal_info(
            BaseController::default(),
            GetVpnPortalInfoRequest {
                instance: Some(InstanceIdentifier {
                    selector: Some(instance_identifier::Selector::Id(instance_id.into())),
                }),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(response.vpn_portal_info)
}

#[derive(serde::Serialize)]
struct DeviceProxySyncStateJson {
    state_generation: u64,
    snapshot: serde_json::Value,
}

#[derive(serde::Serialize)]
struct SaveLocalProxyBaselineJson {
    ok: bool,
    desired_effective_revision_sha256: String,
    applied_effective_revision_sha256: String,
    apply_state: String,
    last_apply_error: Option<String>,
}

#[derive(serde::Serialize)]
struct RealityKeypairJson {
    private_key: String,
    public_key: String,
    short_id: String,
}

#[tauri::command]
async fn get_device_proxy_sync_state() -> Result<DeviceProxySyncStateJson, String> {
    let client = {
        let client_manager = get_client_manager!()?;
        client_manager
            .rpc_manager
            .rpc_client()
            .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string())
    };
    let resp = client
        .get_device_proxy_sync_state(BaseController::default(), GetDeviceProxySyncStateRequest {})
        .await
        .map_err(|e| e.to_string())?;
    let snapshot: serde_json::Value = serde_json::from_slice(&resp.snapshot_json)
        .map_err(|e| format!("failed to parse device proxy snapshot JSON: {e}"))?;
    Ok(DeviceProxySyncStateJson {
        state_generation: resp.state_generation,
        snapshot,
    })
}

#[tauri::command]
async fn save_local_proxy_baseline(
    baseline: serde_json::Value,
) -> Result<SaveLocalProxyBaselineJson, String> {
    use vela::proto::rpc_types::controller::Controller as _;

    let baseline_json = serde_json::to_vec(&baseline)
        .map_err(|e| format!("failed to serialize local proxy baseline: {e}"))?;
    let client = {
        let client_manager = get_client_manager!()?;
        client_manager
            .rpc_manager
            .rpc_client()
            .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string())
    };
    let mut ctrl = BaseController::default();
    ctrl.set_timeout_ms(25_000);
    let resp = client
        .save_local_proxy_baseline(ctrl, SaveLocalProxyBaselineRequest { baseline_json })
        .await
        .map_err(|e| e.to_string())?;
    Ok(SaveLocalProxyBaselineJson {
        ok: resp.ok,
        desired_effective_revision_sha256: resp.desired_effective_revision_sha256,
        applied_effective_revision_sha256: resp.applied_effective_revision_sha256,
        apply_state: resp.apply_state,
        last_apply_error: resp.last_apply_error,
    })
}

#[tauri::command]
async fn notify_android_vpn_proxy_applied(
    effective_revision_sha256: String,
    error: Option<String>,
) -> Result<(), String> {
    if INSTANCE_MANAGER.read().await.is_none() || vela::global_device_proxy_manager().is_none() {
        return Ok(());
    }
    vela::notify_android_vpn_proxy_applied(effective_revision_sha256, error)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn purge_mesh_network_proxy_cache(network_id: String) -> Result<(), String> {
    if INSTANCE_MANAGER.read().await.is_none() {
        return Ok(());
    }
    vela::purge_mesh_network_proxy_cache(network_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_reality_keypair() -> Result<RealityKeypairJson, String> {
    let (private_key, public_key, short_id) = vela::generate_reality_keypair()
        .ok_or_else(|| "REALITY keypair generation is not enabled in this build".to_owned())?;
    Ok(RealityKeypairJson {
        private_key,
        public_key,
        short_id,
    })
}

#[tauri::command]
async fn query_proxy_runtime(
    instance_id: String,
    include_connections: Option<bool>,
) -> Result<QueryProxyRuntimeResponse, String> {
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let client = client_manager
        .rpc_manager
        .rpc_client()
        .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string());
    client
        .query_proxy_runtime(
            BaseController::default(),
            QueryProxyRuntimeRequest {
                inst_id: Some(instance_id.into()),
                include_connections: include_connections.unwrap_or(false),
            },
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sync_local_proxy_policy(
    instance_id: String,
    policy_bundle_json: String,
    policy_revision_sha256: Option<String>,
) -> Result<SyncProxyPolicyResponse, String> {
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let client = client_manager
        .rpc_manager
        .rpc_client()
        .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string());
    let resp = client
        .sync_proxy_policy(
            BaseController::default(),
            SyncProxyPolicyRequest {
                inst_id: Some(instance_id.into()),
                policy_revision_sha256: policy_revision_sha256.unwrap_or_default(),
                policy_bundle_json: policy_bundle_json.into_bytes(),
                rule_sets: Vec::new(),
                check_only: false,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    if !resp.accepted {
        return Err(resp
            .error_msg
            .unwrap_or_else(|| "local proxy policy rejected".to_owned()));
    }
    Ok(resp)
}

#[tauri::command]
async fn stop_local_mesh_instances(keep_instance_id: Option<String>) -> Result<(), String> {
    MANAGED_MESH_PAUSED.store(true, std::sync::atomic::Ordering::Release);
    let keep_uuid = keep_instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<Uuid>)
        .transpose()
        .map_err(|e| e.to_string())?;
    let Some(manager) = INSTANCE_MANAGER.read().await.clone() else {
        return Ok(());
    };
    let _mutation = manager.mutation_lock().lock_owned().await;
    let keep: Vec<Uuid> = keep_uuid
        .into_iter()
        .filter(|id| manager.instance(*id).is_some())
        .collect();
    let result = manager
        .retain_network_instances(&keep)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string());
    manager.notify_runtime_control_changed();
    result
}

#[tauri::command]
async fn import_local_proxy_subscription(
    input: String,
    include_regex: Option<String>,
    exclude_regex: Option<String>,
) -> Result<vela_proxy_compat::subscription::SubscriptionParseResult, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("subscription input is empty".to_owned());
    }
    let raw_content = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol init failed: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .timeout(std::time::Duration::from_secs(20))
            .user_agent("clash.meta/1.19 Vela/3.0")
            .build()
            .map_err(|e| e.to_string())?;
        let resp = http
            .get(trimmed)
            .send()
            .await
            .map_err(|e| format!("fetch subscription failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("subscription HTTP {}", resp.status().as_u16()));
        }
        resp.text()
            .await
            .map_err(|e| format!("read subscription body failed: {e}"))?
    } else {
        trimmed.to_owned()
    };

    vela_proxy_compat::subscription::parse_subscription(
        &raw_content,
        &vela_proxy_compat::subscription::SubscriptionParseOptions {
            include_regex,
            exclude_regex,
            ..Default::default()
        },
    )
    .map_err(|e| format!("parse subscription failed: {e}"))
}

#[tauri::command]
async fn select_proxy_group_target(
    instance_id: String,
    group_name: String,
    target_id: String,
    mode_override: Option<String>,
) -> Result<SelectProxyGroupTargetResponse, String> {
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let client = client_manager
        .rpc_manager
        .rpc_client()
        .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string());
    let resp = client
        .select_proxy_group_target(
            BaseController::default(),
            SelectProxyGroupTargetRequest {
                inst_id: Some(instance_id.into()),
                group_name,
                target_id,
                mode_override,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    if !resp.ok {
        return Err(resp
            .error_msg
            .unwrap_or_else(|| "select proxy group target rejected".to_owned()));
    }
    Ok(resp)
}

#[tauri::command]
async fn trigger_proxy_probe(
    instance_id: String,
    group_name: Option<String>,
) -> Result<Vec<ProxyEndpointRuntime>, String> {
    use vela::proto::rpc_types::controller::Controller as _;
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let client = client_manager
        .rpc_manager
        .rpc_client()
        .scoped_client::<ProxyPolicyRpcClientFactory<BaseController>>(1, 1, "".to_string());
    let mut ctrl = BaseController::default();
    ctrl.set_timeout_ms(20_000);
    let resp = client
        .trigger_proxy_probe(
            ctrl,
            TriggerProxyProbeRequest {
                inst_id: Some(instance_id.into()),
                group_name,
                endpoint_id: None,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(resp.endpoints)
}

#[tauri::command]
async fn patch_vpn_portal_clients(
    app: AppHandle,
    instance_id: String,
    action: String,
    name: Option<String>,
    virtual_ip: Option<String>,
    groups: Option<Vec<String>>,
) -> Result<(), String> {
    let instance_id = instance_id
        .parse::<uuid::Uuid>()
        .map_err(|e| e.to_string())?;
    let action = match action.as_str() {
        "add" => ConfigPatchAction::Add,
        "remove" => ConfigPatchAction::Remove,
        "clear" => ConfigPatchAction::Clear,
        other => return Err(format!("invalid vpn portal client patch action: {other}")),
    };
    let client = if action == ConfigPatchAction::Clear {
        None
    } else {
        Some(VpnPortalClientConfig {
            name: name.unwrap_or_default(),
            virtual_ip: virtual_ip.unwrap_or_default(),
            groups: groups.unwrap_or_default(),
        })
    };

    let client_manager = get_client_manager!()?;
    client_manager
        .patch_vpn_portal_clients(
            manager::GuiHost(app),
            instance_id,
            vec![VpnPortalClientPatch {
                action: action as i32,
                client,
            }],
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_logging_level(level: String) -> Result<(), String> {
    get_client_manager!()?
        .set_logging_level(level.clone())
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(target_os = "android")]
static ANDROID_TUN_LEASES: android_tun_lease::AndroidTunLeases =
    android_tun_lease::AndroidTunLeases::new();

#[cfg(target_os = "android")]
struct NativeTunStopListener {
    ready: bool,
    registering: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

#[cfg(target_os = "android")]
static NATIVE_TUN_STOP_LISTENER: Mutex<NativeTunStopListener> =
    Mutex::const_new(NativeTunStopListener {
        ready: false,
        registering: None,
    });

#[cfg(target_os = "android")]
struct NativeNetworkListener {
    ready: bool,
    registering: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

#[cfg(target_os = "android")]
static NATIVE_NETWORK_LISTENER: Mutex<NativeNetworkListener> =
    Mutex::const_new(NativeNetworkListener {
        ready: false,
        registering: None,
    });

#[cfg(target_os = "android")]
pub(crate) async fn register_native_network_listener(app: &AppHandle) -> Result<(), String> {
    use tauri_plugin_vpnservice::VpnserviceExt;

    let mut listener = NATIVE_NETWORK_LISTENER.lock().await;
    if listener.ready {
        return Ok(());
    }
    if listener.registering.is_none() {
        let app = app.clone();
        listener.registering = Some(tokio::task::spawn_blocking(move || {
            app.vpnservice()
                .register_network_listener(|event| {
                    let flush_caches = event.network_changed.unwrap_or(true);
                    let physical_mtu = event.mtu.filter(|&m| m >= 1280);
                    let dns_servers = event
                        .dns_servers
                        .map(|servers| {
                            servers
                                .into_iter()
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                        })
                        .filter(|servers| !servers.is_empty());
                    let physical_networks = event.physical_networks.map(|nets| {
                        nets.into_iter()
                            .map(|item| AndroidPhysicalNetworkPayload {
                                network_handle: item.network_handle,
                                interface_name: item.interface_name,
                                is_wifi: item.is_wifi,
                                is_cellular: item.is_cellular,
                                is_primary: item.is_primary,
                            })
                            .collect()
                    });
                    // Do not block Android's ConnectivityManager/binder thread while flushing caches.
                    tauri::async_runtime::spawn(async move {
                        apply_network_changed(
                            flush_caches,
                            physical_mtu,
                            dns_servers,
                            physical_networks,
                        );
                    });
                })
                .map_err(|_| "native VPN network listener registration failed".to_owned())
        }));
    }
    let registration = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        listener
            .registering
            .as_mut()
            .expect("registration is initialized"),
    )
    .await;
    match registration {
        Ok(result) => {
            listener.registering.take();
            result.map_err(|_| "native VPN network listener task failed")??;
            listener.ready = true;
            Ok(())
        }
        Err(_) => Err("native VPN network listener is still registering".to_owned()),
    }
}

#[cfg(target_os = "android")]
async fn ensure_native_tun_stop_listener(app: &AppHandle) -> Result<(), String> {
    use tauri_plugin_vpnservice::VpnserviceExt;

    if let Err(error) = register_native_network_listener(app).await {
        eprintln!("Native VPN network listener registration warning: {error}");
    }

    let mut listener = NATIVE_TUN_STOP_LISTENER.lock().await;
    if listener.ready {
        return Ok(());
    }
    if listener.registering.is_none() {
        let app = app.clone();
        listener.registering = Some(tokio::task::spawn_blocking(move || {
            app.vpnservice()
                .register_native_stop_listener(|status| {
                    let system_revoked = status.stop_reason.as_deref() == Some("system_revoked");
                    let instance_id = status
                        .instance_id
                        .as_deref()
                        .and_then(|id| id.parse::<Uuid>().ok());
                    let request_id = status.request_id.as_deref();
                    let pending_request_id = status.pending_request_id.as_deref();

                    let matched_lease = match (instance_id, request_id) {
                        (Some(inst_id), Some(req_id)) => {
                            ANDROID_TUN_LEASES.cancel_matching(inst_id, req_id)
                        }
                        _ => None,
                    }
                    .or_else(|| {
                        if system_revoked {
                            pending_request_id
                                .and_then(|req| ANDROID_TUN_LEASES.cancel_matching_request_id(req))
                                .or_else(|| ANDROID_TUN_LEASES.cancel_current())
                        } else {
                            None
                        }
                    });

                    if !system_revoked && matched_lease.is_none() {
                        return;
                    }
                    let pause_for_revocation =
                        system_revoked && LOCAL_CLIENT_LIFECYCLE.pause_for_native_stop();
                    if !pause_for_revocation && matched_lease.is_none() {
                        return;
                    }
                    // 同步取消租约后立即释放 Android 主线程；即使 WebView 未收到 JS 事件也能完成清理。
                    tauri::async_runtime::spawn(async move {
                        let result = if pause_for_revocation {
                            LOCAL_CLIENT_LIFECYCLE
                                .stop(
                                    std::time::Duration::from_secs(15),
                                    stop_current_android_networks(),
                                )
                                .await
                        } else if let Some(lease) = matched_lease {
                            cleanup_android_tun(lease).await
                        } else {
                            Ok(())
                        };
                        if let Err(error) = result {
                            eprintln!("Native VPN TUN cleanup failed: {error}");
                        }
                    });
                })
                .map_err(|_| "native VPN stop listener registration failed".to_owned())
        }));
    }
    let registration = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        listener
            .registering
            .as_mut()
            .expect("registration is initialized"),
    )
    .await;
    match registration {
        Ok(result) => {
            listener.registering.take();
            result.map_err(|_| "native VPN stop listener task failed")??;
            listener.ready = true;
            Ok(())
        }
        Err(_) => Err("native VPN stop listener is still registering".to_owned()),
    }
}

#[cfg(target_os = "android")]
async fn detach_android_tun_locked(
    lease: &Arc<android_tun_lease::AndroidTunLease>,
) -> Result<(), String> {
    if !ANDROID_TUN_LEASES.is_current(lease) {
        return Ok(());
    }
    // 复用相同 UUID 并不代表拥有替换后的 Core 网卡，仅对接收本次绑定的具体实例执行清理。
    let mut members = lease.bound_members::<NativeCoreInstance>();
    if members.is_empty() {
        members.extend(lease.bound_instance::<NativeCoreInstance>());
    }
    for instance in members {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            vela::instance::factory::detach_native_tun_fd_confirmed(&instance),
        )
        .await
        .map_err(|_| "Core TUN cleanup timed out")?
        .map_err(|_| "Core TUN cleanup failed")?;
    }
    ANDROID_TUN_LEASES.finish_if_current(lease);
    Ok(())
}

#[cfg(target_os = "android")]
async fn cleanup_android_tun(lease: Arc<android_tun_lease::AndroidTunLease>) -> Result<(), String> {
    // 调用方可能在其他变更尚未结束时超时返回；丢弃 JoinHandle 不会取消后台清理任务。
    let cleanup = tauri::async_runtime::spawn(async move {
        let manager = INSTANCE_MANAGER.read().await.clone();
        if let Some(manager) = manager {
            let _mutation = manager.mutation_lock().lock_owned().await;
            detach_android_tun_locked(&lease).await
        } else {
            detach_android_tun_locked(&lease).await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), cleanup)
        .await
        .map_err(|_| "Core TUN cleanup is still pending")?
        .map_err(|_| "Core TUN cleanup task failed")?
}

#[tauri::command]
async fn clear_tun_fd(instance_id: String, request_id: String) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        let instance_id = instance_id
            .parse::<Uuid>()
            .map_err(|_| "invalid TUN instance id")?;
        if let Some(lease) = ANDROID_TUN_LEASES.cancel_matching(instance_id, &request_id) {
            cleanup_android_tun(lease).await?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (instance_id, request_id);
        Err("mobile TUN cleanup is only supported on Android".to_owned())
    }
}

#[tauri::command]
async fn set_tun_fd(
    app: AppHandle,
    fd: i32,
    instance_id: Option<String>,
    request_id: Option<String>,
) -> Result<(), String> {
    if fd <= 0 {
        return Err("invalid TUN file descriptor".to_owned());
    }
    #[cfg(target_os = "android")]
    {
        if instance_id.is_none() || request_id.as_deref().is_none_or(str::is_empty) {
            return Err("Android TUN attachment requires instance and request ids".to_owned());
        }
        ensure_native_tun_stop_listener(&app).await?;
    }
    let Some(instance_manager) = INSTANCE_MANAGER.read().await.clone() else {
        return Err("set_tun_fd is not supported in remote mode".to_string());
    };
    let _mutation = instance_manager.mutation_lock().lock_owned().await;
    #[cfg(target_os = "android")]
    if LOCAL_CLIENT_LIFECYCLE.is_paused() {
        return Err("local client is paused".to_owned());
    }
    let target = {
        let enabled = collect_enabled_tun_ids(&instance_manager)?;
        match instance_id {
            Some(value) => {
                let requested = value
                    .parse::<Uuid>()
                    .map_err(|_| "invalid TUN instance id")?;
                enabled
                    .into_iter()
                    .find(|id| *id == requested)
                    .ok_or("requested TUN instance is not enabled")?
            }
            None => enabled
                .into_iter()
                .next()
                .ok_or("no enabled TUN instance")?,
        }
    };
    #[cfg(target_os = "android")]
    {
        use std::os::fd::FromRawFd;
        use tauri_plugin_vpnservice::VpnserviceExt;

        // 替换绑定前必须先释放旧租约，再切换当前归属身份。
        if let Some(previous) = ANDROID_TUN_LEASES.current() {
            ANDROID_TUN_LEASES.cancel_matching(previous.instance_id, &previous.request_id);
            detach_android_tun_locked(&previous).await?;
        }
        let instance = instance_manager
            .instance(target)
            .ok_or("requested TUN instance is no longer available")?;
        let lease = ANDROID_TUN_LEASES.begin(target, request_id.expect("request id validated"));
        if !lease.bind_instance(&instance) {
            ANDROID_TUN_LEASES.cancel_matching(lease.instance_id, &lease.request_id);
            ANDROID_TUN_LEASES.finish_if_current(&lease);
            return Err("TUN instance identity is already bound".to_owned());
        }
        let result: Result<(), String> = async {
            // 即使 Android 并发关闭了原始 fd，fcntl 也能安全返回错误。
            let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 1) };
            if duplicate < 0 {
                return Err("TUN descriptor is no longer available".to_owned());
            }
            // 复制成功后即获得独占所有权的新文件描述符。
            let owned_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) };
            let handle = app.clone();
            let snapshot = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                tokio::task::spawn_blocking(move || {
                    handle
                        .vpnservice()
                        .get_vpn_status(tauri_plugin_vpnservice::VoidRequest {})
                }),
            )
            .await
            .map_err(|_| "VPN status query timed out")?
            .map_err(|_| "VPN status query task failed")?
            .map_err(|_| "VPN status is unavailable")?;
            if !snapshot.running
                || snapshot.established != Some(true)
                || snapshot.state.as_deref() != Some("established")
                || snapshot.request_id.as_deref() != Some(lease.request_id.as_str())
                || snapshot
                    .instance_id
                    .as_deref()
                    .and_then(|id| id.parse::<Uuid>().ok())
                    != Some(target)
                || snapshot.fd != Some(fd)
                || lease.is_cancelled()
                || LOCAL_CLIENT_LIFECYCLE.is_paused()
            {
                return Err("TUN request is no longer current".to_owned());
            }
            if !instance_manager.instance(target).is_some_and(|current| {
                Arc::ptr_eq(&instance, &current) && lease.matches_instance(&current)
            }) {
                return Err("TUN Core instance was replaced".to_owned());
            }
            tokio::select! {
                biased;
                _ = lease.cancelled() => Err("TUN request was canceled".to_owned()),
                result = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    async {
                        use std::os::fd::AsRawFd;
                        let ids = collect_enabled_tun_ids(&instance_manager)?;
                        // 在发起成员挂载操作前先绑定全部目标实例，确保取消时可清理已完成与进行中的成员。
                        for id in &ids {
                            if let Some(member) = instance_manager.instance(*id) {
                                lease.bind_member(&member);
                            }
                        }
                        let attached = vela::instance::factory::attach_mobile_tun_fd(
                            instance_manager.as_ref(),
                            owned_fd.as_raw_fd(),
                            Some(&ids),
                        )
                        .await
                        .map_err(|error| error.to_string())?;
                        if !attached.instance_ids.contains(&target) {
                            return Err(
                                "requested network conflicts with the shared TUN configuration"
                                    .to_owned(),
                            );
                        }
                        Ok::<(), String>(())
                    },
                ) => result
                    .map_err(|_| "Core TUN installation timed out")?
                    .map_err(|_| "Core TUN installation failed".to_owned()),
            }
        }
        .await;
        if result.is_err()
            || lease.is_cancelled()
            || LOCAL_CLIENT_LIFECYCLE.is_paused()
            || !instance_manager
                .instance(target)
                .is_some_and(|current| lease.matches_instance(&current))
        {
            ANDROID_TUN_LEASES.cancel_matching(lease.instance_id, &lease.request_id);
            detach_android_tun_locked(&lease).await?;
            return Err(result
                .err()
                .unwrap_or_else(|| "TUN request was canceled".to_owned()));
        }
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (&app, &request_id);
        instance_manager
            .attach_tun_fd(target, fd)
            .map_err(|error| error.to_string())
    }
}

#[tauri::command]
async fn reconfigure_tun_fd(
    app: AppHandle,
    fd: i32,
    instance_id: String,
    request_id: String,
    instance_ids: Option<Vec<String>>,
) -> Result<(), String> {
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, fd, instance_id, request_id, instance_ids);
        Err("reconfigure_tun_fd is only supported on Android".to_owned())
    }
    #[cfg(target_os = "android")]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        use tauri_plugin_vpnservice::VpnserviceExt;

        if fd <= 0 {
            return Err("invalid TUN file descriptor".to_owned());
        }
        if instance_id.trim().is_empty() || request_id.trim().is_empty() {
            return Err("Android TUN reconfiguration requires instance and request ids".to_owned());
        }
        ensure_native_tun_stop_listener(&app).await?;
        let Some(instance_manager) = INSTANCE_MANAGER.read().await.clone() else {
            return Err("reconfigure_tun_fd is not supported in remote mode".to_owned());
        };
        let _mutation = instance_manager.mutation_lock().lock_owned().await;
        if LOCAL_CLIENT_LIFECYCLE.is_paused() {
            return Err("local client is paused".to_owned());
        }

        let target = instance_id
            .parse::<Uuid>()
            .map_err(|_| "invalid TUN instance id")?;
        let enabled_ids = collect_enabled_tun_ids(&instance_manager)?;
        if !enabled_ids.contains(&target) {
            return Err("requested TUN instance is not enabled".to_owned());
        }
        let ids = match instance_ids {
            Some(explicit) if !explicit.is_empty() => {
                let mut filtered = Vec::with_capacity(explicit.len() + 1);
                for raw in explicit {
                    if let Ok(parsed) = raw.trim().parse::<Uuid>() {
                        if enabled_ids.contains(&parsed) && !filtered.contains(&parsed) {
                            filtered.push(parsed);
                        }
                    }
                }
                if !filtered.contains(&target) {
                    filtered.insert(0, target);
                }
                filtered
            }
            _ => enabled_ids,
        };
        let instance = instance_manager
            .instance(target)
            .ok_or("requested TUN instance is no longer available")?;

        let existing_lease = ANDROID_TUN_LEASES.current();
        if existing_lease
            .as_ref()
            .is_some_and(|lease| lease.is_cancelled())
        {
            return Err("TUN request was canceled".to_owned());
        }

        // Duplicate the incoming fd BEFORE verifying pending_fd / pending_request_id against Android.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 1) };
        if duplicate < 0 {
            return Err("TUN descriptor is no longer available".to_owned());
        }
        let owned_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) };

        let handle = app.clone();
        let snapshot = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::task::spawn_blocking(move || {
                handle
                    .vpnservice()
                    .get_vpn_status(tauri_plugin_vpnservice::VoidRequest {})
            }),
        )
        .await
        .map_err(|_| "VPN status query timed out")?
        .map_err(|_| "VPN status query task failed")?
        .map_err(|_| "VPN status is unavailable")?;

        if !snapshot.running
            || snapshot.state.as_deref() != Some("established")
            || snapshot.pending_fd != Some(fd)
            || snapshot.pending_request_id.as_deref() != Some(request_id.as_str())
            || existing_lease
                .as_ref()
                .is_some_and(|lease| lease.is_cancelled())
            || LOCAL_CLIENT_LIFECYCLE.is_paused()
        {
            return Err("TUN request is no longer current".to_owned());
        }
        if !instance_manager
            .instance(target)
            .is_some_and(|current| Arc::ptr_eq(&instance, &current))
        {
            return Err("TUN Core instance was replaced".to_owned());
        }

        // Bind all candidate members onto existing_lease BEFORE calling reconfigure_mobile_tun_fd
        // so that any concurrent cancellation/cleanup detaches newly attached members as well.
        // If reconfigure fails before replace_in_place commits, detach only newly attempted
        // members (preserving previous_members for rollback) and restore existing_lease members.
        let previous_members: Vec<Arc<NativeCoreInstance>> = existing_lease
            .as_ref()
            .map(|lease| {
                let mut prev = lease.bound_members::<NativeCoreInstance>();
                if prev.is_empty() {
                    prev.extend(lease.bound_instance::<NativeCoreInstance>());
                }
                prev
            })
            .unwrap_or_default();
        let candidate_members: Vec<Arc<NativeCoreInstance>> = ids
            .iter()
            .filter_map(|id| instance_manager.instance(*id))
            .collect();
        if let Some(lease) = existing_lease.as_ref() {
            for member in &candidate_members {
                lease.bind_member(member);
            }
        }

        // In-place descriptor swap: NEVER call detach_android_tun_locked on the previous lease;
        // retain existing ANDROID_TUN_LEASES members intact if installation fails so caller can retry/rollback.
        let attach_outcome: Result<MobileTunConfig, String> = tokio::select! {
            biased;
            _ = async {
                if let Some(lease) = existing_lease.as_ref() {
                    lease.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => Err("TUN request was canceled".to_owned()),
            result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                vela::instance::factory::reconfigure_mobile_tun_fd(
                    instance_manager.as_ref(),
                    owned_fd.as_raw_fd(),
                    Some(&ids),
                ),
            ) => match result {
                Err(_) => Err("Core TUN installation timed out".to_owned()),
                Ok(Err(error)) => {
                    eprintln!("reconfigure_tun_fd attach_mobile_tun_fd failed: {error:#}");
                    Err("Core TUN installation failed".to_owned())
                }
                Ok(Ok(attached)) => Ok(attached),
            },
        };

        let attached = match attach_outcome {
            Ok(attached) => attached,
            Err(err) => {
                detach_uncommitted_android_tun_members(
                    &candidate_members,
                    &previous_members,
                    existing_lease.as_ref(),
                )
                .await;
                return Err(err);
            }
        };

        if !attached.instance_ids.contains(&target) {
            detach_uncommitted_android_tun_members(
                &candidate_members,
                &previous_members,
                existing_lease.as_ref(),
            )
            .await;
            return Err("requested network conflicts with the shared TUN configuration".to_owned());
        }
        if LOCAL_CLIENT_LIFECYCLE.is_paused()
            || !instance_manager
                .instance(target)
                .is_some_and(|current| Arc::ptr_eq(&instance, &current))
        {
            detach_uncommitted_android_tun_members(
                &candidate_members,
                &previous_members,
                existing_lease.as_ref(),
            )
            .await;
            return Err("TUN request was canceled".to_owned());
        }

        let attached_members: Vec<Arc<NativeCoreInstance>> = attached
            .instance_ids
            .iter()
            .filter_map(|id| instance_manager.instance(*id))
            .collect();
        if let Some(lease) = existing_lease.as_ref() {
            let mut keep = previous_members.clone();
            for member in &attached_members {
                if !keep.iter().any(|k| Arc::ptr_eq(k, member)) {
                    keep.push(member.clone());
                }
            }
            lease.retain_members(&keep);
        }
        if ANDROID_TUN_LEASES
            .replace_in_place(
                existing_lease.as_ref(),
                target,
                request_id,
                &instance,
                &attached_members,
            )
            .is_err()
        {
            detach_uncommitted_android_tun_members(
                &candidate_members,
                &previous_members,
                existing_lease.as_ref(),
            )
            .await;
            return Err("TUN request was canceled".to_owned());
        }
        Ok(())
    }
}

#[cfg(target_os = "android")]
async fn detach_uncommitted_android_tun_members(
    candidate_members: &[Arc<NativeCoreInstance>],
    previous_members: &[Arc<NativeCoreInstance>],
    existing_lease: Option<&Arc<android_tun_lease::AndroidTunLease>>,
) {
    for member in candidate_members {
        let was_previous = previous_members
            .iter()
            .any(|prev| Arc::ptr_eq(prev, member));
        if !was_previous {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                vela::instance::factory::detach_native_tun_fd_confirmed(member),
            )
            .await;
        }
    }
    if let Some(lease) = existing_lease
        && !lease.is_cancelled()
    {
        lease.retain_members(previous_members);
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AndroidPhysicalNetworkPayload {
    network_handle: String,
    #[serde(default)]
    interface_name: String,
    #[serde(default)]
    is_wifi: bool,
    #[serde(default)]
    is_cellular: bool,
    #[serde(default)]
    is_primary: bool,
}

fn apply_network_changed(
    flush_caches: bool,
    physical_mtu: Option<u32>,
    dns_servers: Option<Vec<String>>,
    physical_networks: Option<Vec<AndroidPhysicalNetworkPayload>>,
) {
    if let Some(networks) = physical_networks {
        let parsed = networks
            .into_iter()
            .filter_map(|item| {
                let handle = item.network_handle.trim().parse::<u64>().ok()?;
                Some(vela::AndroidPhysicalNetwork {
                    network_handle: handle,
                    interface_name: item.interface_name,
                    is_wifi: item.is_wifi,
                    is_cellular: item.is_cellular,
                    is_primary: item.is_primary,
                })
            })
            .collect();
        vela::set_android_physical_networks(parsed);
    }
    vela::on_network_changed(flush_caches, physical_mtu, dns_servers);
}

#[tauri::command]
fn on_network_changed(
    flush_caches: Option<bool>,
    physical_mtu: Option<u32>,
    dns_servers: Option<Vec<String>>,
    physical_networks: Option<Vec<AndroidPhysicalNetworkPayload>>,
) {
    apply_network_changed(
        flush_caches.unwrap_or(true),
        physical_mtu,
        dns_servers,
        physical_networks,
    );
}

#[tauri::command]
fn set_compat_tun_mtu(mtu: Option<u32>) {
    vela::set_compat_tun_mtu(mtu);
}

#[tauri::command]
async fn get_mobile_tun_config(instance_ids: Vec<Uuid>) -> Result<MobileTunConfig, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let manager = INSTANCE_MANAGER
            .read()
            .await
            .clone()
            .ok_or("mobile TUN requires local mode")?;
        Ok(vela::instance::factory::get_mobile_tun_config(manager.as_ref(), &instance_ids).await)
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = instance_ids;
        Err("mobile TUN configuration is unavailable".to_owned())
    }
}

#[tauri::command]
async fn list_network_instance_ids(
    app: AppHandle,
) -> Result<ListNetworkInstanceIdsJsonResp, String> {
    get_client_manager!()?
        .handle_list_network_instance_ids(manager::GuiHost(app))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remove_network_instance(
    app: AppHandle,
    instance_id: String,
) -> Result<OperationOutcome, String> {
    let instance_id = instance_id
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let _mutation = GUI_CONFIG_MUTATION.lock().await;
    ensure_user_owned_config(&client_manager, &app, instance_id).await?;
    client_manager
        .stop_network(&manager::GuiHost(app), instance_id, true)
        .await
}

async fn ensure_user_owned_config(
    client_manager: &manager::GUIClientManager,
    app: &AppHandle,
    instance_id: Uuid,
) -> Result<(), String> {
    match client_manager
        .handle_get_network_config_with_source(manager::GuiHost(app.clone()), instance_id)
        .await
    {
        Ok((_, ConfigSource::Web)) => {
            Err("managed configuration is controlled by its controller".to_owned())
        }
        Ok(_) | Err(RemoteClientError::NotFound(_)) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

#[tauri::command]
async fn update_network_config_state(
    app: AppHandle,
    instance_id: String,
    disabled: bool,
) -> Result<OperationOutcome, String> {
    let instance_id = instance_id
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let _mutation = GUI_CONFIG_MUTATION.lock().await;
    let (_cfg, source) = client_manager
        .handle_get_network_config_with_source(manager::GuiHost(app.clone()), instance_id)
        .await
        .map_err(|e| e.to_string())?;
    if source == ConfigSource::Web {
        return Err("managed network lifecycle is controlled by its controller".to_owned());
    }
    if disabled {
        client_manager
            .stop_network(&manager::GuiHost(app), instance_id, false)
            .await
    } else {
        client_manager
            .enable_network(&manager::GuiHost(app), instance_id)
            .await
    }
}

#[tauri::command]
async fn save_network_config(app: AppHandle, cfg: NetworkConfig) -> Result<(), String> {
    let instance_id = cfg
        .instance_id()
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let _mutation = GUI_CONFIG_MUTATION.lock().await;
    ensure_user_owned_config(&client_manager, &app, instance_id).await?;
    client_manager
        .handle_save_network_config(manager::GuiHost(app), instance_id, cfg)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_remote_network_config(
    app: AppHandle,
    cfg: NetworkConfig,
) -> Result<NetworkConfig, String> {
    if INSTANCE_MANAGER.read().await.is_some() {
        return Err("remote persistence requires service or remote mode".to_owned());
    }
    let instance_id = cfg
        .instance_id()
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    let client_manager = get_client_manager!()?;
    let _mutation = GUI_CONFIG_MUTATION.lock().await;
    client_manager
        .handle_save_remote_network_config(manager::GuiHost(app), instance_id, cfg)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_saved_remote_config(
    app: AppHandle,
    instance_id: String,
) -> Result<NetworkConfig, String> {
    if INSTANCE_MANAGER.read().await.is_some() {
        return Err("remote persistence requires service or remote mode".to_owned());
    }
    let instance_id = instance_id
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    get_client_manager!()?
        .handle_get_saved_remote_network_config(manager::GuiHost(app), instance_id)
        .await
        .map(|(config, _)| config)
        .map_err(remote_persistence_error)
}

fn remote_persistence_error(error: RemoteClientError<anyhow::Error>) -> String {
    use vela::proto::rpc_types::error::Error as RpcError;
    let unsupported = match &error {
        RemoteClientError::Other(message) => {
            message
                == "remote process does not support reading persisted configuration; upgrade the remote Core"
        }
        RemoteClientError::RpcError(RpcError::ExecutionError(error)) => {
            error.to_string().lines().next()
                == Some("durable configuration is unsupported for this instance")
        }
        _ => false,
    };
    if unsupported {
        "REMOTE_PERSISTENCE_UNSUPPORTED".to_owned()
    } else {
        error.to_string()
    }
}

#[cfg(test)]
mod remote_persistence_error_tests {
    use super::*;
    use vela::proto::rpc_types::error::Error as RpcError;

    #[test]
    fn only_explicit_old_or_pathless_capabilities_allow_live_fallback() {
        let old = RemoteClientError::Other("remote process does not support reading persisted configuration; upgrade the remote Core".to_owned());
        assert_eq!(
            remote_persistence_error(old),
            "REMOTE_PERSISTENCE_UNSUPPORTED"
        );
        let pathless = RemoteClientError::RpcError(RpcError::ExecutionError(anyhow::anyhow!(
            "durable configuration is unsupported for this instance"
        )));
        assert_eq!(
            remote_persistence_error(pathless),
            "REMOTE_PERSISTENCE_UNSUPPORTED"
        );
        for message in [
            "persisted instance configuration not found",
            "persisted configuration is unavailable or read-only",
            "persisted instance configuration is invalid",
            "durable read timed out",
            "unrelated error: durable configuration is unsupported for this instance",
        ] {
            let error =
                RemoteClientError::RpcError(RpcError::ExecutionError(anyhow::anyhow!(message)));
            assert_ne!(
                remote_persistence_error(error),
                "REMOTE_PERSISTENCE_UNSUPPORTED"
            );
        }
    }
}

#[tauri::command]
async fn validate_config(
    app: AppHandle,
    config: NetworkConfig,
) -> Result<ValidateConfigResponse, String> {
    get_client_manager!()?
        .handle_validate_config(manager::GuiHost(app), config)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_config(app: AppHandle, instance_id: String) -> Result<NetworkConfig, String> {
    let instance_id = instance_id
        .parse()
        .map_err(|e: uuid::Error| e.to_string())?;
    let res = get_client_manager!()?
        .handle_get_network_config(manager::GuiHost(app), instance_id)
        .await;
    match res {
        Ok(cfg) => Ok(cfg),
        Err(err) => {
            if instance_id == vela::LOCAL_PROXY_INSTANCE_ID {
                if let Some(instance_manager) = INSTANCE_MANAGER.read().await.clone() {
                    if let Some(toml) = instance_manager.config(instance_id) {
                        return NetworkConfig::new_from_config(&toml).map_err(|e| e.to_string());
                    }
                }
            }
            Err(err.to_string())
        }
    }
}

#[tauri::command]
async fn load_configs(
    app: AppHandle,
    configs: Vec<manager::StoredGuiConfig>,
    enabled_networks: Vec<String>,
) -> Result<(), String> {
    get_client_manager!()?
        .load_configs(manager::GuiHost(app), configs, enabled_networks)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn get_network_metas(
    app: AppHandle,
    instance_ids: Vec<uuid::Uuid>,
) -> Result<GetNetworkMetasResponse, String> {
    get_client_manager!()?
        .handle_get_network_metas(manager::GuiHost(app), instance_ids)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
#[tauri::command]
fn init_service() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "android"))]
#[tauri::command]
fn init_service(app: AppHandle, opts: Option<service::ServiceOptions>) -> Result<(), String> {
    match opts {
        Some(args) => {
            let path = std::path::Path::new(&args.config_dir);
            if !path.exists() {
                std::fs::create_dir_all(&args.config_dir).map_err(|e| e.to_string())?;
            } else if !path.is_dir() {
                return Err("config_dir exists but is not a directory".to_string());
            }
            let path = std::path::Path::new(&args.file_log_dir);
            if !path.exists() {
                std::fs::create_dir_all(&args.file_log_dir).map_err(|e| e.to_string())?;
            } else if !path.is_dir() {
                return Err("file_log_dir exists but is not a directory".to_string());
            }

            let machine_id = vela::common::resolve_machine_id(
                &gui_machine_id_options(&app).map_err(|e| format!("{:#}", e))?,
            )
            .map_err(|e| format!("{:#}", e))?;
            service::install(args, machine_id).map_err(|e| format!("{:#}", e))?;
        }
        None => {
            service::uninstall().map_err(|e| format!("{:#}", e))?;
        }
    }
    Ok(())
}

#[tauri::command]
fn set_service_status(_enable: bool) -> Result<(), String> {
    #[cfg(not(target_os = "android"))]
    {
        service::set_status(_enable).map_err(|e| format!("{:#}", e))?;
    }
    Ok(())
}

#[tauri::command]
fn get_service_status() -> Result<&'static str, String> {
    #[cfg(not(target_os = "android"))]
    {
        use vela::service_manager::ServiceStatus;
        let status = service::status().map_err(|e| format!("{:#}", e))?;
        match status {
            ServiceStatus::NotInstalled => Ok("NotInstalled"),
            ServiceStatus::Stopped(_) => Ok("Stopped"),
            ServiceStatus::Running => Ok("Running"),
        }
    }
    #[cfg(target_os = "android")]
    {
        Ok("NotInstalled")
    }
}

fn normalize_normal_mode_rpc_portal(portal: &str) -> Result<(url::Url, url::Url), String> {
    let portal_url: url::Url = portal
        .parse()
        .map_err(|e| format!("invalid rpc portal: {:#}", e))?;
    let bind_url = portal_url.clone();
    let mut connect_url = portal_url.clone();
    // 监听地址为 0.0.0.0 时，本地连接地址转换为 127.0.0.1。
    if connect_url.host_str() == Some("0.0.0.0") {
        connect_url.set_host(Some("127.0.0.1")).unwrap();
    }
    Ok((bind_url, connect_url))
}

async fn resolve_rpc_bind_url(url: &url::Url) -> Result<std::net::SocketAddr, String> {
    if url.scheme() != "tcp" {
        return Err(format!("RPC portal requires tcp URL: {url}"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| format!("RPC portal has no host: {url}"))?;
    let port = url.port().unwrap_or(11010);
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| format!("failed to resolve RPC portal {url}: {error}"))?
        .next()
        .ok_or_else(|| format!("RPC portal has no resolved address: {url}"))
}

#[tauri::command]
async fn init_rpc_connection(
    app: AppHandle,
    is_normal_mode: bool,
    url: Option<String>,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    let repository: Option<
        Arc<dyn vela_core::management::application_client::ConfigRepository>,
    > = {
        let repository = app
            .try_state::<Arc<android_management::Repository>>()
            .ok_or("Android management storage is not initialized")?
            .inner()
            .clone();
        Some(repository)
    };
    #[cfg(not(target_os = "android"))]
    let repository = None;
    let mut client_manager_guard =
        tokio::time::timeout(std::time::Duration::from_secs(5), CLIENT_MANAGER.write())
            .await
            .map_err(|_| "Failed to acquire write lock for client manager")?;
    let mut instance_manager_guard = INSTANCE_MANAGER
        .try_write()
        .map_err(|_| "Failed to acquire write lock for instance manager")?;
    #[cfg(target_os = "linux")]
    if GUI_EXITING.load(std::sync::atomic::Ordering::Acquire) {
        return Err("Vela is shutting down".to_string());
    }
    let mut rpc_server_guard = RPC_SERVER
        .try_lock()
        .map_err(|_| "Failed to acquire lock for rpc server")?;

    let mut client_url = url.clone();
    let mut local_process_runtime = None;
    if is_normal_mode {
        let created_instance_manager = instance_manager_guard.is_none();
        let instance_manager = if let Some(im) = instance_manager_guard.as_ref().cloned() {
            im
        } else {
            Arc::new(native_instance_manager())
        };

        if created_instance_manager || vela::global_device_proxy_manager().is_none() {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("Failed to resolve app data directory: {e}"))?;
            let proxy_state_dir =
                vela::common::resolve_proxy_state_dir(Some(app_data_dir.as_path()), None)
                    .map_err(|e| format!("Failed to resolve proxy state directory: {e:#}"))?;
            let resolved_machine_id = match gui_machine_id_options(&app) {
                Ok(opts) => tokio::task::spawn_blocking(move || {
                    vela::common::resolve_machine_id(&opts).ok()
                })
                .await
                .ok()
                .flatten(),
                Err(_) => None,
            };
            vela::set_proxy_host_identity(Some(proxy_state_dir.clone()), resolved_machine_id);
            let current_controller_url = CURRENT_CONTROLLER_URL.read().await.clone();
            let controller_scope = match (current_controller_url.as_ref(), resolved_machine_id) {
                (Some(ctrl_url), Some(machine_id)) => {
                    vela::compute_controller_scope(std::slice::from_ref(ctrl_url), None, machine_id)
                }
                _ => read_persisted_proxy_controller_scope(&proxy_state_dir),
            };
            ensure_device_proxy_state_listener(app.clone());
            #[cfg(target_os = "android")]
            if let Err(error) = register_native_network_listener(&app).await {
                eprintln!("Native VPN network listener registration warning: {error}");
            }
            #[cfg(target_os = "android")]
            let initial_paused = LOCAL_CLIENT_LIFECYCLE.is_paused();
            #[cfg(not(target_os = "android"))]
            let initial_paused = false;
            vela::init_global_device_proxy_manager(
                instance_manager.clone(),
                vela::DeviceProxyManagerConfig {
                    state_dir: proxy_state_dir,
                    controller_scope,
                    mobile_vpn_coordinated: cfg!(target_os = "android"),
                    initial_paused,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("Failed to initialize device proxy manager: {e:#}"))?;
        }

        let portal = url.and_then(|s| {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });

        let (desired_kind, bind_url, connect_url) = if let Some(portal) = portal {
            let (bind_url, connect_url) = normalize_normal_mode_rpc_portal(&portal)?;
            (RpcServerKind::Tcp, Some(bind_url), Some(connect_url))
        } else {
            (RpcServerKind::Ring, None, None)
        };

        let need_restart = rpc_server_guard
            .as_ref()
            .map(|x| x.kind != desired_kind || x.bind_url != bind_url)
            .unwrap_or(true);

        if need_restart {
            *rpc_server_guard = None;

            let tunnel: BoxedTunnelListener = match desired_kind {
                RpcServerKind::Ring => instance_manager
                    .process_runtime()
                    .bind_ring_tunnel(*RPC_RING_UUID.deref())
                    .map_err(|error| error.to_string())?,
                RpcServerKind::Tcp => {
                    let bind_url = bind_url.as_ref().expect("tcp rpc must have bind url");
                    Box::new(runtime_rpc_listener(resolve_rpc_bind_url(bind_url).await?))
                }
            };

            #[cfg(target_os = "android")]
            let rpc_server = ApiRpcServer::from_tunnel_with_hooks(
                tunnel,
                instance_manager.clone(),
                Arc::new(manager::LocalRunGate),
            );
            #[cfg(not(target_os = "android"))]
            let rpc_server = ApiRpcServer::from_tunnel(tunnel, instance_manager.clone());
            let rpc_server = rpc_server
                .with_rx_timeout(None)
                .serve()
                .await
                .map_err(|e| e.to_string())?;
            *rpc_server_guard = Some(RpcServer {
                kind: desired_kind,
                _server: rpc_server,
                bind_url,
            });
        }

        local_process_runtime = Some(instance_manager.process_runtime());
        *instance_manager_guard = Some(instance_manager);
        client_url = connect_url.map(|u| u.to_string());
    }

    let tunnel = tokio::time::timeout(std::time::Duration::from_millis(1000), async {
        let tunnel = if let Some(url) = client_url {
            runtime_rpc_dialer(url.parse()?).connect().await?
        } else {
            local_process_runtime
                .context("local RPC requires a core process runtime")?
                .connect_ring_tunnel(*RPC_RING_UUID.deref())?
        };
        Ok::<_, anyhow::Error>(tunnel)
    })
    .await
    .map_err(|_| "connect remote rpc timed out".to_string())?
    .with_context(|| "Failed to connect remote rpc")
    .map_err(|e| format!("{:#}", e))?;
    manager::GUIClientManager::connect_or_reconnect(&mut client_manager_guard, tunnel, repository)
        .map_err(|e| format!("{:#}", e))?;

    if !is_normal_mode {
        *rpc_server_guard = None;
        drop(WEB_CLIENT.write().await.take());
        *CURRENT_CONTROLLER_URL.write().await = None;
        if let Some(instance_manager) = instance_manager_guard.take() {
            instance_manager
                .shutdown_all_instances()
                .await
                .map_err(|e| e.to_string())?;
            drop(instance_manager);
        }
    }

    Ok(())
}

#[tauri::command]
async fn is_client_running() -> Result<bool, String> {
    Ok(get_client_manager!()?.rpc_manager.is_running())
}

fn gui_machine_id_options(app: &AppHandle) -> anyhow::Result<vela::common::MachineIdOptions> {
    Ok(vela::common::MachineIdOptions {
        explicit_machine_id: None,
        state_dir: Some(
            app.path()
                .app_data_dir()
                .with_context(|| "Failed to resolve machine id state directory")?,
        ),
    })
}

#[tauri::command]
async fn get_management_device_id(app: AppHandle) -> Result<String, String> {
    let options =
        gui_machine_id_options(&app).map_err(|_| "management_device_id_unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        vela::common::resolve_machine_id(&options)
            .map(|machine_id| machine_id.to_string())
            .map_err(|_| "management_device_id_unavailable".to_owned())
    })
    .await
    .map_err(|_| "management_device_id_unavailable".to_owned())?
}

#[tauri::command]
async fn init_web_client(
    app: AppHandle,
    url: Option<String>,
    public_key: Option<String>,
) -> Result<(), String> {
    let mut web_client_guard = WEB_CLIENT.write().await;
    let normalized_url = url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let Some(url) = normalized_url else {
        *web_client_guard = None;
        *CURRENT_CONTROLLER_URL.write().await = None;
        if let Err(err) = vela::update_global_device_proxy_controller_scope(None).await {
            eprintln!("Failed to clear device proxy controller scope: {err:#}");
        }
        return Ok(());
    };
    let instance_manager = INSTANCE_MANAGER
        .try_read()
        .map_err(|_| "Failed to acquire read lock for instance manager")?
        .clone()
        .ok_or_else(|| "Instance manager is not available".to_string())?;

    // Validate endpoints and optional pinned public key before dropping the previous session or changing scope.
    web_client::parse_config_server_endpoints(&[url.as_str()], None)
        .map_err(|e| format!("{:#}", e))?;
    if let Some(pubkey) = public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        vela_core::tunnel::web_security::parse_key_32(pubkey)
            .with_context(|| "invalid --config-server-pubkey")
            .map_err(|e| format!("{:#}", e))?;
    }

    let hooks = Arc::new(manager::GuiHooks { app: app.clone() });
    let machine_id_options = gui_machine_id_options(&app).map_err(|e| format!("{:#}", e))?;
    let scope_machine_id_options = machine_id_options.clone();
    let resolved_machine_id = tokio::task::spawn_blocking(move || {
        vela::common::resolve_machine_id(&scope_machine_id_options)
    })
    .await
    .map_err(|e| format!("Failed to resolve machine id task: {e}"))?
    .map_err(|e| format!("{:#}", e))?;

    let scope =
        vela::compute_controller_scope(std::slice::from_ref(&url), None, resolved_machine_id);

    // Tear down any previous controller session and synchronize controller scope BEFORE starting
    // the new WebClient so the incoming initial SyncDeviceProxyState targets the new scope cleanly.
    *web_client_guard = None;
    *CURRENT_CONTROLLER_URL.write().await = Some(url.clone());
    if let Err(err) = vela::update_global_device_proxy_controller_scope(scope).await {
        eprintln!("Failed to update device proxy controller scope: {err:#}");
    }

    let web_client = match web_client::run_web_client_with_options(
        &[url.as_str()],
        None,
        public_key.as_deref(),
        machine_id_options,
        None,
        false,
        instance_manager,
        Some(hooks),
    )
    .await
    .with_context(|| "Failed to initialize web client")
    {
        Ok(client) => client,
        Err(err) => {
            *CURRENT_CONTROLLER_URL.write().await = None;
            let _ = vela::update_global_device_proxy_controller_scope(None).await;
            return Err(format!("{:#}", err));
        }
    };
    *web_client_guard = Some(web_client);
    Ok(())
}

#[tauri::command]
async fn is_web_client_connected() -> Result<bool, String> {
    let web_client_guard = WEB_CLIENT.read().await;
    if let Some(web_client) = web_client_guard.as_ref() {
        Ok(web_client.is_connected())
    } else {
        Ok(false)
    }
}

#[tauri::command]
async fn get_web_client_status() -> web_client::WebClientConnectionState {
    WEB_CLIENT
        .read()
        .await
        .as_ref()
        .map(|client| client.connection_state())
        .unwrap_or(web_client::WebClientConnectionState::Disconnected)
}

// 获取日志目录的辅助函数
fn get_log_dir(app: &tauri::AppHandle) -> Result<std::path::PathBuf, tauri::Error> {
    if cfg!(target_os = "android") {
        // Android: cache_dir + logs 子目录
        app.path().cache_dir().map(|p| p.join("logs"))
    } else {
        // 其他平台: 默认日志目录
        app.path().app_log_dir()
    }
}

#[tauri::command]
async fn get_log_dir_path(app: tauri::AppHandle) -> Result<String, String> {
    match get_log_dir(&app) {
        Ok(log_dir) => {
            std::fs::create_dir_all(&log_dir).ok();
            Ok(log_dir.to_string_lossy().to_string())
        }
        Err(e) => Err(format!("Failed to get log directory: {}", e)),
    }
}

#[cfg(not(target_os = "android"))]
fn toggle_window_visibility(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or_default();
        let minimized = window.is_minimized().unwrap_or_default();
        let focused = window.is_focused().unwrap_or_default();

        let should_show = !visible || minimized || !focused;
        if should_show {
            if !visible {
                let _ = window.show();
            }
            if minimized {
                let _ = window.unminimize();
            }
            if !focused {
                let _ = window.set_focus();
            }
            let _ = set_dock_visibility(app.clone(), true);
        } else {
            let _ = window.hide();
            let _ = set_dock_visibility(app.clone(), false);
        }
    }
}

fn get_exe_path() -> String {
    if let Ok(appimage_path) = std::env::var("APPIMAGE")
        && !appimage_path.is_empty()
    {
        return appimage_path;
    }
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

#[cfg(not(target_os = "android"))]
fn check_sudo() -> bool {
    let is_elevated = elevate::Command::is_elevated();
    if !is_elevated {
        let exe_path = get_exe_path();
        let stdcmd = std::process::Command::new(&exe_path);
        elevate::Command::new(stdcmd)
            .output()
            .expect("Failed to run elevated command");
    }
    is_elevated
}

mod manager {
    use super::*;
    use async_trait::async_trait;
    use vela::web_client::WebClientHooks;
    use vela_core::management::application_client::{ApplicationClient, ManagementHost};
    pub(super) use vela_core::management::application_client::{
        PersistedConfigSource, StoredConfig as StoredGuiConfig,
    };
    pub(super) type GUIClientManager = ApplicationClient<GuiHost>;

    #[derive(Clone)]
    pub(super) struct GuiHost(pub(super) AppHandle);

    #[async_trait]
    impl ManagementHost for GuiHost {
        fn emit<S: serde::Serialize + Clone>(&self, event: &str, payload: S) -> anyhow::Result<()> {
            Emitter::emit(&self.0, event, payload)?;
            Ok(())
        }
        fn shared_tun(&self) -> bool {
            cfg!(target_os = "android")
        }
        fn has_other_active_tun(&self) -> bool {
            let Ok(guard) = super::INSTANCE_MANAGER.try_read() else {
                return false;
            };
            guard.as_ref().is_some_and(|manager| {
                manager
                    .instance(vela::LOCAL_PROXY_INSTANCE_ID)
                    .is_some_and(|inst| {
                        inst.state() == vela_core::instance::CoreInstanceState::Running
                    })
                    && manager
                        .config(vela::LOCAL_PROXY_INSTANCE_ID)
                        .is_none_or(|cfg| !cfg.get_flags().no_tun)
            })
        }
        async fn observe_instance(&self, instance_id: Uuid) {
            #[cfg(not(target_os = "android"))]
            let _ = instance_id;
            #[cfg(target_os = "android")]
            let app = &self.0;
            #[cfg(target_os = "android")]
            let instance_id = &instance_id;
            #[cfg(target_os = "android")]
            if let Some(instance_manager) = super::INSTANCE_MANAGER.read().await.as_ref() {
                let instance_uuid = *instance_id;
                if let Some(instance) = instance_manager.instance(instance_uuid) {
                    if let Some(mut event_receiver) = subscribe_native_instance_event(&instance) {
                        let app_clone = app.clone();
                        let instance_id_clone = *instance_id;
                        tokio::spawn(async move {
                            use tokio::sync::broadcast::error::RecvError;
                            use vela::common::global_ctx::GlobalCtxEvent;
                            let instance_id_str = instance_id_clone.to_string();
                            loop {
                                match event_receiver.recv().await {
                                    Ok(
                                        GlobalCtxEvent::DhcpIpv4Changed(_, _)
                                        | GlobalCtxEvent::DhcpIpv4Conflicted(_)
                                        | GlobalCtxEvent::DhcpIpv6Changed(_, _)
                                        | GlobalCtxEvent::DhcpIpv6Conflicted(_),
                                    ) => {
                                        let _ = app_clone.emit("dhcp_ip_changed", &instance_id_str);
                                    }
                                    Ok(
                                        GlobalCtxEvent::ProxyCidrsUpdated(_, _)
                                        | GlobalCtxEvent::PublicIpv6Changed(_, _)
                                        | GlobalCtxEvent::PublicIpv6RoutesUpdated(_, _),
                                    ) => {
                                        let _ =
                                            app_clone.emit("proxy_cidrs_updated", &instance_id_str);
                                    }
                                    Ok(_) => {}
                                    Err(RecvError::Closed) => break,
                                    Err(RecvError::Lagged(_)) => {
                                        let _ = app_clone.emit("event_lagged", &instance_id_str);
                                        event_receiver = event_receiver.resubscribe();
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    }
    pub(super) struct GuiHooks {
        pub(super) app: AppHandle,
    }

    #[cfg(target_os = "android")]
    pub(super) struct LocalRunGate;

    #[cfg(target_os = "android")]
    #[async_trait]
    impl WebClientHooks for LocalRunGate {
        async fn pre_run_network_instance(
            &self,
            _cfg: &vela::common::config::TomlConfigLoader,
        ) -> Result<(), String> {
            if super::LOCAL_CLIENT_LIFECYCLE.is_paused() {
                return Err("CLIENT_RUNTIME_PAUSED".to_owned());
            }
            Ok(())
        }
    }

    #[async_trait]
    impl WebClientHooks for GuiHooks {
        fn runtime_control(&self) -> Option<vela::proto::web::RuntimeControl> {
            Some(vela::proto::web::RuntimeControl {
                paused: managed_mesh_paused(),
                ..Default::default()
            })
        }

        async fn pre_run_network_instance(
            &self,
            cfg: &vela::common::config::TomlConfigLoader,
        ) -> Result<(), String> {
            if managed_mesh_paused() {
                return Err("CLIENT_RUNTIME_PAUSED".to_owned());
            }
            let client_manager = get_client_manager!()?;
            client_manager
                .pre_run_network_instance_hook(
                    &manager::GuiHost(self.app.clone()),
                    cfg,
                    PersistedConfigSource::from_runtime_source(cfg.get_network_config_source()),
                )
                .await
        }

        async fn post_run_network_instance(&self, instance_id: &uuid::Uuid) -> Result<(), String> {
            let client_manager = get_client_manager!()?;
            client_manager
                .post_run_network_instance_hook(&manager::GuiHost(self.app.clone()), instance_id)
                .await
                .map(|_| ())
        }

        async fn post_remove_network_instances(&self, ids: &[uuid::Uuid]) -> Result<(), String> {
            let client_manager = get_client_manager!()?;
            client_manager
                .post_remote_remove_network_instances_hook(&manager::GuiHost(self.app.clone()), ids)
                .await
        }

        async fn post_stop_network_instances(&self, ids: &[uuid::Uuid]) -> Result<(), String> {
            let client_manager = get_client_manager!()?;
            client_manager
                .post_stop_network_instances_hook(&manager::GuiHost(self.app.clone()), ids)
                .await
        }
    }

    fn managed_mesh_paused() -> bool {
        #[cfg(target_os = "android")]
        {
            super::LOCAL_CLIENT_LIFECYCLE.is_paused()
                || super::MANAGED_MESH_PAUSED.load(std::sync::atomic::Ordering::Acquire)
        }
        #[cfg(not(target_os = "android"))]
        {
            super::MANAGED_MESH_PAUSED.load(std::sync::atomic::Ordering::Acquire)
        }
    }
}

#[cfg(not(target_os = "android"))]
mod service {
    use anyhow::Context;

    #[derive(Clone, serde::Serialize, serde::Deserialize)]
    pub struct ServiceOptions {
        pub(super) config_dir: String,
        pub(super) rpc_portal: String,
        pub(super) file_log_level: String,
        pub(super) file_log_dir: String,
        pub(super) config_server: Option<String>,
        #[serde(default)]
        pub(super) config_server_pubkey: Option<String>,
    }
    impl ServiceOptions {
        fn to_args_vec(&self, machine_id: uuid::Uuid) -> Vec<std::ffi::OsString> {
            let mut args = vec![
                "--config-dir".into(),
                self.config_dir.clone().into(),
                "--rpc-portal".into(),
                self.rpc_portal.clone().into(),
                "--file-log-level".into(),
                self.file_log_level.clone().into(),
                "--file-log-dir".into(),
                self.file_log_dir.clone().into(),
                "--daemon".into(),
                // Windows 系统服务可能运行在不同账户和状态目录下，显式传递 GUI 持久化 machine_id 以保持管理令牌绑定一致。
                "--machine-id".into(),
                machine_id.to_string().into(),
            ];

            if let Some(config_server) = &self.config_server {
                args.push("--config-server".into());
                args.push(config_server.clone().into());
                if let Some(pubkey) = self
                    .config_server_pubkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    args.push("--config-server-pubkey".into());
                    args.push(pubkey.into());
                }
            }

            args
        }
    }

    #[cfg(target_os = "macos")]
    fn service_environment() -> Option<Vec<(String, String)>> {
        // 系统级 LaunchDaemon 以 root 运行且 launchd 不提供 HOME 环境变量。
        Some(vec![("HOME".to_string(), "/var/root".to_string())])
    }

    #[cfg(not(target_os = "macos"))]
    fn service_environment() -> Option<Vec<(String, String)>> {
        None
    }

    pub fn install(opts: ServiceOptions, machine_id: uuid::Uuid) -> anyhow::Result<()> {
        let service = vela::service_manager::Service::new(env!("CARGO_PKG_NAME").to_string())?;
        let options = vela::service_manager::ServiceInstallOptions {
            program: super::get_exe_path().into(),
            args: opts.to_args_vec(machine_id),
            work_directory: std::env::current_dir()?,
            environment: service_environment(),
            disable_autostart: false,
            description: Some("Vela Service".to_string()),
            display_name: Some("Vela Service".to_string()),
            disable_restart_on_failure: false,
        };
        service
            .install(&options)
            .with_context(|| "Failed to install service")?;
        Ok(())
    }

    pub fn uninstall() -> anyhow::Result<()> {
        let service = vela::service_manager::Service::new(env!("CARGO_PKG_NAME").to_string())?;
        service.uninstall()?;
        Ok(())
    }

    pub fn set_status(enable: bool) -> anyhow::Result<()> {
        use vela::service_manager::*;
        let service = Service::new(env!("CARGO_PKG_NAME").to_string())?;
        let status = service.status()?;
        if enable && status != ServiceStatus::Running {
            service.start().with_context(|| "Failed to start service")?;
        } else if !enable && status == ServiceStatus::Running {
            service.stop().with_context(|| "Failed to stop service")?;
        } else if status == ServiceStatus::NotInstalled {
            return Err(anyhow::anyhow!("Service not installed"));
        }
        Ok(())
    }

    pub fn status() -> anyhow::Result<vela::service_manager::ServiceStatus> {
        let service = vela::service_manager::Service::new(env!("CARGO_PKG_NAME").to_string())?;
        service.status()
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn service_arguments_use_the_existing_gui_identity_for_core() {
            let machine_id = uuid::Uuid::new_v4();
            let options = super::ServiceOptions {
                config_dir: "configs".to_owned(),
                rpc_portal: "127.0.0.1:15888".to_owned(),
                file_log_level: "warn".to_owned(),
                file_log_dir: "logs".to_owned(),
                config_server: Some("udp://vpn.example.test:22020/fixture-token".to_owned()),
                config_server_pubkey: None,
            };
            let arguments = options.to_args_vec(machine_id);
            let positions: Vec<_> = arguments
                .iter()
                .enumerate()
                .filter(|(_, value)| *value == "--machine-id")
                .map(|(index, _)| index)
                .collect();
            assert_eq!(positions.len(), 1);
            assert_eq!(arguments[positions[0] + 1], machine_id.to_string().as_str());
        }

        #[test]
        fn service_environment_matches_platform() {
            #[cfg(target_os = "macos")]
            assert_eq!(
                super::service_environment(),
                Some(vec![("HOME".to_string(), "/var/root".to_string())])
            );

            #[cfg(not(target_os = "macos"))]
            assert_eq!(super::service_environment(), None);
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum UserTrayUpdate {
    Menu { show: String, quit: String },
    RunState { running: bool },
    Tooltip { tooltip: String },
}

#[tauri::command]
fn update_user_tray(update: UserTrayUpdate) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux_tray::update(update).map_err(|error| error.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = update;
        Err("The tray is managed by this GUI process".to_string())
    }
}

#[tauri::command]
fn uses_user_tray() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_tray::is_controlled()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_gui() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if !elevate::Command::is_elevated() {
        return linux_tray::run();
    }

    #[cfg(not(target_os = "android"))]
    if !check_sudo() {
        use std::process;
        process::exit(0);
    }

    setup_panic_handler();
    vela::utils::init_crypto_provider();

    #[cfg(target_os = "linux")]
    if let Err(error) = vela::instance::dns_server::recover_system_dns_at_startup() {
        eprintln!("Could not restore system DNS before startup: {error}");
    }

    #[cfg(target_os = "android")]
    {
        // Converge Tokio worker pool on Android big.LITTLE SoCs to 4 prioritized threads so hot
        // TUN/proxy tasks remain warm on Mid/Prime cores without 8-thread migration jitter.
        static ANDROID_TOKIO_RUNTIME: once_cell::sync::OnceCell<tokio::runtime::Runtime> =
            once_cell::sync::OnceCell::new();
        let mut newly_created = false;
        if let Ok(rt) = ANDROID_TOKIO_RUNTIME.get_or_try_init(|| {
            newly_created = true;
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_name("vela-rt")
                .on_thread_start(|| unsafe {
                    let _ = libc::setpriority(libc::PRIO_PROCESS, 0, -4);
                })
                .enable_all()
                .build()
        }) {
            if newly_created {
                tauri::async_runtime::set(rt.handle().clone());
            }
        }
    }

    let mut builder = tauri::Builder::default();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        // 用户会话托盘进程已保证单实例，提权后的子进程不得再争抢同一 D-Bus 名称。
        if !uses_user_tray() {
            builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                if let Some(window) = app.webview_windows().values().next() {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }));
        }
    }

    builder = builder
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_vpnservice::init());

    let app = builder
        .setup(|app| {
            #[cfg(target_os = "linux")]
            {
                listen_for_exit_signals(app.handle().clone())?;
                if linux_tray::is_controlled() {
                    linux_tray::listen(app.handle().clone())?;
                }
            }

            // 初始化文件日志配置。
            let Ok(log_dir) = get_log_dir(app.app_handle()) else {
                return Ok(());
            };
            let config = LoggingConfig::builder()
                .file_logger(FileLoggerConfig {
                    dir: Some(log_dir.to_string_lossy().to_string()),
                    level: None,
                    file: None,
                    size_mb: None,
                    count: None,
                })
                .build();
            let Ok(_) = log::init(&config, true) else {
                return Ok(());
            };

            // 创建托盘图标，菜单项由前端动态构建。
            #[cfg(not(target_os = "android"))]
            if !uses_user_tray() {
                let _tray_menu = TrayIconBuilder::with_id("main")
                    .show_menu_on_left_click(false)
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            toggle_window_visibility(app);
                        }
                    })
                    .icon(tauri::image::Image::from_bytes(include_bytes!(
                        "../icons/icon.png"
                    ))?)
                    .icon_as_template(true)
                    .build(app)?;
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            #[cfg(target_os = "android")]
            android_management::bootstrap_android_management,
            #[cfg(target_os = "android")]
            android_management::save_android_management_preferences,
            #[cfg(target_os = "android")]
            android_management::save_android_management_configs,
            parse_network_config,
            generate_network_config,
            run_network_instance,
            collect_network_info,
            get_network_interfaces,
            get_vpn_portal_info,
            patch_vpn_portal_clients,
            query_proxy_runtime,
            get_device_proxy_sync_state,
            save_local_proxy_baseline,
            notify_android_vpn_proxy_applied,
            purge_mesh_network_proxy_cache,
            generate_reality_keypair,
            sync_local_proxy_policy,
            stop_local_mesh_instances,
            import_local_proxy_subscription,
            select_proxy_group_target,
            trigger_proxy_probe,
            set_logging_level,
            set_tun_fd,
            reconfigure_tun_fd,
            clear_tun_fd,
            get_mobile_tun_config,
            on_network_changed,
            set_compat_tun_mtu,
            easytier_version,
            set_dock_visibility,
            list_network_instance_ids,
            remove_network_instance,
            update_network_config_state,
            stop_local_client,
            set_managed_mesh_paused,
            resume_local_client,
            is_local_client_enabled,
            is_local_vpn_connected,
            get_local_vpn_status,
            list_installed_apps,
            save_network_config,
            save_remote_network_config,
            get_saved_remote_config,
            validate_config,
            get_config,
            load_configs,
            get_network_metas,
            get_management_status,
            init_service,
            set_service_status,
            get_service_status,
            init_rpc_connection,
            is_client_running,
            init_web_client,
            is_web_client_connected,
            get_web_client_status,
            get_management_device_id,
            get_log_dir_path,
            uses_user_tray,
            update_user_tray,
        ])
        .on_window_event(|_win, event| match event {
            #[cfg(not(target_os = "android"))]
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let _ = _win.hide();
                let _ = set_dock_visibility(_win.app_handle().clone(), false);
                api.prevent_close();
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .unwrap();

    app.run(|_app, _event| {
        #[cfg(not(target_os = "android"))]
        if let tauri::RunEvent::ExitRequested { api, code, .. } = _event {
            use std::sync::atomic::Ordering;

            if GUI_EXIT_READY.load(Ordering::Acquire) {
                return;
            }
            api.prevent_exit();
            if GUI_EXITING.swap(true, Ordering::AcqRel) {
                return;
            }
            let app = _app.clone();
            tauri::async_runtime::spawn(async move {
                let code = match stop_local_instances().await {
                    Ok(()) => code.unwrap_or(0),
                    Err(error) => {
                        eprintln!("Failed to stop Vela networks: {error:#}");
                        1
                    }
                };
                GUI_EXIT_READY.store(true, Ordering::Release);
                app.exit(code);
            });
        }
    });

    std::process::ExitCode::SUCCESS
}

pub fn run_cli() -> std::process::ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Failed to create Vela runtime: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let exit = runtime.block_on(vela::core::main());
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    exit
}
