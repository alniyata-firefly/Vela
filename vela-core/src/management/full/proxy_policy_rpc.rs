//! Process-wide `ProxyPolicyRpc` management server bridging controller & local GUI calls
//! to each running instance's `ProxyPolicyHandler` without restarting instances.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use dashmap::DashMap;
use uuid::Uuid;
use vela_proto::{
    api::manage::{
        GetDeviceProxySyncStateRequest, GetDeviceProxySyncStateResponse, ProxyPolicyRpc,
        QueryProxyRuntimeRequest, QueryProxyRuntimeResponse, SaveLocalProxyBaselineRequest,
        SaveLocalProxyBaselineResponse, SelectProxyGroupTargetRequest,
        SelectProxyGroupTargetResponse, SyncDeviceProxyStateRequest, SyncDeviceProxyStateResponse,
        SyncProxyPolicyRequest, SyncProxyPolicyResponse, TriggerProxyProbeRequest,
        TriggerProxyProbeResponse,
    },
    rpc_types::{self, controller::BaseController},
};

/// Well-known device-wide standalone proxy instance ID.
pub const LOCAL_PROXY_INSTANCE_ID: Uuid = Uuid::from_u128(0x00000000_0000_4000_8000_000000000001);

pub fn is_local_proxy_instance_id(id: Uuid) -> bool {
    id == LOCAL_PROXY_INSTANCE_ID
}

#[async_trait]
pub trait DeviceProxyManagerHook: Send + Sync + 'static {
    async fn sync_device_proxy_state(
        &self,
        request: SyncDeviceProxyStateRequest,
    ) -> anyhow::Result<SyncDeviceProxyStateResponse>;

    async fn get_device_proxy_sync_state(
        &self,
        request: GetDeviceProxySyncStateRequest,
    ) -> anyhow::Result<GetDeviceProxySyncStateResponse>;

    async fn save_local_proxy_baseline(
        &self,
        request: SaveLocalProxyBaselineRequest,
    ) -> anyhow::Result<SaveLocalProxyBaselineResponse>;

    async fn select_proxy_group_target(
        &self,
        request: SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<SelectProxyGroupTargetResponse>;
}

fn device_proxy_manager_slot()
-> &'static parking_lot::RwLock<Option<Arc<dyn DeviceProxyManagerHook>>> {
    static SLOT: OnceLock<parking_lot::RwLock<Option<Arc<dyn DeviceProxyManagerHook>>>> =
        OnceLock::new();
    SLOT.get_or_init(|| parking_lot::RwLock::new(None))
}

pub fn register_device_proxy_manager(manager: Arc<dyn DeviceProxyManagerHook>) {
    *device_proxy_manager_slot().write() = Some(manager);
}

pub fn get_device_proxy_manager() -> Option<Arc<dyn DeviceProxyManagerHook>> {
    device_proxy_manager_slot().read().clone()
}

#[cfg(test)]
pub fn clear_device_proxy_manager() {
    *device_proxy_manager_slot().write() = None;
}

#[async_trait]
pub trait ProxyPolicyHandler: Send + Sync + 'static {
    async fn sync_proxy_policy(
        &self,
        request: SyncProxyPolicyRequest,
    ) -> anyhow::Result<SyncProxyPolicyResponse>;

    async fn query_proxy_runtime(
        &self,
        request: QueryProxyRuntimeRequest,
    ) -> anyhow::Result<QueryProxyRuntimeResponse>;

    async fn select_proxy_group_target(
        &self,
        request: SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<SelectProxyGroupTargetResponse>;

    async fn trigger_proxy_probe(
        &self,
        request: TriggerProxyProbeRequest,
    ) -> anyhow::Result<TriggerProxyProbeResponse>;
}

fn handler_registry() -> &'static DashMap<Uuid, Arc<dyn ProxyPolicyHandler>> {
    static REGISTRY: OnceLock<DashMap<Uuid, Arc<dyn ProxyPolicyHandler>>> = OnceLock::new();
    REGISTRY.get_or_init(DashMap::new)
}

pub fn register_proxy_policy_handler(inst_id: Uuid, handler: Arc<dyn ProxyPolicyHandler>) {
    handler_registry().insert(inst_id, handler);
}

pub fn unregister_proxy_policy_handler(inst_id: Uuid) {
    handler_registry().remove(&inst_id);
}

pub fn get_proxy_policy_handler(inst_id: Uuid) -> Option<Arc<dyn ProxyPolicyHandler>> {
    handler_registry()
        .get(&inst_id)
        .map(|entry| entry.value().clone())
}

#[derive(Clone, Default)]
pub struct ProxyPolicyManagementRpc;

impl ProxyPolicyManagementRpc {
    fn targets_local_proxy(inst_id: Option<vela_proto::common::Uuid>) -> bool {
        match inst_id {
            None => true,
            Some(raw_id) => is_local_proxy_instance_id(raw_id.into()),
        }
    }

    fn resolve_handler(
        inst_id: Option<vela_proto::common::Uuid>,
    ) -> anyhow::Result<Arc<dyn ProxyPolicyHandler>> {
        let target_id = inst_id.map(Uuid::from).unwrap_or(LOCAL_PROXY_INSTANCE_ID);
        get_proxy_policy_handler(target_id).ok_or_else(|| {
            anyhow::anyhow!("proxy policy handler not found for instance {target_id}")
        })
    }
}

#[async_trait]
impl ProxyPolicyRpc for ProxyPolicyManagementRpc {
    type Controller = BaseController;

    async fn sync_proxy_policy(
        &self,
        _: BaseController,
        request: SyncProxyPolicyRequest,
    ) -> rpc_types::error::Result<SyncProxyPolicyResponse> {
        if Self::targets_local_proxy(request.inst_id) && get_device_proxy_manager().is_some() {
            return Ok(SyncProxyPolicyResponse {
                accepted: false,
                error_msg: Some(
                    "legacy SyncProxyPolicy cannot bypass DeviceProxyManager for device proxy instance"
                        .into(),
                ),
                ..Default::default()
            });
        }
        let handler = Self::resolve_handler(request.inst_id)?;
        Ok(handler.sync_proxy_policy(request).await?)
    }

    async fn query_proxy_runtime(
        &self,
        _: BaseController,
        request: QueryProxyRuntimeRequest,
    ) -> rpc_types::error::Result<QueryProxyRuntimeResponse> {
        let target_id = request
            .inst_id
            .map(Uuid::from)
            .unwrap_or(LOCAL_PROXY_INSTANCE_ID);
        let Some(handler) = get_proxy_policy_handler(target_id) else {
            if Self::targets_local_proxy(request.inst_id) {
                return Ok(QueryProxyRuntimeResponse {
                    enabled: false,
                    ..Default::default()
                });
            }
            return Err(
                anyhow::anyhow!("proxy policy handler not found for instance {target_id}").into(),
            );
        };
        Ok(handler.query_proxy_runtime(request).await?)
    }

    async fn select_proxy_group_target(
        &self,
        _: BaseController,
        request: SelectProxyGroupTargetRequest,
    ) -> rpc_types::error::Result<SelectProxyGroupTargetResponse> {
        if Self::targets_local_proxy(request.inst_id)
            && let Some(manager) = get_device_proxy_manager()
        {
            return Ok(manager.select_proxy_group_target(request).await?);
        }
        let handler = Self::resolve_handler(request.inst_id)?;
        Ok(handler.select_proxy_group_target(request).await?)
    }

    async fn trigger_proxy_probe(
        &self,
        _: BaseController,
        request: TriggerProxyProbeRequest,
    ) -> rpc_types::error::Result<TriggerProxyProbeResponse> {
        let handler = Self::resolve_handler(request.inst_id)?;
        Ok(handler.trigger_proxy_probe(request).await?)
    }

    async fn sync_device_proxy_state(
        &self,
        _: BaseController,
        request: SyncDeviceProxyStateRequest,
    ) -> rpc_types::error::Result<SyncDeviceProxyStateResponse> {
        let manager = get_device_proxy_manager().ok_or_else(|| {
            anyhow::anyhow!("device proxy manager is not registered on this host")
        })?;
        Ok(manager.sync_device_proxy_state(request).await?)
    }

    async fn get_device_proxy_sync_state(
        &self,
        _: BaseController,
        request: GetDeviceProxySyncStateRequest,
    ) -> rpc_types::error::Result<GetDeviceProxySyncStateResponse> {
        let manager = get_device_proxy_manager().ok_or_else(|| {
            anyhow::anyhow!("device proxy manager is not registered on this host")
        })?;
        Ok(manager.get_device_proxy_sync_state(request).await?)
    }

    async fn save_local_proxy_baseline(
        &self,
        _: BaseController,
        request: SaveLocalProxyBaselineRequest,
    ) -> rpc_types::error::Result<SaveLocalProxyBaselineResponse> {
        let manager = get_device_proxy_manager().ok_or_else(|| {
            anyhow::anyhow!("device proxy manager is not registered on this host")
        })?;
        Ok(manager.save_local_proxy_baseline(request).await?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct TestRegistryGuard;

    impl Drop for TestRegistryGuard {
        fn drop(&mut self) {
            clear_device_proxy_manager();
            handler_registry().clear();
        }
    }

    fn reset_global_state() -> TestRegistryGuard {
        clear_device_proxy_manager();
        handler_registry().clear();
        TestRegistryGuard
    }

    struct DummyHandler {
        label: &'static str,
        sync_calls: AtomicUsize,
        select_calls: AtomicUsize,
    }

    impl DummyHandler {
        fn new(label: &'static str) -> Self {
            Self {
                label,
                sync_calls: AtomicUsize::new(0),
                select_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl ProxyPolicyHandler for DummyHandler {
        async fn sync_proxy_policy(
            &self,
            _request: SyncProxyPolicyRequest,
        ) -> anyhow::Result<SyncProxyPolicyResponse> {
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Ok(SyncProxyPolicyResponse {
                accepted: true,
                active_revision_sha256: self.label.to_owned(),
                ..Default::default()
            })
        }

        async fn query_proxy_runtime(
            &self,
            _request: QueryProxyRuntimeRequest,
        ) -> anyhow::Result<QueryProxyRuntimeResponse> {
            Ok(QueryProxyRuntimeResponse {
                enabled: true,
                mode: self.label.to_owned(),
                ..Default::default()
            })
        }

        async fn select_proxy_group_target(
            &self,
            request: SelectProxyGroupTargetRequest,
        ) -> anyhow::Result<SelectProxyGroupTargetResponse> {
            self.select_calls.fetch_add(1, Ordering::AcqRel);
            Ok(SelectProxyGroupTargetResponse {
                ok: true,
                active_target: format!("handler:{}:{}", self.label, request.target_id),
                error_msg: None,
            })
        }

        async fn trigger_proxy_probe(
            &self,
            _request: TriggerProxyProbeRequest,
        ) -> anyhow::Result<TriggerProxyProbeResponse> {
            Ok(TriggerProxyProbeResponse::default())
        }
    }

    struct DummyDeviceProxyManager {
        select_calls: AtomicUsize,
        sync_state_calls: AtomicUsize,
        get_state_calls: AtomicUsize,
        save_baseline_calls: AtomicUsize,
    }

    impl DummyDeviceProxyManager {
        fn new() -> Self {
            Self {
                select_calls: AtomicUsize::new(0),
                sync_state_calls: AtomicUsize::new(0),
                get_state_calls: AtomicUsize::new(0),
                save_baseline_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl DeviceProxyManagerHook for DummyDeviceProxyManager {
        async fn sync_device_proxy_state(
            &self,
            request: SyncDeviceProxyStateRequest,
        ) -> anyhow::Result<SyncDeviceProxyStateResponse> {
            self.sync_state_calls.fetch_add(1, Ordering::AcqRel);
            Ok(SyncDeviceProxyStateResponse {
                accepted: true,
                accepted_sync_seq: request.sync_seq,
                persisted_controller_revision_sha256: request.controller_revision_sha256,
                apply_state: "applied".to_owned(),
                ..Default::default()
            })
        }

        async fn get_device_proxy_sync_state(
            &self,
            _request: GetDeviceProxySyncStateRequest,
        ) -> anyhow::Result<GetDeviceProxySyncStateResponse> {
            self.get_state_calls.fetch_add(1, Ordering::AcqRel);
            Ok(GetDeviceProxySyncStateResponse {
                state_generation: 7,
                snapshot_json: b"{}".to_vec(),
            })
        }

        async fn save_local_proxy_baseline(
            &self,
            _request: SaveLocalProxyBaselineRequest,
        ) -> anyhow::Result<SaveLocalProxyBaselineResponse> {
            self.save_baseline_calls.fetch_add(1, Ordering::AcqRel);
            Ok(SaveLocalProxyBaselineResponse {
                ok: true,
                apply_state: "applied".to_owned(),
                ..Default::default()
            })
        }

        async fn select_proxy_group_target(
            &self,
            request: SelectProxyGroupTargetRequest,
        ) -> anyhow::Result<SelectProxyGroupTargetResponse> {
            self.select_calls.fetch_add(1, Ordering::AcqRel);
            Ok(SelectProxyGroupTargetResponse {
                ok: true,
                active_target: format!("manager:{}", request.target_id),
                error_msg: None,
            })
        }
    }

    #[tokio::test]
    async fn resolve_handler_none_never_returns_mesh_instance() {
        let _lock = TEST_LOCK.lock().await;
        let _guard = reset_global_state();

        let mesh_id = Uuid::new_v4();
        register_proxy_policy_handler(mesh_id, Arc::new(DummyHandler::new("mesh")));

        assert!(ProxyPolicyManagementRpc::resolve_handler(None).is_err());
        assert!(ProxyPolicyManagementRpc::resolve_handler(Some(mesh_id.into())).is_ok());

        register_proxy_policy_handler(
            LOCAL_PROXY_INSTANCE_ID,
            Arc::new(DummyHandler::new("local-proxy")),
        );
        let resolved = ProxyPolicyManagementRpc::resolve_handler(None).unwrap();
        let runtime = resolved
            .query_proxy_runtime(QueryProxyRuntimeRequest::default())
            .await
            .unwrap();
        assert_eq!(runtime.mode, "local-proxy");
    }

    #[tokio::test]
    async fn legacy_sync_proxy_policy_rejected_for_local_proxy_when_manager_registered() {
        let _lock = TEST_LOCK.lock().await;
        let _guard = reset_global_state();

        let local_handler = Arc::new(DummyHandler::new("local-proxy"));
        let mesh_id = Uuid::new_v4();
        let mesh_handler = Arc::new(DummyHandler::new("mesh"));
        register_proxy_policy_handler(LOCAL_PROXY_INSTANCE_ID, local_handler.clone());
        register_proxy_policy_handler(mesh_id, mesh_handler.clone());
        register_device_proxy_manager(Arc::new(DummyDeviceProxyManager::new()));

        let rpc = ProxyPolicyManagementRpc;
        for inst_id in [None, Some(LOCAL_PROXY_INSTANCE_ID.into())] {
            let resp = rpc
                .sync_proxy_policy(
                    BaseController::default(),
                    SyncProxyPolicyRequest {
                        inst_id,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert!(!resp.accepted);
            assert!(
                resp.error_msg
                    .as_deref()
                    .unwrap_or_default()
                    .contains("DeviceProxyManager")
            );
        }
        assert_eq!(local_handler.sync_calls.load(Ordering::Acquire), 0);

        // Explicit non-local-proxy instance still routes to its handler.
        let mesh_resp = rpc
            .sync_proxy_policy(
                BaseController::default(),
                SyncProxyPolicyRequest {
                    inst_id: Some(mesh_id.into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(mesh_resp.accepted);
        assert_eq!(mesh_handler.sync_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn select_proxy_group_target_routes_none_and_local_proxy_through_manager() {
        let _lock = TEST_LOCK.lock().await;
        let _guard = reset_global_state();

        let local_handler = Arc::new(DummyHandler::new("local-proxy"));
        let mesh_id = Uuid::new_v4();
        let mesh_handler = Arc::new(DummyHandler::new("mesh"));
        let manager = Arc::new(DummyDeviceProxyManager::new());
        register_proxy_policy_handler(LOCAL_PROXY_INSTANCE_ID, local_handler.clone());
        register_proxy_policy_handler(mesh_id, mesh_handler.clone());
        register_device_proxy_manager(manager.clone());

        let rpc = ProxyPolicyManagementRpc;
        let resp_none = rpc
            .select_proxy_group_target(
                BaseController::default(),
                SelectProxyGroupTargetRequest {
                    inst_id: None,
                    group_name: "Proxy".to_owned(),
                    target_id: "hk-1".to_owned(),
                    mode_override: None,
                },
            )
            .await
            .unwrap();
        assert!(resp_none.ok);
        assert_eq!(resp_none.active_target, "manager:hk-1");

        let resp_explicit = rpc
            .select_proxy_group_target(
                BaseController::default(),
                SelectProxyGroupTargetRequest {
                    inst_id: Some(LOCAL_PROXY_INSTANCE_ID.into()),
                    group_name: "Proxy".to_owned(),
                    target_id: "jp-1".to_owned(),
                    mode_override: None,
                },
            )
            .await
            .unwrap();
        assert!(resp_explicit.ok);
        assert_eq!(resp_explicit.active_target, "manager:jp-1");
        assert_eq!(manager.select_calls.load(Ordering::Acquire), 2);
        assert_eq!(local_handler.select_calls.load(Ordering::Acquire), 0);

        // Non-local-proxy explicit ID routes to its handler.
        let resp_mesh = rpc
            .select_proxy_group_target(
                BaseController::default(),
                SelectProxyGroupTargetRequest {
                    inst_id: Some(mesh_id.into()),
                    group_name: "Proxy".to_owned(),
                    target_id: "tw-1".to_owned(),
                    mode_override: None,
                },
            )
            .await
            .unwrap();
        assert!(resp_mesh.ok);
        assert_eq!(resp_mesh.active_target, "handler:mesh:tw-1");
        assert_eq!(mesh_handler.select_calls.load(Ordering::Acquire), 1);

        // New v2 device proxy RPCs delegate to DeviceProxyManagerHook.
        let sync_resp = rpc
            .sync_device_proxy_state(
                BaseController::default(),
                SyncDeviceProxyStateRequest {
                    schema_version: 2,
                    sync_seq: 9,
                    controller_revision_sha256: "rev-9".to_owned(),
                    payload_json: Vec::new(),
                    check_only: false,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(sync_resp.accepted);
        assert_eq!(sync_resp.accepted_sync_seq, 9);
        let state_resp = rpc
            .get_device_proxy_sync_state(
                BaseController::default(),
                GetDeviceProxySyncStateRequest {},
            )
            .await
            .unwrap();
        assert_eq!(state_resp.state_generation, 7);
        let save_resp = rpc
            .save_local_proxy_baseline(
                BaseController::default(),
                SaveLocalProxyBaselineRequest {
                    baseline_json: b"{}".to_vec(),
                },
            )
            .await
            .unwrap();
        assert!(save_resp.ok);
        assert_eq!(manager.sync_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(manager.get_state_calls.load(Ordering::Acquire), 1);
        assert_eq!(manager.save_baseline_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn query_proxy_runtime_none_returns_disabled_when_local_proxy_stopped() {
        let _lock = TEST_LOCK.lock().await;
        let _guard = reset_global_state();

        let mesh_id = Uuid::new_v4();
        register_proxy_policy_handler(mesh_id, Arc::new(DummyHandler::new("mesh")));

        let rpc = ProxyPolicyManagementRpc;
        for inst_id in [None, Some(LOCAL_PROXY_INSTANCE_ID.into())] {
            let resp = rpc
                .query_proxy_runtime(
                    BaseController::default(),
                    QueryProxyRuntimeRequest {
                        inst_id,
                        include_connections: false,
                    },
                )
                .await
                .unwrap();
            assert!(!resp.enabled);
            assert!(resp.mode.is_empty());
        }

        // Unregistered non-local instance ID must still error.
        let missing_id = Uuid::new_v4();
        assert!(
            rpc.query_proxy_runtime(
                BaseController::default(),
                QueryProxyRuntimeRequest {
                    inst_id: Some(missing_id.into()),
                    include_connections: false,
                },
            )
            .await
            .is_err()
        );
    }
}
