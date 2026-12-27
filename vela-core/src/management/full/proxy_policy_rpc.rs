//! Process-wide `ProxyPolicyRpc` management server bridging controller & local GUI calls
//! to each running instance's `ProxyPolicyHandler` without restarting instances.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use dashmap::DashMap;
use uuid::Uuid;
use vela_proto::{
    api::manage::{
        ProxyPolicyRpc, QueryProxyRuntimeRequest, QueryProxyRuntimeResponse,
        SelectProxyGroupTargetRequest, SelectProxyGroupTargetResponse, SyncProxyPolicyRequest,
        SyncProxyPolicyResponse, TriggerProxyProbeRequest, TriggerProxyProbeResponse,
    },
    rpc_types::{self, controller::BaseController},
};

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
    fn resolve_handler(
        inst_id: Option<vela_proto::common::Uuid>,
    ) -> anyhow::Result<Arc<dyn ProxyPolicyHandler>> {
        if let Some(raw_id) = inst_id {
            let id: Uuid = raw_id.into();
            return get_proxy_policy_handler(id).ok_or_else(|| {
                anyhow::anyhow!("proxy policy handler not found for instance {id}")
            });
        }
        // Fallback: if exactly one handler is registered, target it.
        let registry = handler_registry();
        if registry.len() == 1 {
            if let Some(entry) = registry.iter().next() {
                return Ok(entry.value().clone());
            }
        }
        anyhow::bail!("instance id is required for ProxyPolicyRpc")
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
        let handler = Self::resolve_handler(request.inst_id)?;
        Ok(handler.sync_proxy_policy(request).await?)
    }

    async fn query_proxy_runtime(
        &self,
        _: BaseController,
        request: QueryProxyRuntimeRequest,
    ) -> rpc_types::error::Result<QueryProxyRuntimeResponse> {
        let handler = Self::resolve_handler(request.inst_id)?;
        Ok(handler.query_proxy_runtime(request).await?)
    }

    async fn select_proxy_group_target(
        &self,
        _: BaseController,
        request: SelectProxyGroupTargetRequest,
    ) -> rpc_types::error::Result<SelectProxyGroupTargetResponse> {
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
}
