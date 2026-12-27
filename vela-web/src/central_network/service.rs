use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use base64::Engine as _;
use futures::{StreamExt as _, TryStreamExt as _};
use rand::{RngCore as _, rngs::OsRng};
use sea_orm::{ColumnTrait as _, EntityTrait as _, QueryFilter as _, QueryOrder as _};
use uuid::Uuid;
use vela::{
    common::config::{ConfigLoader as _, NetworkConfig, TomlConfigLoader},
    proto::{
        api::manage::{CollectNetworkInfoRequest, CollectNetworkInfoResponse},
        rpc_types::{controller::BaseController, error::Error as RpcError},
    },
};
use vela_core::management::remote_client::RemoteClientManager as _;

use super::model::{
    AclPolicy, CentralNetworkIntent, CredentialGrant, MemberRole, NetworkCredentialIntent,
    NetworkMemberIntent, NetworkMode, NetworkTransportSettings, ProxyExitSpec, ProxyIsolationMode,
    ProxyPolicyBundle, member_group_name,
};
pub use super::temporary_peers::TemporaryPeerInfo;
use crate::{
    client_manager::{ClientManager, session::Session},
    db::{CentralIntentError, Db, ExternalProxyProviderRecord, ProxyExitRecord, UserIdInDb},
};

const TEMPORARY_MEMBER_DEFAULT_TTL_SECONDS: u32 = 7 * 24 * 3600;
const MAX_CREDENTIAL_TTL_SECONDS: u32 = 365 * 24 * 3600;

#[derive(Debug, thiserror::Error)]
pub enum CentralNetworkServiceError {
    #[error("{0}")]
    Invalid(String),
    #[error("network not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("database error: {0}")]
    Database(String),
}

impl From<CentralIntentError> for CentralNetworkServiceError {
    fn from(error: CentralIntentError) -> Self {
        match error {
            CentralIntentError::Compile(error) => Self::Invalid(error.to_string()),
            CentralIntentError::InvalidDeviceId(device_id) => {
                Self::Invalid(format!("invalid device id: {device_id}"))
            }
            CentralIntentError::Database(error) => {
                let message = error.to_string();
                if message.contains("UNIQUE constraint failed") {
                    Self::Conflict(message)
                } else {
                    Self::Database(message)
                }
            }
            CentralIntentError::InvalidStoredData(message) => Self::Database(message),
        }
    }
}

impl From<sea_orm::DbErr> for CentralNetworkServiceError {
    fn from(error: sea_orm::DbErr) -> Self {
        Self::Database(error.to_string())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetworkSettings {
    pub display_name: String,
    pub network_name: Option<String>,
    pub networking_method: String,
    pub public_server_url: Option<String>,
    #[serde(default)]
    pub peer_urls: Vec<String>,
    #[serde(default)]
    pub gateway_listeners: Vec<String>,
    pub virtual_cidr: Option<String>,
    #[serde(default)]
    pub secure_mode: bool,
    #[serde(default)]
    pub prefer_ipv6: Option<bool>,
    #[serde(default)]
    pub transport: Option<NetworkTransportSettings>,
}

impl NetworkSettings {
    fn normalize_virtual_cidr(&mut self) {
        self.virtual_cidr = self.virtual_cidr.take().and_then(|value| {
            let value = value.trim();
            if value.is_empty() {
                None
            } else if value.contains('/') {
                Some(value.to_owned())
            } else {
                Some(format!("{value}/24"))
            }
        });
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UpdateNetworkReq {
    pub settings: NetworkSettings,
    pub network_secret: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AddMembersReq {
    pub device_ids: Vec<String>,
    #[serde(default)]
    pub temporary: bool,
    pub ttl_seconds: Option<u32>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ProxyExitUpdateReq {
    pub region: Option<String>,
    pub public_endpoints: Option<Vec<String>>,
    pub isolation: Option<ProxyIsolationMode>,
    pub reality_sni: Option<String>,
    pub reality_listen_port: Option<u16>,
    pub parallel_lanes: Option<u32>,
    pub disable_inner_encryption_on_tls: Option<bool>,
    #[serde(default)]
    pub rotate_reality_keys: bool,
    pub restrict_to_allowed_members: Option<bool>,
    pub allowed_member_device_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyExitView {
    pub region: String,
    pub public_endpoints: Vec<String>,
    pub isolation: ProxyIsolationMode,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub reality_sni: String,
    pub reality_listen_port: u16,
    pub parallel_lanes: u32,
    pub disable_inner_encryption_on_tls: bool,
    pub restrict_to_allowed_members: bool,
    pub allowed_member_device_ids: Vec<String>,
}

impl From<&ProxyExitSpec> for ProxyExitView {
    fn from(spec: &ProxyExitSpec) -> Self {
        Self {
            region: spec.region.clone(),
            public_endpoints: spec.public_endpoints.clone(),
            isolation: spec.isolation,
            reality_public_key: spec.reality_public_key.clone(),
            reality_short_id: spec.reality_short_id.clone(),
            reality_sni: spec.reality_sni.clone(),
            reality_listen_port: spec.reality_listen_port,
            parallel_lanes: spec.parallel_lanes,
            disable_inner_encryption_on_tls: spec.disable_inner_encryption_on_tls,
            restrict_to_allowed_members: spec.restrict_to_allowed_members,
            allowed_member_device_ids: spec.allowed_member_device_ids.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UpdateMemberReq {
    pub hostname_override: Option<String>,
    pub virtual_ipv4: Option<String>,
    pub proxy_cidrs: Option<Vec<String>>,
    pub role: Option<MemberRole>,
    pub proxy_exit: Option<ProxyExitUpdateReq>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct GenerateCredentialReq {
    pub ttl_seconds: u32,
    pub credential_id: Option<String>,
    #[serde(default = "default_true")]
    pub reusable: bool,
    #[serde(default)]
    pub acl_groups: Vec<String>,
    #[serde(default)]
    pub allow_relay: bool,
    #[serde(default)]
    pub allowed_proxy_cidrs: Vec<String>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UpdateCredentialReq {
    pub ttl_seconds: Option<u32>,
    pub acl_groups: Option<Vec<String>>,
    pub allow_relay: Option<bool>,
    pub allowed_proxy_cidrs: Option<Vec<String>>,
    pub reusable: Option<bool>,
    #[serde(default)]
    pub rotate_secret: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkSummary {
    pub network_id: String,
    pub display_name: String,
    pub network_name: String,
    pub networking_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_cidr: Option<String>,
    pub secure_mode: bool,
    pub prefer_ipv6: bool,
    pub member_count: usize,
    pub online_member_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceNetworkSummary {
    pub network_id: String,
    pub display_name: String,
    pub network_name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkDetail {
    pub network_id: String,
    pub display_name: String,
    pub network_name: String,
    pub network_secret: String,
    pub networking_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_cidr: Option<String>,
    pub secure_mode: bool,
    pub prefer_ipv6: bool,
    pub transport: NetworkTransportSettings,
    pub public_server_url: Option<String>,
    pub peer_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway_listeners: Vec<String>,
    pub member_count: usize,
    pub deployment: NetworkDeploymentStatus,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceDeploymentStatus {
    pub device_id: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkDeploymentStatus {
    pub state: String,
    pub devices: Vec<DeviceDeploymentStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<super::gateway::GatewayDeploymentStatus>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRuntimeQueryError {
    Timeout,
    Unavailable,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MemberInfo {
    pub member_id: String,
    pub device_id: String,
    pub hostname: Option<String>,
    pub hostname_override: Option<String>,
    pub alias: Option<String>,
    pub virtual_ipv4: Option<String>,
    pub allocated_ipv4: Option<String>,
    pub online: bool,
    pub running: Option<bool>,
    pub runtime_virtual_ipv4: Option<String>,
    pub version: Option<String>,
    pub error_msg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_query_error: Option<MemberRuntimeQueryError>,
    pub has_override: bool,
    pub proxy_cidrs: Vec<String>,
    pub temporary: bool,
    pub credential_id: Option<String>,
    pub credential_expiry_unix: Option<i64>,
    pub role: MemberRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_exit: Option<ProxyExitView>,
    pub deployment: DeviceDeploymentStatus,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyPolicyView {
    pub policy: ProxyPolicyBundle,
    pub revision_sha256: String,
    pub proxy_compat_enabled: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyEndpointRuntimeDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub region: String,
    pub tags: Vec<String>,
    pub alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyGroupRuntimeDto {
    pub name: String,
    pub kind: String,
    pub active_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manual_selection: Option<String>,
    pub candidates: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyConnectionSummaryDto {
    pub id: String,
    pub protocol: String,
    pub src_addr: String,
    pub dst_host: String,
    pub dst_ip: String,
    pub dst_port: u32,
    pub matched_rule: String,
    pub outbound_id: String,
    pub outbound_kind: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub started_unix_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyRuntimeView {
    pub enabled: bool,
    pub mode: String,
    pub revision_sha256: String,
    pub proxy_compat_supported: bool,
    pub groups: Vec<ProxyGroupRuntimeDto>,
    pub endpoints: Vec<ProxyEndpointRuntimeDto>,
    #[serde(default)]
    pub connections: Vec<ProxyConnectionSummaryDto>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SelectProxyGroupReq {
    pub target_id: String,
    #[serde(default)]
    pub mode_override: Option<String>,
    #[serde(default)]
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct TriggerProxyProbeReq {
    pub group_name: Option<String>,
    pub endpoint_id: Option<String>,
    pub device_id: Option<Uuid>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StandaloneProxyExitView {
    pub device_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub virtual_ipv4: String,
    pub online: bool,
    pub enabled: bool,
    pub proxy_exit: ProxyExitView,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct UpsertProxyExitReq {
    pub device_id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    #[serde(default)]
    pub proxy_exit: ProxyExitUpdateReq,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct UpdateProxyExitReq {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub proxy_exit: Option<ProxyExitUpdateReq>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxyClientDeviceView {
    pub device_id: String,
    pub label: String,
    pub hostname: String,
    pub alias: String,
    pub device_os: String,
    pub online: bool,
    pub is_proxy_exit: bool,
    pub proxy_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_ipv4: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct SetProxyClientReq {
    pub enabled: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MembersView {
    pub members: Vec<MemberInfo>,
    pub temporary_peers: Vec<TemporaryPeerInfo>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkCredentialInfo {
    pub credential_id: String,
    pub credential_secret: String,
    pub expiry_unix: i64,
    pub reusable: bool,
    pub online_peers: Vec<TemporaryPeerInfo>,
    pub acl_groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
}

type PublicationErrors = BTreeMap<(UserIdInDb, Option<Uuid>), String>;

#[derive(Clone)]
pub struct CentralNetworkService {
    pub(crate) db: Db,
    client_manager: Arc<ClientManager>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    network_instances: Option<Arc<crate::central_network::gateway::NetworkInstanceManager>>,
    reconciler_started: Arc<AtomicBool>,
    publication_errors: Arc<tokio::sync::RwLock<PublicationErrors>>,
}

impl CentralNetworkService {
    pub fn new(db: Db, client_manager: Arc<ClientManager>) -> Self {
        Self::with_gateway(db, client_manager, None)
    }

    pub fn with_gateway(
        db: Db,
        client_manager: Arc<ClientManager>,
        network_instances: Option<Arc<crate::central_network::gateway::NetworkInstanceManager>>,
    ) -> Self {
        Self {
            db,
            client_manager,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            network_instances,
            reconciler_started: Arc::new(AtomicBool::new(false)),
            publication_errors: Arc::new(tokio::sync::RwLock::new(BTreeMap::new())),
        }
    }

    pub(crate) async fn lock_mutations(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.mutation_lock.lock().await
    }

    pub(crate) async fn approve_device_rebind(
        &self,
        user_id: UserIdInDb,
        request_id: Uuid,
    ) -> Result<crate::db::DeviceRebindApproval, crate::db::DeviceRebindError> {
        let _mutation = self.mutation_lock.lock().await;
        let result = self
            .db
            .approve_device_rebind_request(user_id, request_id)
            .await?;
        // 凭据代际隔离在事务提交时即生效（早于异步断开）。
        // 绝不按未变的令牌哈希踢线，以免误断已通过新代际完成认证的替换连接。
        self.client_manager
            .disconnect_sessions_by_device_token(user_id, &result.token_id, result.auth_generation)
            .await;
        for machine in [&result.old_machine_id, &result.new_machine_id] {
            if let Ok(machine) = Uuid::parse_str(machine) {
                if let Ok(Some(revision)) = self
                    .db
                    .get_managed_config_revision((user_id, machine))
                    .await
                {
                    self.client_manager
                        .notify_published_config_revision(user_id, machine, &revision)
                        .await;
                } else {
                    self.client_manager
                        .invalidate_applied_config_revision(user_id, machine)
                        .await;
                }
                if machine.to_string() == result.old_machine_id
                    && result.old_machine_id != result.new_machine_id
                {
                    self.client_manager
                        .clear_managed_runtime_state(user_id, machine);
                }
                self.publication_errors
                    .write()
                    .await
                    .remove(&(user_id, Some(machine)));
            }
        }
        Ok(result)
    }

    pub fn network_instances(
        &self,
    ) -> Option<&Arc<crate::central_network::gateway::NetworkInstanceManager>> {
        self.network_instances.as_ref()
    }

    /// 仅在中心化模式下启动：外部 Console 模式由其自行下发完整配置。
    pub fn start_reconciler(self: &Arc<Self>) {
        if self.reconciler_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let service = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(service) = service.upgrade() else {
                    return;
                };
                if let Err(error) = service.reconcile_all().await {
                    tracing::error!(%error, "failed to publish central network configs");
                }
                drop(service);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    async fn reconcile_all(&self) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let users = sqlx::query_scalar::<_, i32>(
            r#"
            SELECT user_id FROM networks
            UNION SELECT user_id FROM devices
            UNION SELECT user_id FROM proxy_plane_configs
            UNION SELECT user_id FROM proxy_exits
            UNION SELECT user_id FROM proxy_clients
            UNION SELECT user_id FROM managed_config_revisions
                WHERE config_revision LIKE 'central:%'
            "#,
        )
        .fetch_all(&self.db.inner())
        .await
        .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
        let mut users = users.into_iter().collect::<BTreeSet<_>>();
        if let Some(instances) = &self.network_instances {
            // 纳入已无残留意图或设备记录的租户，确保删除最后一个网络时一并回收其网关运行时。
            users.extend(
                instances
                    .tracked_network_ids()
                    .await
                    .into_iter()
                    .map(|(user_id, _)| user_id),
            );
        }
        for user_id in users {
            self.publish_user(user_id).await;
        }
        Ok(())
    }

    pub async fn list_networks(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<NetworkSummary>, CentralNetworkServiceError> {
        use crate::db::entity::{network_members, networks};
        let rows = networks::Entity::find()
            .filter(networks::Column::UserId.eq(user_id))
            .order_by_asc(networks::Column::CreateTime)
            .all(self.db.orm_db())
            .await?;
        let online: std::collections::HashSet<_> = self
            .client_manager
            .list_sessions_by_user_id(user_id)
            .await
            .into_iter()
            .map(|token| token.machine_id.to_string())
            .collect();
        let members = network_members::Entity::find()
            .filter(network_members::Column::UserId.eq(user_id))
            .all(self.db.orm_db())
            .await?;
        let mut counts = BTreeMap::new();
        for member in members {
            let (total, online_count) = counts.entry(member.network_id).or_insert((0, 0));
            *total += 1;
            *online_count += usize::from(online.contains(&member.device_id));
        }
        let mut result = Vec::with_capacity(rows.len());
        for row in rows {
            let (member_count, online_member_count) = counts.remove(&row.id).unwrap_or_default();
            result.push(NetworkSummary {
                network_id: row.id,
                display_name: row.display_name,
                network_name: row.network_name,
                networking_method: row.networking_method,
                virtual_cidr: row.virtual_cidr,
                secure_mode: row.secure_mode,
                prefer_ipv6: row.prefer_ipv6,
                member_count,
                online_member_count,
            });
        }
        Ok(result)
    }

    pub async fn list_device_networks(
        &self,
        user_id: UserIdInDb,
    ) -> Result<
        std::collections::HashMap<String, Vec<DeviceNetworkSummary>>,
        CentralNetworkServiceError,
    > {
        use crate::db::entity::{network_members, networks};

        let members = network_members::Entity::find()
            .filter(network_members::Column::UserId.eq(user_id))
            .all(self.db.orm_db())
            .await?;
        if members.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let mut device_ids_by_network = std::collections::HashMap::<String, Vec<String>>::new();
        for member in members {
            device_ids_by_network
                .entry(member.network_id)
                .or_default()
                .push(member.device_id);
        }

        let networks = networks::Entity::find()
            .filter(networks::Column::UserId.eq(user_id))
            .order_by_asc(networks::Column::CreateTime)
            .order_by_asc(networks::Column::Id)
            .all(self.db.orm_db())
            .await?;
        let mut result = std::collections::HashMap::<String, Vec<DeviceNetworkSummary>>::new();
        for network in networks {
            let Some(device_ids) = device_ids_by_network.remove(&network.id) else {
                continue;
            };
            let summary = DeviceNetworkSummary {
                network_id: network.id,
                display_name: network.display_name,
                network_name: network.network_name,
            };
            for device_id in device_ids {
                result.entry(device_id).or_default().push(summary.clone());
            }
        }
        Ok(result)
    }

    pub async fn create_network(
        &self,
        user_id: UserIdInDb,
        mut settings: NetworkSettings,
        network_secret: Option<String>,
    ) -> Result<NetworkDetail, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        settings.normalize_virtual_cidr();
        let network_name = settings
            .network_name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| generated_network_name(&settings.display_name));
        let mode = mode_from_settings(&settings, self.gateway_config())?;
        let intent = CentralNetworkIntent {
            id: Uuid::new_v4(),
            user_id,
            display_name: settings.display_name,
            network_name,
            network_secret: network_secret.unwrap_or_else(random_secret),
            mode,
            virtual_cidr: settings.virtual_cidr,
            secure_mode: settings.secure_mode,
            prefer_ipv6: settings.prefer_ipv6.unwrap_or(false),
            transport: settings.transport.unwrap_or_default(),
            members: Vec::new(),
            credentials: Vec::new(),
            acl_policy: None,
        };
        let network_id = intent.id;
        self.persist(intent).await?;
        self.get_network(user_id, network_id).await
    }

    pub async fn get_network(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<NetworkDetail, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let (networking_method, public_server_url, peer_urls, gateway_listeners) =
            mode_view(&intent.mode);
        let deployment = self.network_deployment_status(&intent).await?;
        Ok(NetworkDetail {
            network_id: network_id.to_string(),
            display_name: intent.display_name,
            network_name: intent.network_name,
            network_secret: intent.network_secret,
            networking_method,
            virtual_cidr: intent.virtual_cidr,
            secure_mode: intent.secure_mode,
            prefer_ipv6: intent.prefer_ipv6,
            transport: intent.transport,
            public_server_url,
            peer_urls,
            gateway_listeners,
            member_count: intent.members.len(),
            deployment,
        })
    }

    pub async fn update_network(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        mut request: UpdateNetworkReq,
    ) -> Result<NetworkDetail, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        request.settings.normalize_virtual_cidr();
        let mut intent = self.load(user_id, network_id).await?;
        let mode = mode_from_settings(&request.settings, self.gateway_config())?;
        intent.display_name = request.settings.display_name;
        if let Some(network_name) = request.settings.network_name {
            intent.network_name = network_name;
        }
        intent.mode = mode;
        if let Some(prefer_ipv6) = request.settings.prefer_ipv6 {
            intent.prefer_ipv6 = prefer_ipv6;
        }
        if let Some(transport) = request.settings.transport {
            intent.transport = transport;
        }
        if intent.virtual_cidr != request.settings.virtual_cidr {
            for member in &mut intent.members {
                member.allocated_ipv4 = None;
            }
        }
        intent.virtual_cidr = request.settings.virtual_cidr;
        intent.secure_mode = request.settings.secure_mode;
        if let Some(secret) = request.network_secret {
            intent.network_secret = secret;
        }
        self.persist(intent).await?;
        self.get_network(user_id, network_id).await
    }

    pub async fn delete_network(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        self.load(user_id, network_id).await?;
        self.db
            .delete_central_network_intent(user_id, network_id)
            .await?;
        self.publish_user(user_id).await;
        Ok(())
    }

    pub async fn delete_device(
        &self,
        user_id: UserIdInDb,
        machine_id: Uuid,
        block: bool,
    ) -> Result<bool, CentralNetworkServiceError> {
        let stop_wait = {
            let _mutation = self.mutation_lock.lock().await;
            if let Some(session) = self
                .client_manager
                .get_session_by_machine_id(user_id, &machine_id)
                && session.management_access_valid().await
            {
                let owned = self
                    .db
                    .central_owned_runtime_configs(user_id, machine_id)
                    .await?;
                if !owned.is_empty() {
                    let (revision, _) = self
                        .db
                        .publish_central_device_configs(user_id, machine_id, Vec::new())
                        .await?;
                    self.client_manager
                        .notify_published_config_revision(user_id, machine_id, &revision)
                        .await;
                    Some((session, owned, revision))
                } else {
                    None
                }
            } else {
                None
            }
        };

        let mut stop_context: Option<(std::collections::HashSet<Uuid>, String)> = None;
        if let Some((session, owned, revision)) = stop_wait {
            let owned_ids = owned
                .iter()
                .map(|config| config.instance_id)
                .collect::<std::collections::HashSet<_>>();
            let stopped = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    if !session.is_running()
                        || !session.management_access_valid().await
                        || !self
                            .client_manager
                            .get_session_by_machine_id(user_id, &machine_id)
                            .is_some_and(|current| Arc::ptr_eq(&current, &session))
                    {
                        return Err(CentralNetworkServiceError::Conflict(
                            "device disconnected before its managed instances stopped".into(),
                        ));
                    }
                    if session.applied_config_revision().await.as_deref() == Some(&revision) {
                        let running = self
                            .client_manager
                            .get_rpc_client((user_id, machine_id))
                            .ok_or_else(|| {
                                CentralNetworkServiceError::Conflict("device disconnected".into())
                            })?
                            .list_network_instance(
                                vela::proto::rpc_types::controller::BaseController::default(),
                                vela::proto::api::manage::ListNetworkInstanceRequest::default(),
                            )
                            .await
                            .map_err(|error| {
                                CentralNetworkServiceError::Conflict(error.to_string())
                            })?;
                        if !owned
                            .iter()
                            .any(|config| running.inst_ids.contains(&config.instance_id.into()))
                        {
                            return Ok(());
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                Err(CentralNetworkServiceError::Conflict(
                    "timed out waiting for managed instances to stop".into(),
                ))
            });
            if let Err(error) = stopped {
                let _mutation = self.mutation_lock.lock().await;
                self.publish_user(user_id).await;
                return Err(error);
            }
            stop_context = Some((owned_ids, revision));
        }

        let _mutation = self.mutation_lock.lock().await;
        if let Some((owned_ids, stop_revision)) = stop_context {
            let current_revision = self
                .db
                .get_managed_config_revision((user_id, machine_id))
                .await?;
            let current_owned = self
                .db
                .central_owned_runtime_configs(user_id, machine_id)
                .await?;
            if current_revision.as_deref() != Some(stop_revision.as_str())
                || current_owned
                    .iter()
                    .any(|config| !owned_ids.contains(&config.instance_id))
            {
                return Err(CentralNetworkServiceError::Conflict(
                    "device membership changed while deleting".into(),
                ));
            }
        }
        let deleted = match self
            .db
            .delete_device_with_optional_block((user_id, machine_id), block)
            .await
        {
            Ok(deleted) => deleted,
            Err(error) => {
                self.publish_user(user_id).await;
                return Err(error.into());
            }
        };
        if deleted {
            self.client_manager
                .retire_revoked_device_sessions(user_id, machine_id)
                .await?;
            self.publish_user(user_id).await;
        }
        Ok(deleted)
    }

    pub async fn add_members(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        request: AddMembersReq,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        if request.device_ids.is_empty() {
            return Err(CentralNetworkServiceError::Invalid(
                "device_ids must not be empty".into(),
            ));
        }
        if request.temporary && !intent.secure_mode {
            return Err(CentralNetworkServiceError::Invalid(
                "temporary members require secure mode".into(),
            ));
        }
        let ttl = request
            .ttl_seconds
            .unwrap_or(TEMPORARY_MEMBER_DEFAULT_TTL_SECONDS);
        if request.temporary && !(1..=MAX_CREDENTIAL_TTL_SECONDS).contains(&ttl) {
            return Err(CentralNetworkServiceError::Invalid(
                "temporary member TTL must be between 1 second and 365 days".into(),
            ));
        }
        for raw_device_id in request.device_ids {
            let device_id = Uuid::parse_str(&raw_device_id).map_err(|_| {
                CentralNetworkServiceError::Invalid(format!("invalid device id: {raw_device_id}"))
            })?;
            if self.db.get_device((user_id, device_id)).await?.is_none() {
                return Err(CentralNetworkServiceError::NotFound(raw_device_id));
            }
            if intent
                .members
                .iter()
                .any(|member| member.device_id == device_id.to_string())
            {
                return Err(CentralNetworkServiceError::Conflict(format!(
                    "device already belongs to network: {device_id}"
                )));
            }
            let member_id = Uuid::new_v4();
            // 设备身份仍由内核托管；永久管理员成员无需凭据，仅临时成员使用设备凭据。
            let credential_id = request.temporary.then(|| device_id.to_string());
            if credential_id.as_ref().is_some_and(|id| {
                intent
                    .credentials
                    .iter()
                    .any(|credential| &credential.id == id)
            }) {
                return Err(CentralNetworkServiceError::Conflict(format!(
                    "device credential already exists: {device_id}"
                )));
            }
            if let Some(credential_id) = credential_id.as_ref() {
                intent.credentials.push(NetworkCredentialIntent {
                    id: credential_id.clone(),
                    secret: random_secret(),
                    expiry_unix: chrono::Utc::now().timestamp() + i64::from(ttl),
                    grant: CredentialGrant {
                        acl_groups: vec![member_group_name(member_id)],
                        allow_relay: false,
                        allowed_proxy_cidrs: Vec::new(),
                        reusable: false,
                    },
                });
            }
            intent.members.push(NetworkMemberIntent {
                id: member_id,
                device_id: device_id.to_string(),
                hostname: None,
                virtual_ipv4: None,
                allocated_ipv4: None,
                config_override: None,
                credential_id,
                acl_group_secret: (!request.temporary && intent.acl_policy.is_some())
                    .then(random_secret),
                role: MemberRole::Mesh,
                proxy_exit: None,
            });
        }
        self.persist(intent).await?;
        Ok(())
    }

    pub async fn remove_member(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        if !intent.remove_device(device_id) {
            return Err(CentralNetworkServiceError::NotFound(device_id.to_string()));
        }
        self.persist(intent).await?;
        Ok(())
    }

    pub async fn update_member(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
        request: UpdateMemberReq,
    ) -> Result<MemberInfo, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        let position = member_position(&intent, device_id)?;
        let member = &mut intent.members[position];
        if let Some(hostname) = request.hostname_override {
            member.hostname = (!hostname.trim().is_empty()).then_some(hostname);
        }
        if let Some(virtual_ipv4) = request.virtual_ipv4 {
            member.virtual_ipv4 = (!virtual_ipv4.trim().is_empty()).then_some(virtual_ipv4);
        }
        if let Some(proxy_cidrs) = request.proxy_cidrs {
            let mut config = member.config_override.clone().unwrap_or_default();
            config.proxy_cidrs = proxy_cidrs;
            member.config_override = Some(config);
            sync_member_credential_proxy_cidrs(&mut intent, position)?;
        }
        if let Some(role) = request.role {
            intent.members[position].role = role;
            if role != MemberRole::ProxyExit {
                intent.members[position].proxy_exit = None;
            }
        }
        if intent.members[position].role == MemberRole::ProxyExit {
            let mut spec = intent.members[position]
                .proxy_exit
                .clone()
                .unwrap_or_default();
            if let Some(patch) = request.proxy_exit {
                if let Some(region) = patch.region {
                    spec.region = region.trim().to_owned();
                }
                if let Some(endpoints) = patch.public_endpoints {
                    spec.public_endpoints = endpoints
                        .into_iter()
                        .map(|e| e.trim().to_owned())
                        .filter(|e| !e.is_empty())
                        .collect();
                }
                if let Some(isolation) = patch.isolation {
                    spec.isolation = isolation;
                }
                if let Some(sni) = patch.reality_sni {
                    if !sni.trim().is_empty() {
                        spec.reality_sni = sni.trim().to_owned();
                    }
                }
                if let Some(port) = patch.reality_listen_port {
                    if port > 0 {
                        spec.reality_listen_port = port;
                    }
                }
                if let Some(lanes) = patch.parallel_lanes {
                    spec.parallel_lanes = lanes.clamp(1, 8);
                }
                if let Some(skip_inner) = patch.disable_inner_encryption_on_tls {
                    spec.disable_inner_encryption_on_tls = skip_inner;
                }
                if patch.rotate_reality_keys {
                    spec.reality_private_key.clear();
                    spec.reality_public_key.clear();
                    spec.reality_short_id.clear();
                }
                if let Some(restrict) = patch.restrict_to_allowed_members {
                    spec.restrict_to_allowed_members = restrict;
                }
                if let Some(allowed) = patch.allowed_member_device_ids {
                    spec.allowed_member_device_ids = allowed
                        .into_iter()
                        .map(|id| id.trim().to_owned())
                        .filter(|id| !id.is_empty())
                        .collect();
                }
            }
            spec.ensure_generated_keys();
            intent.members[position].proxy_exit = Some(spec);
            for m in &mut intent.members {
                if m.credential_id.is_none() && m.acl_group_secret.is_none() {
                    m.acl_group_secret = Some(random_secret());
                }
            }
        }
        self.persist(intent).await?;
        self.member_info(user_id, network_id, device_id).await
    }

    pub async fn get_member_config(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
    ) -> Result<NetworkConfig, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let position = member_position(&intent, device_id)?;
        Ok(intent.members[position]
            .config_override
            .clone()
            .unwrap_or_default())
    }

    pub async fn set_member_config(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
        config: NetworkConfig,
    ) -> Result<MemberInfo, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        let position = member_position(&intent, device_id)?;
        intent.members[position].config_override = Some(config);
        sync_member_credential_proxy_cidrs(&mut intent, position)?;
        self.persist(intent).await?;
        self.member_info(user_id, network_id, device_id).await
    }

    pub async fn clear_member_config(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        let position = member_position(&intent, device_id)?;
        intent.members[position].config_override = None;
        sync_member_credential_proxy_cidrs(&mut intent, position)?;
        self.persist(intent).await?;
        Ok(())
    }

    pub async fn update_acl_policy(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        policy: AclPolicy,
    ) -> Result<AclPolicy, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        for member in &mut intent.members {
            if member.credential_id.is_none() && member.acl_group_secret.is_none() {
                member.acl_group_secret = Some(random_secret());
            }
        }
        intent.acl_policy = Some(policy.clone());
        self.persist(intent).await?;
        Ok(policy)
    }

    pub async fn get_acl_policy(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<AclPolicy, CentralNetworkServiceError> {
        Ok(self
            .load(user_id, network_id)
            .await?
            .acl_policy
            .unwrap_or_default())
    }

    pub async fn generate_credential(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        request: GenerateCredentialReq,
    ) -> Result<NetworkCredentialInfo, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        if !intent.secure_mode {
            return Err(CentralNetworkServiceError::Invalid(
                "credentials require secure mode".into(),
            ));
        }
        if !(1..=MAX_CREDENTIAL_TTL_SECONDS).contains(&request.ttl_seconds) {
            return Err(CentralNetworkServiceError::Invalid(
                "credential TTL must be between 1 second and 365 days".into(),
            ));
        }
        if let Some(device_id) = request.device_id {
            let position = member_position(&intent, device_id)?;
            if intent.members[position].credential_id.is_none() {
                return Err(CentralNetworkServiceError::Invalid(
                    "permanent member credentials cannot be changed into temporary identities"
                        .into(),
                ));
            }
            return Err(CentralNetworkServiceError::Conflict(
                "temporary device already has a credential; update that credential instead".into(),
            ));
        }
        let credential_id = request
            .credential_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| format!("credential-{}", Uuid::new_v4()));
        if intent
            .credentials
            .iter()
            .any(|credential| credential.id == credential_id)
        {
            return Err(CentralNetworkServiceError::Conflict(format!(
                "credential already exists: {credential_id}"
            )));
        }
        intent.credentials.push(NetworkCredentialIntent {
            id: credential_id.clone(),
            secret: random_secret(),
            expiry_unix: chrono::Utc::now().timestamp() + i64::from(request.ttl_seconds),
            grant: CredentialGrant {
                acl_groups: request.acl_groups,
                allow_relay: request.allow_relay,
                allowed_proxy_cidrs: request.allowed_proxy_cidrs,
                reusable: request.reusable,
            },
        });
        self.persist(intent).await?;
        self.credential_info(user_id, network_id, &credential_id)
            .await
    }

    pub async fn update_credential(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        credential_id: &str,
        request: UpdateCredentialReq,
    ) -> Result<NetworkCredentialInfo, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        if !intent.secure_mode {
            return Err(CentralNetworkServiceError::Invalid(
                "credentials require secure mode".into(),
            ));
        }
        if request
            .ttl_seconds
            .is_some_and(|ttl| !(1..=MAX_CREDENTIAL_TTL_SECONDS).contains(&ttl))
        {
            return Err(CentralNetworkServiceError::Invalid(
                "credential TTL must be between 1 second and 365 days".into(),
            ));
        }
        let member_group = intent
            .members
            .iter()
            .find(|member| member.credential_id.as_deref() == Some(credential_id))
            .map(|member| member_group_name(member.id));
        if member_group.is_some() && request.reusable == Some(true) {
            return Err(CentralNetworkServiceError::Invalid(
                "a member credential must be non-reusable".into(),
            ));
        }
        let credential = intent
            .credentials
            .iter_mut()
            .find(|credential| credential.id == credential_id)
            .ok_or_else(|| CentralNetworkServiceError::NotFound(credential_id.to_owned()))?;
        if let Some(ttl) = request.ttl_seconds {
            credential.expiry_unix = chrono::Utc::now().timestamp() + i64::from(ttl);
        }
        if let Some(mut groups) = request.acl_groups {
            if let Some(required_group) = member_group {
                // 专属成员分组代表既有角色，自定义分组编辑不得将其意外移除。
                if !groups.contains(&required_group) {
                    groups.push(required_group);
                }
            }
            credential.grant.acl_groups = groups;
        }
        if let Some(allow_relay) = request.allow_relay {
            credential.grant.allow_relay = allow_relay;
        }
        if let Some(cidrs) = request.allowed_proxy_cidrs {
            credential.grant.allowed_proxy_cidrs = cidrs;
        }
        if let Some(reusable) = request.reusable {
            credential.grant.reusable = reusable;
        }
        if request.rotate_secret {
            credential.secret = random_secret();
        }
        // 原子化编译并持久化完整意图，绝不通过易失的内核凭据 RPC 绕过中心化归属。
        self.persist(intent).await?;
        self.credential_info(user_id, network_id, credential_id)
            .await
    }

    pub async fn revoke_credential(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        credential_id: &str,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let mut intent = self.load(user_id, network_id).await?;
        if intent
            .members
            .iter()
            .any(|member| member.credential_id.as_deref() == Some(credential_id))
        {
            return Err(CentralNetworkServiceError::Conflict(format!(
                "credential is used by a network member: {credential_id}"
            )));
        }
        let previous_count = intent.credentials.len();
        intent
            .credentials
            .retain(|credential| credential.id != credential_id);
        if intent.credentials.len() == previous_count {
            return Err(CentralNetworkServiceError::NotFound(
                credential_id.to_owned(),
            ));
        }
        self.persist(intent).await?;
        Ok(())
    }

    pub async fn list_credentials(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<Vec<NetworkCredentialInfo>, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let temporary_peers = super::temporary_peers::collect(
            self.client_manager.as_ref(),
            &intent,
            self.network_instances.as_deref(),
        )
        .await;
        let mut result = Vec::with_capacity(intent.credentials.len());
        for credential in &intent.credentials {
            let mut info = Self::credential_info_from_intent(&intent, credential);
            info.online_peers = credential_peers(&temporary_peers, &credential.id);
            result.push(info);
        }
        Ok(result)
    }

    pub async fn list_members(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<MembersView, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let temporary_peers = super::temporary_peers::collect(
            self.client_manager.as_ref(),
            &intent,
            self.network_instances.as_deref(),
        )
        .await;
        let devices = self
            .db
            .list_devices(user_id)
            .await?
            .into_iter()
            .map(|device| (device.machine_id.clone(), device))
            .collect::<BTreeMap<_, _>>();
        let expected_configs = compiled_configs_by_device(&intent)?;
        let members = futures::stream::iter(
            intent
                .members
                .iter()
                .map(|member| {
                    self.member_info_with_device(
                        &intent,
                        member,
                        devices.get(&member.device_id),
                        expected_configs.get(&member.device_id),
                    )
                })
                .collect::<Vec<_>>(),
        )
        .buffered(16)
        .try_collect()
        .await?;
        Ok(MembersView {
            members,
            temporary_peers,
        })
    }

    async fn member_info(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        device_id: Uuid,
    ) -> Result<MemberInfo, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let position = member_position(&intent, device_id)?;
        self.member_info_from_intent(&intent, &intent.members[position])
            .await
    }

    async fn member_info_from_intent(
        &self,
        intent: &CentralNetworkIntent,
        member: &NetworkMemberIntent,
    ) -> Result<MemberInfo, CentralNetworkServiceError> {
        let device_id = Uuid::parse_str(&member.device_id)
            .map_err(|_| CentralNetworkServiceError::Database("invalid stored device id".into()))?;
        let device = self.db.get_device((intent.user_id, device_id)).await?;
        let expected_configs = compiled_configs_by_device(intent)?;
        self.member_info_with_device(
            intent,
            member,
            device.as_ref(),
            expected_configs.get(&member.device_id),
        )
        .await
    }

    async fn member_info_with_device(
        &self,
        intent: &CentralNetworkIntent,
        member: &NetworkMemberIntent,
        device: Option<&crate::db::entity::devices::Model>,
        expected_config: Option<&NetworkConfig>,
    ) -> Result<MemberInfo, CentralNetworkServiceError> {
        let user_id = intent.user_id;
        let network_id = intent.id;
        let device_id = Uuid::parse_str(&member.device_id)
            .map_err(|_| CentralNetworkServiceError::Database("invalid stored device id".into()))?;
        let queried_session = self.authorized_member_session(user_id, &device_id).await;
        let response = if let Some(session) = &queried_session {
            Some(
                session
                    .scoped_rpc_client()
                    .collect_network_info(
                        BaseController::default(),
                        CollectNetworkInfoRequest {
                            inst_ids: vec![network_id.into()],
                        },
                    )
                    .await,
            )
        } else {
            None
        };
        // 状态查询 RPC 可能晚于所查连接结束；await 后须重新校验当前已认证会话（含同设备重连替换），
        // 绝不将旧会话的观测结果挂载到新会话上。
        let current_session = self.authorized_member_session(user_id, &device_id).await;
        let online = current_session.is_some();
        let observation_current = queried_session
            .as_ref()
            .zip(current_session.as_ref())
            .is_some_and(|(queried, current)| Arc::ptr_eq(queried, current));
        let mut running = None;
        let mut runtime_virtual_ipv4 = None;
        let mut error_msg = None;
        let mut runtime_query_error = None;
        if observation_current {
            match response {
                Some(Ok(response)) => {
                    if let Some((is_running, virtual_ipv4, runtime_error)) =
                        member_runtime_fields(&response, network_id)
                    {
                        running = Some(is_running);
                        runtime_virtual_ipv4 = virtual_ipv4;
                        error_msg = runtime_error;
                    }
                }
                // 观测链路传输失败不代表内核实例启动失败，需与实例自身 error_msg 及部署失败区分。
                Some(Err(RpcError::Timeout(_))) => {
                    runtime_query_error = Some(MemberRuntimeQueryError::Timeout);
                }
                Some(Err(_)) => {
                    runtime_query_error = Some(MemberRuntimeQueryError::Unavailable);
                }
                None => {}
            }
        }
        let credential_expiry_unix = member.credential_id.as_deref().and_then(|credential_id| {
            intent
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .map(|credential| credential.expiry_unix)
        });
        Ok(MemberInfo {
            member_id: member.id.to_string(),
            device_id: member.device_id.clone(),
            hostname: member
                .hostname
                .clone()
                .or_else(|| device.as_ref().map(|device| device.hostname.clone())),
            hostname_override: member.hostname.clone(),
            alias: device
                .as_ref()
                .and_then(|device| (!device.alias.is_empty()).then(|| device.alias.clone())),
            virtual_ipv4: member.virtual_ipv4.clone(),
            allocated_ipv4: member.allocated_ipv4.clone(),
            online,
            running,
            runtime_virtual_ipv4,
            version: device.map(|device| device.easytier_version.clone()),
            error_msg,
            runtime_query_error,
            has_override: member.config_override.is_some(),
            proxy_cidrs: member
                .config_override
                .as_ref()
                .map(|config| config.proxy_cidrs.clone())
                .unwrap_or_default(),
            temporary: member.credential_id.is_some(),
            credential_id: member.credential_id.clone(),
            credential_expiry_unix,
            role: member.role,
            proxy_exit: member.proxy_exit.as_ref().map(ProxyExitView::from),
            deployment: self
                .device_deployment_status(intent, member, expected_config)
                .await?,
        })
    }

    async fn authorized_member_session(
        &self,
        user_id: UserIdInDb,
        device_id: &Uuid,
    ) -> Option<Arc<Session>> {
        for _ in 0..2 {
            let session = self
                .client_manager
                .get_session_by_machine_id(user_id, device_id)?;
            let valid = session.management_access_valid().await && session.is_running();
            let current = self
                .client_manager
                .get_session_by_machine_id(user_id, device_id)?;
            if Arc::ptr_eq(&session, &current) {
                return valid.then_some(session);
            }
            // 鉴权检查需等待存储层返回；若等待期间重连替换了会话，则对新会话重试校验一次。
        }
        None
    }

    async fn device_deployment_status(
        &self,
        intent: &CentralNetworkIntent,
        member: &NetworkMemberIntent,
        expected_config: Option<&NetworkConfig>,
    ) -> Result<DeviceDeploymentStatus, CentralNetworkServiceError> {
        let device_id = Uuid::parse_str(&member.device_id)
            .map_err(|_| CentralNetworkServiceError::Database("invalid stored device id".into()))?;
        let desired_revision = self
            .db
            .get_managed_config_revision((intent.user_id, device_id))
            .await?;
        let session = match self
            .client_manager
            .get_session_by_machine_id(intent.user_id, &device_id)
        {
            Some(session) if session.management_access_valid().await => Some(session),
            _ => None,
        };
        let applied_revision = match &session {
            Some(session) => session.applied_config_revision().await,
            None => None,
        };
        let errors = self.publication_errors.read().await;
        let mut last_error = errors
            .get(&(intent.user_id, Some(device_id)))
            .or_else(|| errors.get(&(intent.user_id, None)))
            .cloned();
        drop(errors);
        if last_error.is_none()
            && let Some(session) = &session
        {
            last_error = session.reconciliation_error().await;
        }
        // 配置版本号按设备维度覆盖全部受管实例；此处额外比对本网络持久化期望配置与已发布记录，
        // 防止发布在写入新设备快照前失败时，旧的已应用版本号误将新意图标记为已生效。
        let expected = expected_config
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
        let published = sqlx::query_scalar::<_, String>(
            r#"
            SELECT network_config
            FROM user_running_network_configs
            WHERE user_id = ? AND device_id = ? AND network_instance_id = ? AND source = 'web'
            "#,
        )
        .bind(intent.user_id)
        .bind(device_id.to_string())
        .bind(intent.id.to_string())
        .fetch_optional(&self.db.inner())
        .await
        .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?
        .map(|json| serde_json::from_str::<serde_json::Value>(&json))
        .transpose()
        .map_err(|_| {
            CentralNetworkServiceError::Database("invalid published network configuration".into())
        })?;
        let published_matches = expected.is_some() && published == expected;
        let state = device_deployment_state(
            session.is_some(),
            published_matches,
            desired_revision.as_deref(),
            applied_revision.as_deref(),
            last_error.is_some(),
        );
        Ok(DeviceDeploymentStatus {
            device_id: member.device_id.clone(),
            state: state.into(),
            desired_revision,
            applied_revision,
            last_error,
        })
    }

    async fn network_deployment_status(
        &self,
        intent: &CentralNetworkIntent,
    ) -> Result<NetworkDeploymentStatus, CentralNetworkServiceError> {
        let expected_configs = compiled_configs_by_device(intent)?;
        // 缓冲前先物化全部 Future：在 Axum 处理器的 Future 中直接保留借用迭代器适配器会触发非法的高阶 FnOnce 约束。
        let pending = intent
            .members
            .iter()
            .map(|member| {
                self.device_deployment_status(
                    intent,
                    member,
                    expected_configs.get(&member.device_id),
                )
            })
            .collect::<Vec<_>>();
        let devices = futures::stream::iter(pending)
            .buffered(16)
            .try_collect::<Vec<_>>()
            .await?;
        let gateway = if matches!(intent.mode, NetworkMode::Gateway { .. }) {
            match &self.network_instances {
                Some(instances) => {
                    Some(instances.deployment_status(intent.user_id, intent.id).await)
                }
                None => Some(super::gateway::GatewayDeploymentStatus {
                    state: "failed".into(),
                    running: false,
                    peer_id: None,
                    peer_url: None,
                    peer_urls: Vec::new(),
                    last_error: Some("Gateway runtime is disabled".into()),
                }),
            }
        } else {
            None
        };
        let states = devices
            .iter()
            .map(|device| device.state.as_str())
            .chain(gateway.iter().map(|gateway| gateway.state.as_str()))
            .collect::<Vec<_>>();
        let state = if states.contains(&"failed") {
            "failed"
        } else if states.contains(&"pending") {
            "pending"
        } else if states.contains(&"waiting_offline") {
            "waiting_offline"
        } else if states.contains(&"unknown") {
            "unknown"
        } else {
            "applied"
        };
        Ok(NetworkDeploymentStatus {
            state: state.into(),
            devices,
            gateway,
        })
    }

    async fn credential_info(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        credential_id: &str,
    ) -> Result<NetworkCredentialInfo, CentralNetworkServiceError> {
        let intent = self.load(user_id, network_id).await?;
        let credential = intent
            .credentials
            .iter()
            .find(|credential| credential.id == credential_id)
            .ok_or_else(|| CentralNetworkServiceError::NotFound(credential_id.to_owned()))?;
        Ok(Self::credential_info_from_intent(&intent, credential))
    }

    fn credential_info_from_intent(
        intent: &CentralNetworkIntent,
        credential: &NetworkCredentialIntent,
    ) -> NetworkCredentialInfo {
        NetworkCredentialInfo {
            credential_id: credential.id.clone(),
            credential_secret: credential.secret.clone(),
            expiry_unix: credential.expiry_unix,
            reusable: credential.grant.reusable,
            online_peers: Vec::new(),
            acl_groups: credential.grant.acl_groups.clone(),
            allow_relay: credential.grant.allow_relay,
            allowed_proxy_cidrs: credential.grant.allowed_proxy_cidrs.clone(),
            device_id: intent
                .members
                .iter()
                .find(|member| member.credential_id.as_deref() == Some(&credential.id))
                .map(|member| member.device_id.clone()),
        }
    }

    async fn load(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<CentralNetworkIntent, CentralNetworkServiceError> {
        self.db
            .load_central_network_intent(user_id, network_id)
            .await?
            .ok_or_else(|| CentralNetworkServiceError::NotFound(network_id.to_string()))
    }

    async fn persist(
        &self,
        intent: CentralNetworkIntent,
    ) -> Result<(), CentralNetworkServiceError> {
        let user_id = intent.user_id;
        self.db.save_central_network_intent(intent).await?;
        self.publish_user(user_id).await;
        Ok(())
    }

    pub fn gateway_config(&self) -> Option<&crate::central_network::gateway::GatewayConfig> {
        self.network_instances
            .as_ref()
            .map(|instances| instances.config())
    }

    // 意图事务已提交；发布过程可重试，不得让已接受的业务变更表现得像已回滚。
    async fn publish_user(&self, user_id: UserIdInDb) {
        if let Err(error) = self.publish_user_configs(user_id).await {
            tracing::error!(user_id, %error, "central configs will be retried");
            self.publication_errors.write().await.insert(
                (user_id, None),
                "Saved intent could not be published; retry pending".into(),
            );
        }
    }

    async fn publish_user_configs(
        &self,
        user_id: UserIdInDb,
    ) -> Result<(), CentralNetworkServiceError> {
        use crate::db::entity::networks;
        let networks = networks::Entity::find()
            .filter(networks::Column::UserId.eq(user_id))
            .order_by_asc(networks::Column::Id)
            .all(self.db.orm_db())
            .await?;
        self.publication_errors
            .write()
            .await
            .remove(&(user_id, None));
        let mut configs_by_device =
            BTreeMap::<Uuid, Vec<crate::webhook::ManagedNetworkConfig>>::new();
        let devices = sqlx::query_scalar::<_, String>(
            r#"
            SELECT machine_id FROM devices WHERE user_id = ?
            UNION SELECT device_id FROM network_members WHERE user_id = ?
            UNION SELECT device_id FROM proxy_exits WHERE user_id = ?
            UNION SELECT device_id FROM proxy_clients WHERE user_id = ?
            UNION SELECT device_id FROM managed_config_revisions
                WHERE user_id = ? AND config_revision LIKE 'central:%'
            "#,
        )
        .bind(user_id)
        .bind(user_id)
        .bind(user_id)
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&self.db.inner())
        .await
        .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
        for device_id in devices {
            configs_by_device.insert(
                Uuid::parse_str(&device_id)
                    .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?,
                Vec::new(),
            );
        }
        // 下发全量配置前先构建完整快照，防止单次加载失败被误判为网络已删除而清空上次已发布配置。
        let mut intents = Vec::with_capacity(networks.len());
        for network in networks {
            let network_id = Uuid::parse_str(&network.id)
                .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
            let intent = self.load(user_id, network_id).await?;
            let compiled = super::compiler::compile(&intent)
                .map_err(|error| CentralNetworkServiceError::Invalid(error.to_string()))?;
            for member in compiled.members {
                let device_id = Uuid::parse_str(&member.device_id)
                    .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
                configs_by_device.entry(device_id).or_default().push(
                    crate::webhook::ManagedNetworkConfig {
                        instance_id: network_id.to_string(),
                        network_config: serde_json::to_value(member.network_config).map_err(
                            |error| CentralNetworkServiceError::Database(error.to_string()),
                        )?,
                    },
                );
            }
            intents.push(intent);
        }

        // Compile standalone tenant-level proxy plane (decoupled from all user mesh networks).
        let proxy_exits = self.db.list_proxy_exits(user_id).await?;
        let proxy_clients = self.db.list_proxy_clients(user_id).await?;
        if proxy_exits.iter().any(|e| e.enabled) || proxy_clients.iter().any(|c| c.enabled) {
            let plane = self
                .db
                .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
                .await?;
            let compiled_proxy = super::compiler::compile_standalone_proxy_plane(
                &plane,
                &proxy_exits,
                &proxy_clients,
            )
            .map_err(|error| CentralNetworkServiceError::Invalid(error.to_string()))?;
            for member in compiled_proxy.members {
                let device_id = Uuid::parse_str(&member.device_id)
                    .map_err(|error| CentralNetworkServiceError::Database(error.to_string()))?;
                configs_by_device.entry(device_id).or_default().push(
                    crate::webhook::ManagedNetworkConfig {
                        instance_id: plane.plane_instance_id.to_string(),
                        network_config: serde_json::to_value(member.network_config).map_err(
                            |error| CentralNetworkServiceError::Database(error.to_string()),
                        )?,
                    },
                );
            }
        }

        if let Some(instances) = &self.network_instances {
            let gateway_ids = intents
                .iter()
                .filter(|intent| matches!(intent.mode, NetworkMode::Gateway { .. }))
                .map(|intent| intent.id)
                .collect::<BTreeSet<_>>();
            for (owner_id, network_id) in instances.tracked_network_ids().await {
                if owner_id == user_id && !gateway_ids.contains(&network_id) {
                    instances.remove(owner_id, network_id).await;
                }
            }
            let mut gateway_failed = false;
            for intent in &intents {
                if gateway_ids.contains(&intent.id) {
                    instances.reconcile(intent).await;
                    gateway_failed |=
                        instances.deployment_status(user_id, intent.id).await.state == "failed";
                }
            }
            if gateway_failed {
                // 当网关无法接受新的组网身份或凭据集时，不切换客户端配置；保留既有设备快照并重试已保存意图。
                return Err(CentralNetworkServiceError::Conflict(
                    "Gateway update failed; device snapshot publication deferred".into(),
                ));
            }
        }
        for (device_id, configs) in configs_by_device {
            match self
                .db
                .publish_central_device_configs(user_id, device_id, configs)
                .await
            {
                Ok((revision, true)) => {
                    self.publication_errors
                        .write()
                        .await
                        .remove(&(user_id, Some(device_id)));
                    self.client_manager
                        .notify_published_config_revision(user_id, device_id, &revision)
                        .await
                }
                Ok((_, false)) => {
                    self.publication_errors
                        .write()
                        .await
                        .remove(&(user_id, Some(device_id)));
                }
                Err(error) => {
                    self.publication_errors.write().await.insert(
                        (user_id, Some(device_id)),
                        "Saved device configuration could not be published; retry pending".into(),
                    );
                    tracing::error!(user_id, %device_id, %error, "central device config will be retried")
                }
            }
        }
        Ok(())
    }

    /// Build the effective tenant-level `ProxyPolicyBundle` merging saved policy, standalone
    /// native `proxy_exits`, and cached external provider endpoints (requires ZERO mesh networks).
    pub async fn get_proxy_policy(
        &self,
        user_id: UserIdInDb,
    ) -> Result<ProxyPolicyView, CentralNetworkServiceError> {
        let mut plane = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let exits = self.db.list_proxy_exits(user_id).await?;
        let providers = self.db.list_proxy_providers(user_id).await?;

        merge_dynamic_endpoints(&exits, &providers, &mut plane.policy);
        let revision_sha256 = plane.policy.revision_sha256();
        Ok(ProxyPolicyView {
            policy: plane.policy,
            revision_sha256,
            proxy_compat_enabled: cfg!(feature = "proxy-compat"),
        })
    }

    pub async fn update_proxy_policy(
        &self,
        user_id: UserIdInDb,
        mut policy: ProxyPolicyBundle,
    ) -> Result<ProxyPolicyView, CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        let exits = self.db.list_proxy_exits(user_id).await?;
        let providers = self.db.list_proxy_providers(user_id).await?;
        merge_dynamic_endpoints(&exits, &providers, &mut policy);
        let revision_sha256 = self.db.save_proxy_plane_policy(user_id, &policy).await?;
        drop(_mutation);

        let _ = self.push_effective_proxy_policy(user_id).await;
        Ok(ProxyPolicyView {
            policy,
            revision_sha256,
            proxy_compat_enabled: cfg!(feature = "proxy-compat"),
        })
    }

    pub async fn list_proxy_exits(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<StandaloneProxyExitView>, CentralNetworkServiceError> {
        let exits = self.db.list_proxy_exits(user_id).await?;
        let devices = self.db.list_devices(user_id).await?;
        let dev_map: BTreeMap<String, _> = devices
            .into_iter()
            .map(|d| (d.machine_id.clone(), d))
            .collect();
        let online: BTreeSet<String> = self
            .client_manager
            .list_sessions_by_user_id(user_id)
            .await
            .into_iter()
            .map(|t| t.machine_id.to_string())
            .collect();

        Ok(exits
            .into_iter()
            .map(|e| {
                let dev = dev_map.get(&e.device_id);
                StandaloneProxyExitView {
                    online: online.contains(&e.device_id),
                    hostname: dev.map(|d| d.hostname.clone()).filter(|s| !s.is_empty()),
                    alias: dev.map(|d| d.alias.clone()).filter(|s| !s.is_empty()),
                    proxy_exit: ProxyExitView::from(&e.spec),
                    device_id: e.device_id,
                    name: e.name,
                    virtual_ipv4: e.virtual_ipv4,
                    enabled: e.enabled,
                }
            })
            .collect())
    }

    pub async fn upsert_proxy_exit(
        &self,
        user_id: UserIdInDb,
        req: UpsertProxyExitReq,
    ) -> Result<StandaloneProxyExitView, CentralNetworkServiceError> {
        let device_uuid = Uuid::parse_str(req.device_id.trim())
            .map_err(|_| CentralNetworkServiceError::Invalid("invalid device_id UUID".into()))?;
        let device_id = device_uuid.to_string();
        let devices = self.db.list_devices(user_id).await?;
        let dev = devices
            .into_iter()
            .find(|d| d.machine_id == device_id)
            .ok_or_else(|| CentralNetworkServiceError::NotFound(format!("device {device_id}")))?;

        let _mutation = self.mutation_lock.lock().await;
        let _ = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let existing = self.db.get_proxy_exit(user_id, &device_id).await?;
        let virtual_ipv4 = match &existing {
            Some(e) => e.virtual_ipv4.clone(),
            None => self.db.allocate_proxy_exit_ipv4(user_id).await?,
        };
        let mut spec = existing
            .as_ref()
            .map(|e| e.spec.clone())
            .unwrap_or_default();
        apply_proxy_exit_patch(&mut spec, req.proxy_exit);
        spec.ensure_generated_keys();

        let fallback_name = if !dev.alias.trim().is_empty() {
            dev.alias.clone()
        } else if !dev.hostname.trim().is_empty() {
            dev.hostname.clone()
        } else {
            format!("exit-{}", &device_id[..8])
        };
        let name = req
            .name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .or_else(|| existing.as_ref().map(|e| e.name.clone()))
            .unwrap_or(fallback_name);
        let enabled = req
            .enabled
            .or_else(|| existing.as_ref().map(|e| e.enabled))
            .unwrap_or(true);

        let record = ProxyExitRecord {
            device_id: device_id.clone(),
            name: name.clone(),
            region: spec.region.clone(),
            virtual_ipv4: virtual_ipv4.clone(),
            spec: spec.clone(),
            enabled,
        };
        self.db.upsert_proxy_exit(user_id, &record).await?;
        self.publish_user(user_id).await;
        drop(_mutation);

        let _ = self.push_effective_proxy_policy(user_id).await;
        let online = self
            .authorized_member_session(user_id, &device_uuid)
            .await
            .is_some();
        Ok(StandaloneProxyExitView {
            device_id,
            name,
            hostname: (!dev.hostname.is_empty()).then_some(dev.hostname),
            alias: (!dev.alias.is_empty()).then_some(dev.alias),
            virtual_ipv4,
            online,
            enabled,
            proxy_exit: ProxyExitView::from(&spec),
        })
    }

    pub async fn update_proxy_exit(
        &self,
        user_id: UserIdInDb,
        device_id: Uuid,
        req: UpdateProxyExitReq,
    ) -> Result<StandaloneProxyExitView, CentralNetworkServiceError> {
        let device_str = device_id.to_string();
        let existing = self
            .db
            .get_proxy_exit(user_id, &device_str)
            .await?
            .ok_or_else(|| {
                CentralNetworkServiceError::NotFound(format!("proxy_exit {device_str}"))
            })?;
        self.upsert_proxy_exit(
            user_id,
            UpsertProxyExitReq {
                device_id: device_str,
                name: req.name.or(Some(existing.name)),
                enabled: req.enabled.or(Some(existing.enabled)),
                proxy_exit: req.proxy_exit.unwrap_or_default(),
            },
        )
        .await
    }

    pub async fn delete_proxy_exit(
        &self,
        user_id: UserIdInDb,
        device_id: Uuid,
    ) -> Result<(), CentralNetworkServiceError> {
        let _mutation = self.mutation_lock.lock().await;
        if !self
            .db
            .delete_proxy_exit(user_id, &device_id.to_string())
            .await?
        {
            return Err(CentralNetworkServiceError::NotFound(device_id.to_string()));
        }
        self.publish_user(user_id).await;
        drop(_mutation);

        let _ = self.push_effective_proxy_policy(user_id).await;
        Ok(())
    }

    pub async fn list_proxy_clients(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<ProxyClientDeviceView>, CentralNetworkServiceError> {
        let devices = self.db.list_devices(user_id).await?;
        let exits: BTreeSet<String> = self
            .db
            .list_proxy_exits(user_id)
            .await?
            .into_iter()
            .map(|e| e.device_id)
            .collect();
        let clients: BTreeMap<String, _> = self
            .db
            .list_proxy_clients(user_id)
            .await?
            .into_iter()
            .map(|c| (c.device_id.clone(), c))
            .collect();
        let online: BTreeSet<String> = self
            .client_manager
            .list_sessions_by_user_id(user_id)
            .await
            .into_iter()
            .map(|t| t.machine_id.to_string())
            .collect();

        Ok(devices
            .into_iter()
            .map(|dev| {
                let is_exit = exits.contains(&dev.machine_id);
                let client = clients.get(&dev.machine_id);
                let label = if !dev.alias.trim().is_empty() {
                    dev.alias.clone()
                } else if !dev.hostname.trim().is_empty() {
                    dev.hostname.clone()
                } else {
                    dev.machine_id.clone()
                };
                ProxyClientDeviceView {
                    online: online.contains(&dev.machine_id),
                    is_proxy_exit: is_exit,
                    proxy_enabled: !is_exit && client.is_some_and(|c| c.enabled),
                    virtual_ipv4: client.map(|c| c.virtual_ipv4.clone()),
                    device_id: dev.machine_id,
                    label,
                    hostname: dev.hostname,
                    alias: dev.alias,
                    device_os: dev.device_os,
                }
            })
            .collect())
    }

    pub async fn set_proxy_client_enabled(
        &self,
        user_id: UserIdInDb,
        device_id: Uuid,
        enabled: bool,
    ) -> Result<ProxyClientDeviceView, CentralNetworkServiceError> {
        let device_str = device_id.to_string();
        let devices = self.db.list_devices(user_id).await?;
        if !devices.iter().any(|d| d.machine_id == device_str) {
            return Err(CentralNetworkServiceError::NotFound(format!(
                "device {device_str}"
            )));
        }
        if enabled
            && self
                .db
                .get_proxy_exit(user_id, &device_str)
                .await?
                .is_some()
        {
            return Err(CentralNetworkServiceError::Conflict(
                "device is currently configured as a proxy exit; remove exit role first".into(),
            ));
        }

        let _mutation = self.mutation_lock.lock().await;
        let _ = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let _ = self
            .db
            .set_proxy_client_enabled(user_id, &device_str, enabled)
            .await?;
        self.publish_user(user_id).await;
        drop(_mutation);

        let _ = self.push_effective_proxy_policy(user_id).await;
        self.list_proxy_clients(user_id)
            .await?
            .into_iter()
            .find(|c| c.device_id == device_str)
            .ok_or_else(|| CentralNetworkServiceError::NotFound(device_str))
    }

    pub async fn push_effective_proxy_policy(
        &self,
        user_id: UserIdInDb,
    ) -> Result<usize, CentralNetworkServiceError> {
        let plane = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let view = self.get_proxy_policy(user_id).await?;
        let clients = self.db.list_proxy_clients(user_id).await?;
        let full_payload = serde_json::to_vec(&view.policy)
            .map_err(|e| CentralNetworkServiceError::Invalid(e.to_string()))?;
        let mut native_only_bundle = view.policy.clone();
        native_only_bundle
            .endpoints
            .retain(|ep| ep.kind != vela_routing::OutboundKind::External);
        let native_only_rev = native_only_bundle.revision_sha256();
        let native_only_payload = serde_json::to_vec(&native_only_bundle)
            .map_err(|e| CentralNetworkServiceError::Invalid(e.to_string()))?;

        let mut pushed = 0usize;
        for client_rec in clients.into_iter().filter(|c| c.enabled) {
            let Ok(device_id) = Uuid::parse_str(&client_rec.device_id) else {
                continue;
            };
            let Some(session) = self.authorized_member_session(user_id, &device_id).await else {
                continue;
            };
            if !session.supports_proxy_policy_sync().await {
                continue;
            }
            let supports_compat = session.supports_proxy_compat().await;
            let (rev, payload) = if supports_compat {
                (&view.revision_sha256, &full_payload)
            } else {
                (&native_only_rev, &native_only_payload)
            };
            let client = session.scoped_proxy_policy_client();
            let req = vela::proto::api::manage::SyncProxyPolicyRequest {
                inst_id: Some(plane.plane_instance_id.into()),
                policy_revision_sha256: rev.clone(),
                policy_bundle_json: payload.clone(),
                rule_sets: Vec::new(),
                check_only: false,
            };
            let ctrl = BaseController {
                timeout_ms: 8_000,
                ..Default::default()
            };
            if client.sync_proxy_policy(ctrl, req).await.is_ok() {
                pushed += 1;
            }
        }
        Ok(pushed)
    }

    pub async fn query_proxy_runtime(
        &self,
        user_id: UserIdInDb,
        device_id: Option<Uuid>,
    ) -> Result<ProxyRuntimeView, CentralNetworkServiceError> {
        let plane = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let view = self.get_proxy_policy(user_id).await?;
        let clients = self.db.list_proxy_clients(user_id).await?;

        let candidate_devices: Vec<Uuid> = if let Some(dev) = device_id {
            vec![dev]
        } else {
            clients
                .into_iter()
                .filter(|c| c.enabled)
                .filter_map(|c| Uuid::parse_str(&c.device_id).ok())
                .collect()
        };
        for dev in candidate_devices {
            if let Some(session) = self.authorized_member_session(user_id, &dev).await {
                if !session.supports_proxy_policy_sync().await {
                    continue;
                }
                let client = session.scoped_proxy_policy_client();
                let req = vela::proto::api::manage::QueryProxyRuntimeRequest {
                    inst_id: Some(plane.plane_instance_id.into()),
                    include_connections: true,
                };
                let ctrl = BaseController {
                    timeout_ms: 5_000,
                    ..Default::default()
                };
                if let Ok(resp) = client.query_proxy_runtime(ctrl, req).await {
                    return Ok(ProxyRuntimeView {
                        enabled: resp.enabled,
                        mode: resp.mode,
                        revision_sha256: resp.active_revision_sha256,
                        proxy_compat_supported: resp.proxy_compat_supported,
                        groups: resp
                            .groups
                            .into_iter()
                            .map(|g| ProxyGroupRuntimeDto {
                                name: g.name,
                                kind: g.kind,
                                active_target: g.active_target,
                                manual_selection: g.manual_selection,
                                candidates: g.candidates,
                            })
                            .collect(),
                        endpoints: resp
                            .endpoints
                            .into_iter()
                            .map(|e| ProxyEndpointRuntimeDto {
                                id: e.id,
                                name: e.name,
                                kind: e.kind,
                                region: e.region,
                                tags: e.tags,
                                alive: e.alive,
                                rtt_ms: e.rtt_ms,
                                tx_bytes: e.tx_bytes,
                                rx_bytes: e.rx_bytes,
                            })
                            .collect(),
                        connections: resp
                            .connections
                            .into_iter()
                            .map(|c| ProxyConnectionSummaryDto {
                                id: c.id,
                                protocol: c.protocol,
                                src_addr: c.src_addr,
                                dst_host: c.dst_host,
                                dst_ip: c.dst_ip,
                                dst_port: c.dst_port,
                                matched_rule: c.matched_rule,
                                outbound_id: c.outbound_id,
                                outbound_kind: c.outbound_kind,
                                tx_bytes: c.tx_bytes,
                                rx_bytes: c.rx_bytes,
                                started_unix_ms: c.started_unix_ms,
                            })
                            .collect(),
                    });
                }
            }
        }

        // Offline fallback: evaluate locally via PolicyRouter so UI always renders accurate structure.
        let router = vela_routing::PolicyRouter::new();
        router.apply_bundle(view.policy.clone(), &std::collections::HashMap::new());
        let snap = router.runtime_snapshot(false);
        Ok(ProxyRuntimeView {
            enabled: snap.enabled,
            mode: snap.mode.as_str().to_owned(),
            revision_sha256: snap.revision_sha256,
            proxy_compat_supported: cfg!(feature = "proxy-compat"),
            groups: snap
                .groups
                .into_iter()
                .map(|g| ProxyGroupRuntimeDto {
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
                .map(|e| ProxyEndpointRuntimeDto {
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
            connections: Vec::new(),
        })
    }

    pub async fn select_proxy_group_target(
        &self,
        user_id: UserIdInDb,
        group_name: &str,
        request: SelectProxyGroupReq,
    ) -> Result<String, CentralNetworkServiceError> {
        let plane = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let clients = self.db.list_proxy_clients(user_id).await?;
        let targets: Vec<Uuid> = if let Some(dev) = request.device_id {
            vec![dev]
        } else {
            clients
                .into_iter()
                .filter(|c| c.enabled)
                .filter_map(|c| Uuid::parse_str(&c.device_id).ok())
                .collect()
        };
        for dev in targets {
            if let Some(session) = self.authorized_member_session(user_id, &dev).await {
                if !session.supports_proxy_policy_sync().await {
                    continue;
                }
                let client = session.scoped_proxy_policy_client();
                let req = vela::proto::api::manage::SelectProxyGroupTargetRequest {
                    inst_id: Some(plane.plane_instance_id.into()),
                    group_name: group_name.to_owned(),
                    target_id: request.target_id.clone(),
                    mode_override: request.mode_override.clone(),
                };
                let ctrl = BaseController {
                    timeout_ms: 5_000,
                    ..Default::default()
                };
                let _ = client.select_proxy_group_target(ctrl, req).await;
            }
        }
        let mut view = self.get_proxy_policy(user_id).await?;
        if let Some(group) = view.policy.groups.iter_mut().find(|g| g.name == group_name) {
            group.default_target = Some(request.target_id.clone());
        }
        if let Some(mode_str) = &request.mode_override {
            if let Some(mode) = vela_routing::RoutingMode::parse(mode_str) {
                view.policy.mode = mode;
            }
        }
        let _ = self.db.save_proxy_plane_policy(user_id, &view.policy).await;
        Ok(request.target_id)
    }

    pub async fn trigger_proxy_probe(
        &self,
        user_id: UserIdInDb,
        request: TriggerProxyProbeReq,
    ) -> Result<Vec<ProxyEndpointRuntimeDto>, CentralNetworkServiceError> {
        let plane = self
            .db
            .load_or_init_proxy_plane(user_id, default_network_proxy_policy)
            .await?;
        let clients = self.db.list_proxy_clients(user_id).await?;
        let targets: Vec<Uuid> = if let Some(dev) = request.device_id {
            vec![dev]
        } else {
            clients
                .into_iter()
                .filter(|c| c.enabled)
                .filter_map(|c| Uuid::parse_str(&c.device_id).ok())
                .collect()
        };
        for dev in targets {
            if let Some(session) = self.authorized_member_session(user_id, &dev).await {
                if !session.supports_proxy_policy_sync().await {
                    continue;
                }
                let client = session.scoped_proxy_policy_client();
                let req = vela::proto::api::manage::TriggerProxyProbeRequest {
                    inst_id: Some(plane.plane_instance_id.into()),
                    group_name: request.group_name.clone(),
                    endpoint_id: request.endpoint_id.clone(),
                };
                let ctrl = BaseController {
                    timeout_ms: 10_000,
                    ..Default::default()
                };
                if let Ok(resp) = client.trigger_proxy_probe(ctrl, req).await {
                    return Ok(resp
                        .endpoints
                        .into_iter()
                        .map(|e| ProxyEndpointRuntimeDto {
                            id: e.id,
                            name: e.name,
                            kind: e.kind,
                            region: e.region,
                            tags: e.tags,
                            alive: e.alive,
                            rtt_ms: e.rtt_ms,
                            tx_bytes: e.tx_bytes,
                            rx_bytes: e.rx_bytes,
                        })
                        .collect());
                }
            }
        }
        Ok(Vec::new())
    }

    pub async fn list_external_providers(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<ExternalProxyProviderRecord>, CentralNetworkServiceError> {
        Ok(self.db.list_proxy_providers(user_id).await?)
    }

    pub async fn upsert_external_provider(
        &self,
        user_id: UserIdInDb,
        mut provider: ExternalProxyProviderRecord,
    ) -> Result<ExternalProxyProviderRecord, CentralNetworkServiceError> {
        if provider.id.trim().is_empty() {
            provider.id = format!("prov-{}", Uuid::new_v4());
        }
        if provider.name.trim().is_empty() || provider.url.trim().is_empty() {
            return Err(CentralNetworkServiceError::Invalid(
                "provider name and url must not be empty".into(),
            ));
        }
        self.db.upsert_proxy_provider(user_id, &provider).await?;
        let _ = self.push_effective_proxy_policy(user_id).await;
        Ok(provider)
    }

    pub async fn delete_external_provider(
        &self,
        user_id: UserIdInDb,
        provider_id: &str,
    ) -> Result<(), CentralNetworkServiceError> {
        if !self.db.delete_proxy_provider(user_id, provider_id).await? {
            return Err(CentralNetworkServiceError::NotFound(provider_id.to_owned()));
        }
        let _ = self.push_effective_proxy_policy(user_id).await;
        Ok(())
    }

    pub async fn sync_external_provider(
        &self,
        user_id: UserIdInDb,
        provider_id: &str,
    ) -> Result<ExternalProxyProviderRecord, CentralNetworkServiceError> {
        let providers = self.db.list_proxy_providers(user_id).await?;
        #[cfg(not(feature = "proxy-compat"))]
        {
            let _ = providers
                .into_iter()
                .find(|p| p.id == provider_id)
                .ok_or_else(|| CentralNetworkServiceError::NotFound(provider_id.to_owned()))?;
            return Err(CentralNetworkServiceError::Invalid(
                "proxy-compat feature is disabled on this server".into(),
            ));
        }

        #[cfg(feature = "proxy-compat")]
        {
            let mut provider = providers
                .into_iter()
                .find(|p| p.id == provider_id)
                .ok_or_else(|| CentralNetworkServiceError::NotFound(provider_id.to_owned()))?;
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .map_err(|e| CentralNetworkServiceError::Invalid(e.to_string()))?;
            let fetch_result = async {
                let resp = client.get(&provider.url).send().await?;
                if !resp.status().is_success() {
                    anyhow::bail!("HTTP status {}", resp.status());
                }
                let body = resp.text().await?;
                let parsed = vela_proxy_compat::parse_subscription(
                    &body,
                    &vela_proxy_compat::SubscriptionParseOptions {
                        format_hint: Some(provider.format.clone()),
                        include_regex: provider.include_regex.clone(),
                        exclude_regex: provider.exclude_regex.clone(),
                        provider_tag: Some(provider.name.clone()),
                    },
                )?;
                Ok::<_, anyhow::Error>(parsed)
            }
            .await;

            match fetch_result {
                Ok(parsed) => {
                    provider.format = parsed.detected_format;
                    provider.content_sha256 = Some(parsed.content_sha256);
                    provider.cached_endpoints = parsed.endpoints;
                    provider.last_sync_unix = Some(chrono::Utc::now().timestamp());
                    provider.last_error = None;
                }
                Err(err) => {
                    provider.last_error = Some(err.to_string());
                }
            }
            self.db.upsert_proxy_provider(user_id, &provider).await?;
            let _ = self.push_effective_proxy_policy(user_id).await;
            Ok(provider)
        }
    }
}

fn apply_proxy_exit_patch(spec: &mut ProxyExitSpec, patch: ProxyExitUpdateReq) {
    if let Some(region) = patch.region {
        spec.region = region.trim().to_ascii_uppercase();
    }
    if let Some(endpoints) = patch.public_endpoints {
        spec.public_endpoints = endpoints
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(isolation) = patch.isolation {
        spec.isolation = isolation;
    }
    if let Some(sni) = patch.reality_sni {
        if !sni.trim().is_empty() {
            spec.reality_sni = sni.trim().to_owned();
        }
    }
    if let Some(port) = patch.reality_listen_port {
        if port > 0 {
            spec.reality_listen_port = port;
        }
    }
    if let Some(lanes) = patch.parallel_lanes {
        spec.parallel_lanes = lanes.clamp(1, 8);
    }
    if let Some(cleartext) = patch.disable_inner_encryption_on_tls {
        spec.disable_inner_encryption_on_tls = cleartext;
    }
    if patch.rotate_reality_keys {
        spec.reality_private_key.clear();
        spec.reality_public_key.clear();
        spec.reality_short_id.clear();
    }
}

fn default_network_proxy_policy() -> ProxyPolicyBundle {
    use vela_routing::{PolicyGroupFilter, PolicyGroupKind, PolicyGroupSpec, RoutingMode};
    ProxyPolicyBundle {
        enabled: false,
        mode: RoutingMode::SmartRule,
        default_group: "PROXY".to_owned(),
        groups: vec![PolicyGroupSpec {
            name: "PROXY".to_owned(),
            kind: PolicyGroupKind::Fallback,
            candidates: Vec::new(),
            filter: Some(PolicyGroupFilter {
                kinds: vec![
                    vela_routing::OutboundKind::VelaNative,
                    vela_routing::OutboundKind::External,
                ],
                ..Default::default()
            }),
            default_target: None,
            probe_url: vela_routing::default_probe_url(),
            probe_interval_secs: vela_routing::default_probe_interval_secs(),
            latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
            tolerance_ms: 0,
            region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
        }],
        ..Default::default()
    }
}

fn merge_dynamic_endpoints(
    exits: &[ProxyExitRecord],
    providers: &[ExternalProxyProviderRecord],
    bundle: &mut ProxyPolicyBundle,
) {
    bundle.endpoints.retain(|ep| {
        ep.kind == vela_routing::OutboundKind::External
            && !ep.id.starts_with("native:")
            && !ep.id.starts_with("provider:")
    });

    for exit in exits {
        let peer_ip = exit.virtual_ipv4.parse::<std::net::IpAddr>().ok();
        let mut tags = vec!["vela-native".to_owned()];
        if !exit.region.is_empty() {
            tags.push(exit.region.to_ascii_lowercase());
        }
        let native_l3 = if !exit.spec.public_endpoints.is_empty()
            && !exit.spec.reality_public_key.is_empty()
            && !exit.spec.reality_short_id.is_empty()
        {
            Some(vela_routing::NativeL3OutboundConfig {
                public_endpoints: exit.spec.public_endpoints.clone(),
                reality_public_key: exit.spec.reality_public_key.clone(),
                reality_short_id: exit.spec.reality_short_id.clone(),
                reality_sni: if exit.spec.reality_sni.is_empty() {
                    "www.microsoft.com".to_owned()
                } else {
                    exit.spec.reality_sni.clone()
                },
                reality_listen_port: if exit.spec.reality_listen_port == 0 {
                    443
                } else {
                    exit.spec.reality_listen_port
                },
                parallel_lanes: exit.spec.parallel_lanes.clamp(1, 8),
                fingerprint: Some("chrome".to_owned()),
            })
        } else {
            None
        };
        bundle.endpoints.push(vela_routing::OutboundEndpointSpec {
            id: format!("native:{}", exit.device_id),
            name: exit.name.clone(),
            kind: vela_routing::OutboundKind::VelaNative,
            region: exit.region.clone(),
            tags,
            native_peer_ip: peer_ip,
            native_member_id: Some(exit.device_id.clone()),
            native_l3,
            external: None,
            weight: 1,
            enabled: exit.enabled,
        });
    }

    for prov in providers {
        if !prov.enabled {
            continue;
        }
        for ep in &prov.cached_endpoints {
            let mut ep = ep.clone();
            if !ep.id.starts_with("provider:") {
                ep.id = format!("provider:{}:{}", prov.id, ep.id);
            }
            bundle.endpoints.push(ep);
        }
    }
}

fn compiled_configs_by_device(
    intent: &CentralNetworkIntent,
) -> Result<BTreeMap<String, NetworkConfig>, CentralNetworkServiceError> {
    Ok(super::compiler::compile(intent)
        .map_err(|error| CentralNetworkServiceError::Invalid(error.to_string()))?
        .members
        .into_iter()
        .map(|member| (member.device_id, member.network_config))
        .collect())
}

fn device_deployment_state(
    online: bool,
    published_matches: bool,
    desired_revision: Option<&str>,
    applied_revision: Option<&str>,
    failed: bool,
) -> &'static str {
    if failed {
        "failed"
    } else if !online {
        "waiting_offline"
    } else if !published_matches {
        "pending"
    } else if desired_revision.is_none() {
        "unknown"
    } else if desired_revision == applied_revision {
        "applied"
    } else {
        "pending"
    }
}

fn member_position(
    intent: &CentralNetworkIntent,
    device_id: Uuid,
) -> Result<usize, CentralNetworkServiceError> {
    intent
        .members
        .iter()
        .position(|member| member.device_id == device_id.to_string())
        .ok_or_else(|| CentralNetworkServiceError::NotFound(device_id.to_string()))
}

fn credential_peers(
    temporary_peers: &[TemporaryPeerInfo],
    credential_id: &str,
) -> Vec<TemporaryPeerInfo> {
    temporary_peers
        .iter()
        .filter(|peer| peer.credential_id.as_deref() == Some(credential_id))
        .cloned()
        .collect()
}

fn sync_member_credential_proxy_cidrs(
    intent: &mut CentralNetworkIntent,
    member_position: usize,
) -> Result<(), CentralNetworkServiceError> {
    let member = &intent.members[member_position];
    let Some(credential_id) = member.credential_id.clone() else {
        return Ok(());
    };
    let proxy_cidrs = member
        .config_override
        .as_ref()
        .map(|config| config.proxy_cidrs.clone())
        .unwrap_or_default();
    let config = TomlConfigLoader::default();
    for cidr in &proxy_cidrs {
        vela_core::config::api_input::add_proxy_network_to_config(cidr, &config)
            .map_err(|error| CentralNetworkServiceError::Invalid(error.to_string()))?;
    }
    let credential = intent
        .credentials
        .iter_mut()
        .find(|credential| credential.id == credential_id)
        .ok_or_else(|| {
            CentralNetworkServiceError::Database(format!(
                "member credential not found: {credential_id}"
            ))
        })?;
    credential.grant.allowed_proxy_cidrs = config
        .get_proxy_cidrs()
        .into_iter()
        .map(|proxy| proxy.mapped_cidr.unwrap_or(proxy.cidr).to_string())
        .collect();
    Ok(())
}

fn mode_from_settings(
    settings: &NetworkSettings,
    gateway_config: Option<&crate::central_network::gateway::GatewayConfig>,
) -> Result<NetworkMode, CentralNetworkServiceError> {
    match settings.networking_method.as_str() {
        "PublicServer" | "public_server" => settings
            .public_server_url
            .clone()
            .map(|url| NetworkMode::PublicServer { url })
            .ok_or_else(|| CentralNetworkServiceError::Invalid("missing public server URL".into())),
        "Manual" | "manual" => Ok(NetworkMode::Manual {
            peer_urls: settings.peer_urls.clone(),
        }),
        "Standalone" | "standalone" => Ok(NetworkMode::Standalone),
        "Gateway" | "gateway" => {
            let config = gateway_config.ok_or_else(|| {
                CentralNetworkServiceError::Invalid("Gateway runtime is disabled".into())
            })?;
            // 校验并去重网络自定义的网关监听地址（允许复用服务端共享监听或绑定独立端口）。
            let mut normalized_listeners = Vec::with_capacity(settings.gateway_listeners.len());
            for raw in &settings.gateway_listeners {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let canonical =
                    crate::central_network::compiler::parse_gateway_listener_url(trimmed)
                        .map_err(CentralNetworkServiceError::Invalid)?
                        .to_string();
                if !normalized_listeners.contains(&canonical) {
                    normalized_listeners.push(canonical);
                }
            }
            config
                .resolve_dedicated_listeners(&normalized_listeners)
                .map_err(CentralNetworkServiceError::Invalid)?;

            // 允许按网络自由配置对外连接端点；未填写时回退为服务端默认配置的网关端点。
            let mut normalized_peers = Vec::with_capacity(settings.peer_urls.len());
            for raw in &settings.peer_urls {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if !normalized_peers.iter().any(|existing| existing == trimmed) {
                    normalized_peers.push(trimmed.to_owned());
                }
            }
            if normalized_peers.is_empty() {
                normalized_peers = config.all_peer_urls();
            }
            Ok(NetworkMode::Gateway {
                peer_urls: normalized_peers,
                listeners: normalized_listeners,
            })
        }
        method => Err(CentralNetworkServiceError::Invalid(format!(
            "unknown networking method: {method}"
        ))),
    }
}

fn mode_view(mode: &NetworkMode) -> (String, Option<String>, Vec<String>, Vec<String>) {
    match mode {
        NetworkMode::PublicServer { url } => (
            "PublicServer".into(),
            Some(url.clone()),
            Vec::new(),
            Vec::new(),
        ),
        NetworkMode::Manual { peer_urls } => ("Manual".into(), None, peer_urls.clone(), Vec::new()),
        NetworkMode::Standalone => ("Standalone".into(), None, Vec::new(), Vec::new()),
        NetworkMode::Gateway {
            peer_urls,
            listeners,
        } => ("Gateway".into(), None, peer_urls.clone(), listeners.clone()),
    }
}

fn generated_network_name(display_name: &str) -> String {
    let mut slug = display_name
        .trim()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug = slug.trim_matches('-');
    let base = if slug.is_empty() { "net" } else { slug };
    let suffix = OsRng.next_u32();
    format!("{}-{suffix:08x}", base.chars().take(24).collect::<String>())
}

fn random_secret() -> String {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    base64::engine::general_purpose::STANDARD.encode(secret)
}

fn member_runtime_fields(
    response: &CollectNetworkInfoResponse,
    network_id: Uuid,
) -> Option<(bool, Option<String>, Option<String>)> {
    let info = response.info.as_ref()?.map.get(&network_id.to_string())?;
    let virtual_ipv4 = info
        .my_node_info
        .as_ref()
        .and_then(|node| node.virtual_ipv4.as_ref())
        .map(ToString::to_string);
    let error_msg = info.error_msg.clone().filter(|error| !error.is_empty());
    Some((info.running, virtual_ipv4, error_msg))
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use uuid::Uuid;
    use vela::proto::{
        api::manage::{MyNodeInfo, NetworkInstanceRunningInfo, NetworkInstanceRunningInfoMap},
        common::Ipv4Inet,
    };

    use super::*;
    use crate::{FeatureFlags, client_manager::HeartbeatPolicy, db::DeviceHeartbeatRecord};

    #[test]
    fn member_runtime_fields_use_exact_uuid_and_normalize_values() {
        let network_id = Uuid::new_v4();
        let other_network_id = Uuid::new_v4();
        let mut map = std::collections::BTreeMap::from([
            (
                other_network_id.to_string(),
                NetworkInstanceRunningInfo {
                    running: false,
                    error_msg: Some("other instance error".to_owned()),
                    ..Default::default()
                },
            ),
            (
                network_id.to_string(),
                NetworkInstanceRunningInfo {
                    my_node_info: Some(MyNodeInfo {
                        virtual_ipv4: Some(Ipv4Inet {
                            address: Some(std::net::Ipv4Addr::new(10, 88, 0, 9).into()),
                            network_length: 24,
                        }),
                        ..Default::default()
                    }),
                    running: true,
                    error_msg: Some(String::new()),
                    ..Default::default()
                },
            ),
        ]);
        let mut response = CollectNetworkInfoResponse {
            info: Some(NetworkInstanceRunningInfoMap { map: map.clone() }),
        };

        assert_eq!(
            member_runtime_fields(&response, network_id),
            Some((true, Some("10.88.0.9/24".to_owned()), None))
        );
        assert_eq!(member_runtime_fields(&response, Uuid::new_v4()), None);

        map.get_mut(&network_id.to_string()).unwrap().error_msg = Some("runtime failed".to_owned());
        response.info = Some(NetworkInstanceRunningInfoMap { map });
        assert_eq!(
            member_runtime_fields(&response, network_id),
            Some((
                true,
                Some("10.88.0.9/24".to_owned()),
                Some("runtime failed".to_owned())
            ))
        );
    }

    #[test]
    fn deployment_requires_matching_saved_published_and_applied_versions() {
        assert_eq!(
            device_deployment_state(true, true, Some("new"), Some("new"), false),
            "applied"
        );
        assert_eq!(
            device_deployment_state(true, false, Some("old"), Some("old"), false),
            "pending"
        );
        assert_eq!(
            device_deployment_state(true, true, Some("new"), Some("old"), false),
            "pending"
        );
        assert_eq!(
            device_deployment_state(false, true, Some("new"), None, false),
            "waiting_offline"
        );
        assert_eq!(
            device_deployment_state(true, true, None, None, false),
            "unknown"
        );
        assert_eq!(
            device_deployment_state(true, true, Some("new"), Some("new"), true),
            "failed"
        );
    }

    #[tokio::test]
    async fn credential_grants_update_rotate_and_remain_tenant_owned() {
        let (service, user_a, user_b) = service().await;
        let mut settings = standalone_settings();
        settings.secure_mode = true;
        let network = service
            .create_network(user_a, settings, None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        let generated = service
            .generate_credential(
                user_a,
                network_id,
                GenerateCredentialReq {
                    ttl_seconds: 60,
                    credential_id: Some("mobile".into()),
                    reusable: true,
                    acl_groups: vec!["users".into()],
                    allow_relay: false,
                    allowed_proxy_cidrs: vec!["10.0.0.0/8".into()],
                    device_id: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(generated.acl_groups, vec!["users"]);
        assert_eq!(generated.allowed_proxy_cidrs, vec!["10.0.0.0/8"]);
        let updated = service
            .update_credential(
                user_a,
                network_id,
                "mobile",
                UpdateCredentialReq {
                    ttl_seconds: Some(3600),
                    acl_groups: Some(vec!["ops".into()]),
                    allow_relay: Some(true),
                    rotate_secret: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_ne!(updated.credential_secret, generated.credential_secret);
        assert!(updated.expiry_unix > generated.expiry_unix);
        assert_eq!(updated.acl_groups, vec!["ops"]);
        assert!(updated.allow_relay);
        assert!(matches!(
            service
                .update_credential(user_b, network_id, "mobile", UpdateCredentialReq::default())
                .await,
            Err(CentralNetworkServiceError::NotFound(_))
        ));
        assert!(
            service
                .update_credential(
                    user_a,
                    network_id,
                    "mobile",
                    UpdateCredentialReq {
                        allowed_proxy_cidrs: Some(vec!["invalid".into()]),
                        ..Default::default()
                    }
                )
                .await
                .is_err()
        );
        assert_eq!(
            service
                .credential_info(user_a, network_id, "mobile")
                .await
                .unwrap()
                .credential_secret,
            updated.credential_secret
        );
    }

    #[tokio::test]
    async fn member_uplink_policy_persists_compiles_and_resets_without_losing_other_settings() {
        use vela_core::config::{api_input::NetworkConfigExt, toml::ConfigLoader};

        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let manual = vela::proto::api::manage::UplinkConfig {
            mode: "manual".into(),
            interfaces: vec!["Ethernet 2".into(), "eth1".into()],
        };
        let override_config = NetworkConfig {
            uplink: Some(manual.clone()),
            prefer_ipv6: Some(true),
            no_tun: Some(true),
            ..Default::default()
        };
        service
            .set_member_config(user_id, network_id, device_id, override_config)
            .await
            .unwrap();
        let stored = service
            .get_member_config(user_id, network_id, device_id)
            .await
            .unwrap();
        assert_eq!(stored.uplink.as_ref(), Some(&manual));
        let intent = service.load(user_id, network_id).await.unwrap();
        let effective = super::super::compiler::compile(&intent)
            .unwrap()
            .members
            .remove(0)
            .network_config;
        assert_eq!(effective.uplink.as_ref(), Some(&manual));
        let toml = effective.gen_config().unwrap();
        assert_eq!(toml.get_uplink().interfaces, ["Ethernet 2", "eth1"]);
        assert!(toml.get_flags().prefer_ipv6);

        let mut auto = stored.clone();
        auto.uplink = Some(vela::proto::api::manage::UplinkConfig {
            mode: "auto".into(),
            interfaces: vec![],
        });
        service
            .set_member_config(user_id, network_id, device_id, auto.clone())
            .await
            .unwrap();
        let restored = service
            .get_member_config(user_id, network_id, device_id)
            .await
            .unwrap();
        assert_eq!(restored.uplink, auto.uplink);
        assert_eq!(restored.prefer_ipv6, Some(true));
        assert_eq!(restored.no_tun, Some(true));

        let before = service.load(user_id, network_id).await.unwrap();
        auto.uplink = Some(vela::proto::api::manage::UplinkConfig {
            mode: "manual".into(),
            interfaces: vec![],
        });
        assert!(
            service
                .set_member_config(user_id, network_id, device_id, auto)
                .await
                .is_err()
        );
        assert_eq!(service.load(user_id, network_id).await.unwrap(), before);

        service
            .clear_member_config(user_id, network_id, device_id)
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        let effective = super::super::compiler::compile(&intent)
            .unwrap()
            .members
            .remove(0)
            .network_config;
        assert_eq!(
            effective.gen_config().unwrap().get_uplink(),
            Default::default()
        );
    }

    #[tokio::test]
    async fn global_prefer_ipv6_persists_compiles_and_survives_legacy_updates() {
        use vela_core::management::remote_client::Storage as _;

        let (service, user_id, _) = service().await;
        let mut legacy_settings_json = serde_json::to_value(standalone_settings()).unwrap();
        legacy_settings_json
            .as_object_mut()
            .unwrap()
            .remove("prefer_ipv6");
        let legacy_settings: NetworkSettings =
            serde_json::from_value(legacy_settings_json).unwrap();
        assert!(legacy_settings.prefer_ipv6.is_none());
        let created = service
            .create_network(user_id, legacy_settings.clone(), None)
            .await
            .unwrap();
        assert!(!created.prefer_ipv6);
        let network_id = Uuid::parse_str(&created.network_id).unwrap();
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let mut enabled_settings = legacy_settings.clone();
        enabled_settings.prefer_ipv6 = Some(true);
        let updated = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: enabled_settings,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert!(updated.prefer_ipv6);
        let loaded = service.load(user_id, network_id).await.unwrap();
        assert!(loaded.prefer_ipv6);
        let compiled = super::super::compiler::compile(&loaded).unwrap();
        assert_eq!(compiled.members[0].network_config.prefer_ipv6, Some(true));
        assert_eq!(
            service
                .get_member_config(user_id, network_id, device_id)
                .await
                .unwrap()
                .prefer_ipv6,
            None
        );
        let saved = service
            .db
            .get_network_config((user_id, device_id), &network_id.to_string())
            .await
            .unwrap()
            .unwrap();
        let saved_config: NetworkConfig = serde_json::from_str(&saved.network_config).unwrap();
        assert_eq!(saved_config.prefer_ipv6, Some(true));

        // Editing another option must retain inheritance rather than pinning
        // the member to the currently effective network value.
        for preference in [None, Some(false), None] {
            service
                .set_member_config(
                    user_id,
                    network_id,
                    device_id,
                    NetworkConfig {
                        mtu: Some(1300),
                        prefer_ipv6: preference,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let raw = service
                .get_member_config(user_id, network_id, device_id)
                .await
                .unwrap();
            assert_eq!(raw.prefer_ipv6, preference);
            assert_eq!(raw.mtu, Some(1300));
            let intent = service.load(user_id, network_id).await.unwrap();
            let compiled = super::super::compiler::compile(&intent).unwrap();
            assert_eq!(
                compiled.members[0].network_config.prefer_ipv6,
                Some(preference.unwrap_or(true))
            );
        }

        service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: legacy_settings.clone(),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert!(service.load(user_id, network_id).await.unwrap().prefer_ipv6);
        let mut disabled_settings = legacy_settings;
        disabled_settings.prefer_ipv6 = Some(false);
        let disabled = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: disabled_settings,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert!(!disabled.prefer_ipv6);
        let loaded = service.load(user_id, network_id).await.unwrap();
        assert!(!loaded.prefer_ipv6);
        assert_eq!(
            super::super::compiler::compile(&loaded).unwrap().members[0]
                .network_config
                .prefer_ipv6,
            Some(false)
        );
    }

    #[tokio::test]
    async fn removing_one_network_member_preserves_management_access_and_other_network() {
        use vela_core::management::remote_client::Storage as _;

        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        let heartbeat = || DeviceHeartbeatRecord {
            user_id,
            machine_id: device_id,
            hostname: "managed-mobile".to_owned(),
            easytier_version: "test".to_owned(),
            device_os: "{}".to_owned(),
            client_url: "udp://127.0.0.1:22020".to_owned(),
        };
        let issued = service
            .db
            .create_device_access_token(user_id, "managed-mobile", Some(device_id), None)
            .await
            .unwrap();
        let identity = service
            .db
            .authenticate_device_access_token(&issued.token, heartbeat())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(identity.token_id, issued.info.id);

        let mut network_ids = Vec::new();
        for name in ["network-a", "network-b"] {
            let mut settings = standalone_settings();
            settings.display_name = name.to_owned();
            settings.network_name = Some(name.to_owned());
            settings.secure_mode = true;
            let detail = service
                .create_network(user_id, settings, None)
                .await
                .unwrap();
            let network_id = Uuid::parse_str(&detail.network_id).unwrap();
            service
                .add_members(
                    user_id,
                    network_id,
                    AddMembersReq {
                        device_ids: vec![device_id.to_string()],
                        temporary: true,
                        ttl_seconds: Some(3600),
                    },
                )
                .await
                .unwrap();
            network_ids.push(network_id);
        }
        let [network_a, network_b] = network_ids.as_slice() else {
            unreachable!();
        };
        let a_before = service.load(user_id, *network_a).await.unwrap();
        let b_before = service.load(user_id, *network_b).await.unwrap();
        let b_compiled_before = super::super::compiler::compile(&b_before).unwrap();
        let b_saved_before = service
            .db
            .get_network_config((user_id, device_id), &network_b.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a_before.members.len(), 1);
        assert_eq!(a_before.credentials.len(), 1);
        assert_eq!(b_before.members.len(), 1);
        assert_eq!(b_before.credentials.len(), 1);

        service
            .remove_member(user_id, *network_a, device_id)
            .await
            .unwrap();

        let a_after = service.load(user_id, *network_a).await.unwrap();
        assert!(a_after.members.is_empty());
        assert!(a_after.credentials.is_empty());
        assert!(
            service
                .db
                .get_network_config((user_id, device_id), &network_a.to_string())
                .await
                .unwrap()
                .is_none()
        );
        let b_after = service.load(user_id, *network_b).await.unwrap();
        assert!(b_after.members == b_before.members);
        assert!(b_after.credentials == b_before.credentials);
        assert!(super::super::compiler::compile(&b_after).unwrap() == b_compiled_before);
        let b_saved_after = service
            .db
            .get_network_config((user_id, device_id), &network_b.to_string())
            .await
            .unwrap()
            .unwrap();
        assert!(b_saved_after.network_config == b_saved_before.network_config);
        assert_eq!(b_saved_after.source, b_saved_before.source);
        assert_eq!(b_saved_after.disabled, b_saved_before.disabled);
        assert!(
            service
                .db
                .get_device((user_id, device_id))
                .await
                .unwrap()
                .is_some()
        );
        let after = service
            .db
            .authenticate_device_access_token(&issued.token, heartbeat())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after, identity);
        let token = service
            .db
            .get_device_access_token(user_id, &issued.info.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(token.status, "active");
        assert_eq!(token.auth_generation, issued.info.auth_generation);

        // Rejoining uses the same management identity and a fresh network grant.
        service
            .add_members(
                user_id,
                *network_a,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: true,
                    ttl_seconds: Some(3600),
                },
            )
            .await
            .unwrap();
        let a_rejoined = service.load(user_id, *network_a).await.unwrap();
        assert_eq!(a_rejoined.members.len(), 1);
        assert_eq!(a_rejoined.credentials.len(), 1);
        assert!(a_rejoined.credentials[0].secret != a_before.credentials[0].secret);
        let after_rejoin = service
            .db
            .authenticate_device_access_token(&issued.token, heartbeat())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_rejoin, identity);
        let tokens = service.db.list_device_access_tokens(user_id).await.unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].id, issued.info.id);
        assert_eq!(tokens[0].status, "active");
    }

    #[tokio::test]
    async fn temporary_member_uses_core_device_id_without_changing_permanent_role() {
        let (service, user_a, _) = service().await;
        let temporary = Uuid::new_v4();
        let permanent = Uuid::new_v4();
        register_device(&service, user_a, temporary).await;
        register_device(&service, user_a, permanent).await;
        let mut settings = standalone_settings();
        settings.secure_mode = true;
        let network = service
            .create_network(user_a, settings, None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_a,
                network_id,
                AddMembersReq {
                    device_ids: vec![temporary.to_string()],
                    temporary: true,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        service
            .add_members(
                user_a,
                network_id,
                AddMembersReq {
                    device_ids: vec![permanent.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let intent = service.load(user_a, network_id).await.unwrap();
        let member = intent
            .members
            .iter()
            .find(|member| member.device_id == temporary.to_string())
            .unwrap();
        assert_eq!(
            member.credential_id.as_deref(),
            Some(temporary.to_string().as_str())
        );
        assert!(
            intent
                .members
                .iter()
                .find(|member| member.device_id == permanent.to_string())
                .unwrap()
                .credential_id
                .is_none()
        );
        let updated = service
            .update_credential(
                user_a,
                network_id,
                &temporary.to_string(),
                UpdateCredentialReq {
                    acl_groups: Some(vec!["mobile".into()]),
                    ttl_seconds: Some(3600),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            updated.device_id.as_deref(),
            Some(temporary.to_string().as_str())
        );
        assert!(updated.acl_groups.contains(&member_group_name(member.id)));
        assert!(
            service
                .update_credential(
                    user_a,
                    network_id,
                    &temporary.to_string(),
                    UpdateCredentialReq {
                        reusable: Some(true),
                        ..Default::default()
                    }
                )
                .await
                .is_err()
        );
        let members = service.list_members(user_a, network_id).await.unwrap();
        assert!(
            members
                .members
                .iter()
                .all(|member| member.deployment.state == "waiting_offline")
        );
        assert!(
            members
                .members
                .iter()
                .all(|member| member.deployment.desired_revision.is_some())
        );
        // Legacy credential IDs are still loaded and updated in place.
        let mut legacy = service.load(user_a, network_id).await.unwrap();
        let legacy_member = legacy
            .members
            .iter_mut()
            .find(|member| member.device_id == temporary.to_string())
            .unwrap();
        legacy_member.credential_id = Some("member-legacy".into());
        legacy
            .credentials
            .iter_mut()
            .find(|credential| credential.id == temporary.to_string())
            .unwrap()
            .id = "member-legacy".into();
        service.persist(legacy).await.unwrap();
        assert_eq!(
            service
                .update_credential(
                    user_a,
                    network_id,
                    "member-legacy",
                    UpdateCredentialReq {
                        ttl_seconds: Some(7200),
                        ..Default::default()
                    }
                )
                .await
                .unwrap()
                .device_id
                .as_deref(),
            Some(temporary.to_string().as_str())
        );
    }

    struct NoopGatewayRuntime;

    #[async_trait]
    impl crate::central_network::gateway::GatewayRuntime for NoopGatewayRuntime {
        async fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn stop(&self) {}

        async fn replace_credentials(
            &self,
            _credentials: &[vela_core::config::toml::ManagedCredentialConfig],
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn peer_manager(&self) -> Option<Arc<vela_core::peers::peer_manager::PeerManagerCore>> {
            None
        }
    }

    struct NoopGatewayFactory;

    impl crate::central_network::gateway::GatewayRuntimeFactory for NoopGatewayFactory {
        fn build(
            &self,
            _spec: &crate::central_network::gateway::GatewayRuntimeSpec,
        ) -> anyhow::Result<Arc<dyn crate::central_network::gateway::GatewayRuntime>> {
            Ok(Arc::new(NoopGatewayRuntime))
        }
    }

    struct FailingGatewayFactory {
        fail_build: AtomicBool,
        fail_start: AtomicBool,
    }

    struct FailingGatewayRuntime {
        fail_start: bool,
    }

    #[async_trait]
    impl crate::central_network::gateway::GatewayRuntime for FailingGatewayRuntime {
        async fn start(&self) -> anyhow::Result<()> {
            anyhow::ensure!(!self.fail_start, "injected start failure");
            Ok(())
        }

        async fn stop(&self) {}

        async fn replace_credentials(
            &self,
            _credentials: &[vela_core::config::toml::ManagedCredentialConfig],
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn peer_manager(&self) -> Option<Arc<vela_core::peers::peer_manager::PeerManagerCore>> {
            None
        }
    }

    impl crate::central_network::gateway::GatewayRuntimeFactory for FailingGatewayFactory {
        fn build(
            &self,
            _spec: &crate::central_network::gateway::GatewayRuntimeSpec,
        ) -> anyhow::Result<Arc<dyn crate::central_network::gateway::GatewayRuntime>> {
            anyhow::ensure!(
                !self.fail_build.swap(false, Ordering::AcqRel),
                "injected build failure"
            );
            Ok(Arc::new(FailingGatewayRuntime {
                fail_start: self.fail_start.swap(false, Ordering::AcqRel),
            }))
        }
    }

    struct ObservingGatewayRuntime {
        observation:
            Arc<std::sync::Mutex<crate::central_network::gateway::GatewayNetworkObservation>>,
    }

    #[async_trait]
    impl crate::central_network::gateway::GatewayRuntime for ObservingGatewayRuntime {
        async fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn stop(&self) {}

        async fn replace_credentials(
            &self,
            _credentials: &[vela_core::config::toml::ManagedCredentialConfig],
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn peer_manager(&self) -> Option<Arc<vela_core::peers::peer_manager::PeerManagerCore>> {
            None
        }

        async fn observe_network(
            &self,
        ) -> Option<crate::central_network::gateway::GatewayNetworkObservation> {
            Some(self.observation.lock().unwrap().clone())
        }
    }

    struct ObservingGatewayFactory {
        observation:
            Arc<std::sync::Mutex<crate::central_network::gateway::GatewayNetworkObservation>>,
    }

    impl crate::central_network::gateway::GatewayRuntimeFactory for ObservingGatewayFactory {
        fn build(
            &self,
            _spec: &crate::central_network::gateway::GatewayRuntimeSpec,
        ) -> anyhow::Result<Arc<dyn crate::central_network::gateway::GatewayRuntime>> {
            Ok(Arc::new(ObservingGatewayRuntime {
                observation: self.observation.clone(),
            }))
        }
    }

    async fn service() -> (CentralNetworkService, i32, i32) {
        let db = crate::db::Db::memory_db().await;
        let user_a = db.auto_create_user("tenant-a").await.unwrap().id;
        let user_b = db.auto_create_user("tenant-b").await.unwrap().id;
        let client_manager = std::sync::Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            std::sync::Arc::new(FeatureFlags::default()),
            std::sync::Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        (
            CentralNetworkService::new(db, client_manager),
            user_a,
            user_b,
        )
    }

    async fn service_with_gateway() -> (CentralNetworkService, i32) {
        service_with_gateway_factory(Arc::new(NoopGatewayFactory)).await
    }

    async fn service_with_gateway_factory(
        factory: Arc<dyn crate::central_network::gateway::GatewayRuntimeFactory>,
    ) -> (CentralNetworkService, i32) {
        let db = crate::db::Db::memory_db().await;
        let user_id = db.auto_create_user("gateway-tenant").await.unwrap().id;
        let instances = Arc::new(
            crate::central_network::gateway::NetworkInstanceManager::with_factory(
                crate::central_network::gateway::GatewayConfig::single(
                    "tcp://configured.example:22020",
                    false,
                ),
                factory,
            ),
        );
        let client_manager = Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        (
            CentralNetworkService::with_gateway(db, client_manager, Some(instances)),
            user_id,
        )
    }

    async fn service_with_gateway_observation() -> (
        CentralNetworkService,
        i32,
        Arc<std::sync::Mutex<crate::central_network::gateway::GatewayNetworkObservation>>,
    ) {
        let db = crate::db::Db::memory_db().await;
        let user_id = db
            .auto_create_user("observed-gateway-tenant")
            .await
            .unwrap()
            .id;
        let observation = Arc::new(std::sync::Mutex::new(
            crate::central_network::gateway::GatewayNetworkObservation::default(),
        ));
        let instances = Arc::new(
            crate::central_network::gateway::NetworkInstanceManager::with_factory(
                crate::central_network::gateway::GatewayConfig::single(
                    "tcp://configured.example:22020",
                    false,
                ),
                Arc::new(ObservingGatewayFactory {
                    observation: observation.clone(),
                }),
            ),
        );
        let client_manager = Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        (
            CentralNetworkService::with_gateway(db, client_manager, Some(instances)),
            user_id,
            observation,
        )
    }

    async fn register_device(service: &CentralNetworkService, user_id: i32, device_id: Uuid) {
        service
            .db
            .upsert_device_heartbeat(DeviceHeartbeatRecord {
                user_id,
                machine_id: device_id,
                hostname: format!("device-{device_id}"),
                easytier_version: "test".to_owned(),
                device_os: "{}".to_owned(),
                client_url: format!("tcp://{device_id}"),
            })
            .await
            .unwrap();
    }

    fn standalone_settings() -> NetworkSettings {
        NetworkSettings {
            display_name: "Engineering".to_owned(),
            network_name: Some("engineering".to_owned()),
            networking_method: "Standalone".to_owned(),
            public_server_url: None,
            peer_urls: Vec::new(),
            gateway_listeners: Vec::new(),
            virtual_cidr: Some("10.88.0.0/24".to_owned()),
            secure_mode: true,
            prefer_ipv6: None,
            transport: None,
        }
    }

    fn gateway_settings(peer_urls: Vec<String>) -> NetworkSettings {
        NetworkSettings {
            networking_method: "Gateway".to_owned(),
            peer_urls,
            ..standalone_settings()
        }
    }

    #[tokio::test]
    async fn network_transport_update_publish_omit_and_explicit_clear_preserve_members() {
        use vela_core::management::remote_client::{PersistentConfig as _, Storage as _};
        let (service, user_id, _) = service().await;
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        for device in devices {
            register_device(&service, user_id, device).await;
        }
        let mut settings = standalone_settings();
        let created = service
            .create_network(user_id, settings.clone(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&created.network_id).unwrap();
        assert_eq!(created.transport, NetworkTransportSettings::default());
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: devices.iter().map(ToString::to_string).collect(),
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        for device in devices {
            service
                .set_member_config(
                    user_id,
                    network_id,
                    device,
                    NetworkConfig {
                        data_compress_algo: Some(1),
                        enable_kcp_proxy: Some(true),
                        disable_kcp_input: Some(true),
                        encryption_algorithm: Some("xor".to_owned()),
                        disable_encryption: Some(true),
                        default_protocol: Some("tcp".to_owned()),
                        tld_dns_zone: Some("old.mesh.".to_owned()),
                        mtu: Some(1300),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        let before = service.load(user_id, network_id).await.unwrap();
        let policy = NetworkTransportSettings {
            enable_udp_fec: None,
            enable_udp_fec_kcp: None,
            enable_udp_fec_quic: None,
            enable_mss_clamp: None,
            data_compress_algo: Some(2),
            enable_kcp_proxy: Some(false),
            disable_kcp_input: Some(false),
            enable_quic_proxy: Some(true),
            disable_quic_input: Some(false),
            encryption_algorithm: Some("aes-256-gcm".to_owned()),
            disable_encryption: Some(false),
            default_protocol: Some("udp".to_owned()),
            tld_dns_zone: Some("new.mesh.".to_owned()),
        };
        settings.transport = Some(policy.clone());
        let updated = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: settings.clone(),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.transport, policy);
        for device in devices {
            let config = service
                .db
                .get_network_config((user_id, device), &network_id.to_string())
                .await
                .unwrap()
                .unwrap()
                .get_network_config()
                .unwrap();
            assert_eq!(config.data_compress_algo, Some(2));
            assert_eq!(config.enable_kcp_proxy, Some(false));
            assert_eq!(config.disable_kcp_input, Some(false));
            assert_eq!(config.enable_quic_proxy, Some(true));
            assert_eq!(config.disable_quic_input, Some(false));
            assert_eq!(config.encryption_algorithm.as_deref(), Some("aes-256-gcm"));
            assert_eq!(config.disable_encryption, Some(false));
            assert_eq!(config.default_protocol.as_deref(), Some("udp"));
            assert_eq!(config.tld_dns_zone.as_deref(), Some("new.mesh."));
            assert_eq!(config.mtu, Some(1300));
        }
        let mut omitted = serde_json::to_value(&settings).unwrap();
        omitted.as_object_mut().unwrap().remove("transport");
        let omitted: NetworkSettings = serde_json::from_value(omitted).unwrap();
        let retained = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: omitted,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(retained.transport, policy);
        settings.transport = Some(serde_json::from_str("{}").unwrap());
        let cleared = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: settings.clone(),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(cleared.transport, NetworkTransportSettings::default());
        for device in devices {
            let config = service
                .db
                .get_network_config((user_id, device), &network_id.to_string())
                .await
                .unwrap()
                .unwrap()
                .get_network_config()
                .unwrap();
            assert_eq!(config.data_compress_algo, Some(1));
            assert_eq!(config.enable_kcp_proxy, Some(true));
            assert_eq!(config.disable_kcp_input, Some(true));
            assert_eq!(config.encryption_algorithm.as_deref(), Some("xor"));
            assert_eq!(config.disable_encryption, Some(true));
            assert_eq!(config.default_protocol.as_deref(), Some("tcp"));
            assert_eq!(config.tld_dns_zone.as_deref(), Some("old.mesh."));
            assert_eq!(config.mtu, Some(1300));
        }
        let after = service.load(user_id, network_id).await.unwrap();
        assert_eq!(after.members, before.members);
        assert_eq!(after.credentials, before.credentials);
        for invalid in [
            NetworkTransportSettings {
                data_compress_algo: Some(99),
                ..Default::default()
            },
            NetworkTransportSettings {
                encryption_algorithm: Some("bad-cipher".to_owned()),
                ..Default::default()
            },
            NetworkTransportSettings {
                default_protocol: Some("https".to_owned()),
                ..Default::default()
            },
            NetworkTransportSettings {
                tld_dns_zone: Some("bad..zone".to_owned()),
                ..Default::default()
            },
        ] {
            settings.transport = Some(invalid);
            assert!(matches!(
                service
                    .update_network(
                        user_id,
                        network_id,
                        UpdateNetworkReq {
                            settings: settings.clone(),
                            network_secret: None,
                        }
                    )
                    .await,
                Err(CentralNetworkServiceError::Invalid(_))
            ));
            let stored = service.load(user_id, network_id).await.unwrap();
            assert_eq!(stored.transport, NetworkTransportSettings::default());
            assert_eq!(stored.members, before.members);
            assert_eq!(stored.credentials, before.credentials);
        }
    }

    #[tokio::test]
    async fn central_publication_preserves_direct_configs_and_removes_only_old_members() {
        use vela::common::config::ConfigSource;
        use vela_core::management::remote_client::Storage as _;
        let (service, user_id, _) = service().await;
        let device = Uuid::new_v4();
        register_device(&service, user_id, device).await;
        let enabled = Uuid::new_v4();
        let disabled = Uuid::new_v4();
        let local = Uuid::new_v4();
        for (id, source) in [
            (enabled, ConfigSource::Web),
            (disabled, ConfigSource::Web),
            (local, ConfigSource::User),
        ] {
            service
                .db
                .insert_or_update_user_network_config(
                    (user_id, device),
                    id,
                    NetworkConfig {
                        instance_id: Some(id.to_string()),
                        network_name: Some(id.to_string()),
                        ..Default::default()
                    },
                    source,
                )
                .await
                .unwrap();
        }
        service
            .db
            .update_network_config_state((user_id, device), disabled, true)
            .await
            .unwrap();
        let before = service
            .db
            .list_network_configs(
                (user_id, device),
                vela_core::management::remote_client::ListNetworkProps::All,
            )
            .await
            .unwrap();
        service.reconcile_all().await.unwrap();
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        for delete_network in [false, true] {
            service
                .add_members(
                    user_id,
                    network_id,
                    AddMembersReq {
                        device_ids: vec![device.to_string()],
                        temporary: false,
                        ttl_seconds: None,
                    },
                )
                .await
                .unwrap();
            assert!(
                service
                    .db
                    .get_network_config((user_id, device), &network.network_id)
                    .await
                    .unwrap()
                    .is_some()
            );
            if delete_network {
                service.delete_network(user_id, network_id).await.unwrap();
            } else {
                service
                    .remove_member(user_id, network_id, device)
                    .await
                    .unwrap();
            }
            let restarted =
                CentralNetworkService::new(service.db.clone(), service.client_manager.clone());
            restarted.reconcile_all().await.unwrap();
            assert!(
                service
                    .db
                    .get_network_config((user_id, device), &network.network_id)
                    .await
                    .unwrap()
                    .is_none()
            );
            for expected in &before {
                assert_eq!(
                    service
                        .db
                        .get_network_config((user_id, device), &expected.network_instance_id)
                        .await
                        .unwrap()
                        .as_ref(),
                    Some(expected)
                );
            }
        }
    }

    #[tokio::test]
    async fn subnet_changes_reallocate_automatic_addresses_and_preserve_manual_intent() {
        let (service, user_id, _) = service().await;
        let devices = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        for device in devices {
            register_device(&service, user_id, device).await;
        }
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                id,
                AddMembersReq {
                    device_ids: devices.iter().map(ToString::to_string).collect(),
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let initial = service.load(user_id, id).await.unwrap();
        let manual_ip = initial
            .members
            .iter()
            .find(|member| member.device_id == devices[1].to_string())
            .unwrap()
            .allocated_ipv4
            .clone()
            .unwrap();
        service
            .update_member(
                user_id,
                id,
                devices[0],
                UpdateMemberReq {
                    virtual_ipv4: Some(manual_ip.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut settings = standalone_settings();
        settings.virtual_cidr = Some("10.88.0.0/25".into());
        service
            .update_network(
                user_id,
                id,
                UpdateNetworkReq {
                    settings: settings.clone(),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        let mixed = service.load(user_id, id).await.unwrap();
        let manual = mixed
            .members
            .iter()
            .find(|member| member.device_id == devices[0].to_string())
            .unwrap();
        assert_eq!(manual.virtual_ipv4.as_deref(), Some(manual_ip.as_str()));
        assert!(manual.allocated_ipv4.is_none());
        let addresses: BTreeSet<_> = super::super::compiler::compile(&mixed)
            .unwrap()
            .members
            .into_iter()
            .map(|member| member.network_config.virtual_ipv4.unwrap())
            .collect();
        assert_eq!(addresses.len(), devices.len());
        settings.virtual_cidr = Some("192.168.5.0/24".into());
        assert!(
            service
                .update_network(
                    user_id,
                    id,
                    UpdateNetworkReq {
                        settings: settings.clone(),
                        network_secret: None
                    }
                )
                .await
                .is_err()
        );
        assert_eq!(service.load(user_id, id).await.unwrap(), mixed);
        service
            .update_member(
                user_id,
                id,
                devices[0],
                UpdateMemberReq {
                    virtual_ipv4: Some(String::new()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        service
            .update_network(
                user_id,
                id,
                UpdateNetworkReq {
                    settings: settings.clone(),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        let moved = service.load(user_id, id).await.unwrap();
        assert!(moved.members.iter().all(|member| {
            member.virtual_ipv4.is_none()
                && member
                    .allocated_ipv4
                    .as_deref()
                    .is_some_and(|ip| ip.starts_with("192.168.5."))
        }));
        settings.virtual_cidr = None;
        service
            .update_network(
                user_id,
                id,
                UpdateNetworkReq {
                    settings,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        let dhcp = service.load(user_id, id).await.unwrap();
        assert!(
            dhcp.members
                .iter()
                .all(|member| member.virtual_ipv4.is_none() && member.allocated_ipv4.is_none())
        );
        assert!(
            super::super::compiler::compile(&dhcp)
                .unwrap()
                .members
                .iter()
                .all(|member| member.network_config.dhcp == Some(true)
                    && member.network_config.virtual_ipv4.is_none())
        );
    }

    #[tokio::test]
    async fn device_delete_waits_for_core_shutdown_and_restores_intent_on_failure() {
        device_delete_runtime_rollback(false).await;
    }

    #[tokio::test]
    async fn device_delete_cleans_failed_core_objects_before_committing_or_rolling_back() {
        device_delete_runtime_rollback(true).await;
    }

    async fn device_delete_runtime_rollback(fail_core_start: bool) {
        use vela::{
            instance::factory::native_instance_manager,
            proto::rpc::standalone::{runtime_udp_tunnel_dialer, runtime_udp_tunnel_listener},
            web_client::WebClient,
        };
        async fn wait_for(mut condition: impl FnMut() -> bool) {
            tokio::time::timeout(Duration::from_secs(20), async {
                while !condition() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
        }
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("delete-owner").await.unwrap().id;
        let webhook = crate::webhook::WebhookConfig::new(None, None, None, None, None)
            .with_handler(Arc::new(
                crate::central_network::device_auth::DeviceAuth::new(db.clone(), false),
            ));
        let mut manager = ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::from_millis(1000, 10000).unwrap(),
            Arc::new(FeatureFlags::default()),
            Arc::new(webhook),
        );
        let url = manager
            .add_listener(runtime_udp_tunnel_listener(
                "udp://127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ))
            .await
            .unwrap();
        let service = CentralNetworkService::new(db.clone(), Arc::new(manager));
        let device = Uuid::new_v4();
        register_device(&service, user_id, device).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        // A real occupied loopback listener makes startup fail after Core has
        // created its instance object. It must still be removed at deletion.
        let occupied_listener = if fail_core_start {
            Some(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap())
        } else {
            None
        };
        let listener_urls = occupied_listener
            .as_ref()
            .map(|listener| vec![format!("tcp://{}", listener.local_addr().unwrap())])
            .unwrap_or_default();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        service
            .set_member_config(
                user_id,
                network_id,
                device,
                NetworkConfig {
                    no_tun: Some(true),
                    disable_ipv6: Some(true),
                    multi_thread: Some(false),
                    disable_upnp: Some(true),
                    bind_device: Some(false),
                    disable_udp_hole_punching: Some(true),
                    disable_tcp_hole_punching: Some(true),
                    disable_sym_hole_punching: Some(true),
                    listener_urls,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let before = service.load(user_id, network_id).await.unwrap();
        let access = db
            .create_device_access_token(user_id, "delete-test", Some(device), None)
            .await
            .unwrap();
        let core = Arc::new(native_instance_manager());
        let _client = WebClient::new(
            runtime_udp_tunnel_dialer(url),
            &access.token,
            device,
            "delete-test",
            false,
            core.clone(),
            None,
        );
        wait_for(|| core.config(network_id).is_some()).await;
        if fail_core_start {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if let Some(session) = service
                        .client_manager
                        .get_session_by_machine_id(user_id, &device)
                        && session.get_heartbeat_req().await.is_some_and(|request| {
                            request
                                .failed_network_instances
                                .contains(&network_id.into())
                        })
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the real failed instance must appear in a heartbeat before deletion");
        }
        sqlx::query("CREATE TRIGGER fail_device_delete BEFORE DELETE ON devices BEGIN SELECT RAISE(ABORT, 'forced deletion failure'); END")
            .execute(&db.inner()).await.unwrap();
        let error = service
            .delete_device(user_id, device, true)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, CentralNetworkServiceError::Database(_)),
            "runtime cleanup must complete before the forced database rollback: {error}"
        );
        assert_eq!(service.load(user_id, network_id).await.unwrap(), before);
        assert!(db.list_blocked_devices(user_id).await.unwrap().is_empty());
        wait_for(|| core.config(network_id).is_some()).await;
        sqlx::query("DROP TRIGGER fail_device_delete")
            .execute(&db.inner())
            .await
            .unwrap();
        assert!(service.delete_device(user_id, device, true).await.unwrap());
        assert!(core.config(network_id).is_none());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(core.config(network_id).is_none());
        assert_eq!(db.list_blocked_devices(user_id).await.unwrap().len(), 1);
        let replacement = Uuid::new_v4();
        register_device(&service, user_id, replacement).await;
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![replacement.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            service.load(user_id, network_id).await.unwrap().members[0].allocated_ipv4,
            before.members[0].allocated_ipv4
        );
        assert!(core.config(network_id).is_none());
    }

    #[tokio::test]
    async fn device_network_summaries_are_tenant_scoped() {
        let (service, user_a, user_b) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_a, device_id).await;
        register_device(&service, user_b, device_id).await;

        let mut alpha_settings = standalone_settings();
        alpha_settings.display_name = "Alpha".to_owned();
        alpha_settings.network_name = Some("alpha".to_owned());
        let alpha = service
            .create_network(user_a, alpha_settings, None)
            .await
            .unwrap();
        service
            .add_members(
                user_a,
                Uuid::parse_str(&alpha.network_id).unwrap(),
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let mut beta_settings = standalone_settings();
        beta_settings.display_name = "Beta".to_owned();
        beta_settings.network_name = Some("beta".to_owned());
        let beta = service
            .create_network(user_a, beta_settings, None)
            .await
            .unwrap();
        service
            .add_members(
                user_a,
                Uuid::parse_str(&beta.network_id).unwrap(),
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let mut other_settings = standalone_settings();
        other_settings.display_name = "Other tenant".to_owned();
        other_settings.network_name = Some("other-tenant".to_owned());
        let other = service
            .create_network(user_b, other_settings, None)
            .await
            .unwrap();
        service
            .add_members(
                user_b,
                Uuid::parse_str(&other.network_id).unwrap(),
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let summaries = service.list_device_networks(user_a).await.unwrap();
        let device_summaries = summaries.get(&device_id.to_string()).unwrap();
        assert_eq!(device_summaries.len(), 2);
        assert!(
            device_summaries
                .iter()
                .any(|summary| summary.network_id == alpha.network_id)
        );
        assert!(
            device_summaries
                .iter()
                .any(|summary| summary.network_id == beta.network_id)
        );
        assert!(
            device_summaries
                .iter()
                .all(|summary| summary.network_id != other.network_id)
        );

        let empty = service
            .create_network(user_a, standalone_settings(), None)
            .await
            .unwrap();
        let networks = service.list_networks(user_a).await.unwrap();
        assert_eq!(networks.len(), 3);
        for network in networks {
            assert_ne!(network.network_id, other.network_id);
            assert_eq!(network.online_member_count, 0);
            assert_eq!(
                network.member_count,
                usize::from(network.network_id != empty.network_id)
            );
        }
        let other_networks = service.list_networks(user_b).await.unwrap();
        assert_eq!(other_networks.len(), 1);
        assert_eq!(other_networks[0].network_id, other.network_id);
        assert_eq!(other_networks[0].member_count, 1);
    }

    #[tokio::test]
    async fn gateway_mutations_retire_old_authorization_before_returning() {
        let (service, user_id) = service_with_gateway().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        let instances = service.network_instances().unwrap();
        assert_eq!(
            instances
                .actual_mesh_name(user_id, network_id)
                .await
                .as_deref(),
            Some("engineering")
        );

        service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: gateway_settings(Vec::new()),
                    network_secret: Some("new-secret".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            instances
                .actual_mesh_name(user_id, network_id)
                .await
                .as_deref(),
            Some("engineering")
        );

        service.delete_network(user_id, network_id).await.unwrap();
        assert_eq!(instances.actual_mesh_name(user_id, network_id).await, None);

        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        assert!(
            service
                .delete_device(user_id, device_id, false)
                .await
                .unwrap()
        );
        assert_eq!(
            instances
                .actual_mesh_name(user_id, network_id)
                .await
                .as_deref(),
            Some("engineering")
        );
        assert!(
            service
                .load(user_id, network_id)
                .await
                .unwrap()
                .members
                .is_empty()
        );
    }

    #[tokio::test]
    async fn gateway_update_accepts_custom_peer_urls_and_falls_back_when_empty() {
        let (service, user_id) = service_with_gateway().await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        // 未指定端点时自动回退为服务端默认端点。
        service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: gateway_settings(Vec::new()),
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        assert_eq!(
            intent.mode,
            NetworkMode::Gateway {
                peer_urls: vec!["tcp://configured.example:22020".to_owned()],
                listeners: Vec::new(),
            }
        );

        // 自定义独立监听与对外连接端点可完整持久化并下发。
        let mut custom = gateway_settings(vec![
            "udp://198.51.100.10:22025".to_owned(),
            "tcp://[2001:db8::10]:22025".to_owned(),
        ]);
        custom.gateway_listeners = vec![
            "udp://0.0.0.0:22025".to_owned(),
            "tcp://[::]:22025".to_owned(),
        ];
        let updated = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings: custom,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            updated.peer_urls,
            vec![
                "udp://198.51.100.10:22025".to_owned(),
                "tcp://[2001:db8::10]:22025".to_owned(),
            ]
        );
        assert_eq!(
            updated.gateway_listeners,
            vec![
                "udp://0.0.0.0:22025".to_owned(),
                "tcp://[::]:22025".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn gateway_validates_custom_listeners_against_shared_listener_conflicts() {
        let db = crate::db::Db::memory_db().await;
        let user_id = db
            .auto_create_user("multi-gateway-tenant")
            .await
            .unwrap()
            .id;
        let configured_urls = vec![
            "udp://198.51.100.10:22020".to_owned(),
            "tcp://198.51.100.10:22020".to_owned(),
        ];
        let shared_listeners = vec![
            "udp://0.0.0.0:22020".to_owned(),
            "tcp://0.0.0.0:22020".to_owned(),
        ];
        let instances = Arc::new(
            crate::central_network::gateway::NetworkInstanceManager::with_factory(
                crate::central_network::gateway::GatewayConfig::with_shared_listeners(
                    configured_urls,
                    shared_listeners,
                    true,
                ),
                Arc::new(NoopGatewayFactory),
            ),
        );
        let client_manager = Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            HeartbeatPolicy::default(),
            Arc::new(FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        let service = CentralNetworkService::with_gateway(db, client_manager, Some(instances));

        // 复用共享端口 + 增加独立协议端口均允许保存。
        let mut settings = gateway_settings(vec![
            "udp://198.51.100.10:22020".to_owned(),
            "quic://198.51.100.10:22026".to_owned(),
        ]);
        settings.gateway_listeners = vec![
            "udp://0.0.0.0:22020".to_owned(),
            "quic://0.0.0.0:22026".to_owned(),
        ];
        let created = service
            .create_network(user_id, settings, None)
            .await
            .unwrap();
        assert_eq!(
            created.gateway_listeners,
            vec![
                "udp://0.0.0.0:22020".to_owned(),
                "quic://0.0.0.0:22026".to_owned(),
            ]
        );

        // 与共享 TCP 22020 冲突的不同协议（ws:22020）应被立即拒绝。
        let network_id = Uuid::parse_str(&created.network_id).unwrap();
        let mut conflicting = gateway_settings(vec!["ws://198.51.100.10:22020".to_owned()]);
        conflicting.gateway_listeners = vec!["ws://0.0.0.0:22020".to_owned()];
        assert!(matches!(
            service
                .update_network(
                    user_id,
                    network_id,
                    UpdateNetworkReq {
                        settings: conflicting,
                        network_secret: None,
                    },
                )
                .await,
            Err(CentralNetworkServiceError::Invalid(message)) if message.contains("conflicts")
        ));
    }

    #[tokio::test]
    async fn gateway_mode_is_rejected_when_runtime_is_disabled() {
        let (service, user_id, _) = service().await;

        assert!(matches!(
            service
                .create_network(
                    user_id,
                    gateway_settings(vec!["tcp://client.example:22020".to_owned()]),
                    None,
                )
                .await,
            Err(CentralNetworkServiceError::Invalid(message))
                if message.contains("Gateway runtime is disabled")
        ));
    }

    #[tokio::test]
    async fn temporary_member_gets_exclusive_group_credential_without_acl_secret() {
        let (service, user_id, _) = service().await;
        let permanent_device = Uuid::new_v4();
        let temporary_device = Uuid::new_v4();
        register_device(&service, user_id, permanent_device).await;
        register_device(&service, user_id, temporary_device).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![permanent_device.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        service
            .update_acl_policy(
                user_id,
                network_id,
                crate::central_network::model::AclPolicy::default(),
            )
            .await
            .unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![temporary_device.to_string()],
                    temporary: true,
                    ttl_seconds: Some(300),
                },
            )
            .await
            .unwrap();

        let intent = service
            .db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        let permanent = intent
            .members
            .iter()
            .find(|member| member.device_id == permanent_device.to_string())
            .unwrap();
        assert!(permanent.acl_group_secret.is_some());
        let temporary = intent
            .members
            .iter()
            .find(|member| member.device_id == temporary_device.to_string())
            .unwrap();
        assert!(temporary.acl_group_secret.is_none());
        let credential = intent
            .credentials
            .iter()
            .find(|credential| Some(&credential.id) == temporary.credential_id.as_ref())
            .unwrap();
        assert!(!credential.grant.reusable);
        assert_eq!(
            credential.grant.acl_groups,
            vec![crate::central_network::model::member_group_name(
                temporary.id
            )]
        );
    }

    #[tokio::test]
    async fn temporary_member_proxy_cidrs_follow_its_credential_grant() {
        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: true,
                    ttl_seconds: Some(300),
                },
            )
            .await
            .unwrap();

        service
            .update_member(
                user_id,
                network_id,
                device_id,
                UpdateMemberReq {
                    proxy_cidrs: Some(vec!["10.90.0.0/24->192.168.90.0/24".into()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        let credential_id = intent.members[0].credential_id.clone().unwrap();
        assert_eq!(
            intent
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .unwrap()
                .grant
                .allowed_proxy_cidrs,
            vec!["192.168.90.0/24"]
        );

        service
            .set_member_config(
                user_id,
                network_id,
                device_id,
                NetworkConfig {
                    proxy_cidrs: vec![
                        "10.91.0.0/24->192.168.91.0/24".into(),
                        "10.92.0.0/24".into(),
                    ],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        assert_eq!(
            intent
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .unwrap()
                .grant
                .allowed_proxy_cidrs,
            vec!["192.168.91.0/24", "10.92.0.0/24"]
        );

        service
            .clear_member_config(user_id, network_id, device_id)
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        assert!(
            intent
                .credentials
                .iter()
                .find(|credential| credential.id == credential_id)
                .unwrap()
                .grant
                .allowed_proxy_cidrs
                .is_empty()
        );
    }

    #[tokio::test]
    async fn central_persist_waits_for_the_service_mutation_boundary() {
        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();

        let guards = service.mutation_lock.lock().await;
        let waiting_service = service.clone();
        let update = tokio::spawn(async move {
            waiting_service
                .update_member(
                    user_id,
                    network_id,
                    device_id,
                    UpdateMemberReq {
                        hostname_override: Some("after-lock".into()),
                        ..Default::default()
                    },
                )
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!update.is_finished());
        drop(guards);
        tokio::time::timeout(std::time::Duration::from_secs(1), update)
            .await
            .expect("central mutation must resume after the device guard is released")
            .unwrap()
            .unwrap();
        assert_eq!(
            service.load(user_id, network_id).await.unwrap().members[0]
                .hostname
                .as_deref(),
            Some("after-lock")
        );
    }

    #[tokio::test]
    async fn tenant_cannot_load_or_mutate_another_tenants_network() {
        let (service, user_a, user_b) = service().await;
        let network = service
            .create_network(user_a, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        assert!(matches!(
            service.get_network(user_b, network_id).await,
            Err(CentralNetworkServiceError::NotFound(_))
        ));
        assert!(matches!(
            service
                .update_network(
                    user_b,
                    network_id,
                    UpdateNetworkReq {
                        settings: standalone_settings(),
                        network_secret: None,
                    },
                )
                .await,
            Err(CentralNetworkServiceError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn credential_in_use_by_member_cannot_be_revoked() {
        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: true,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let credential_id = service
            .db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap()
            .members[0]
            .credential_id
            .clone()
            .unwrap();

        assert!(matches!(
            service
                .revoke_credential(user_id, network_id, &credential_id)
                .await,
            Err(CentralNetworkServiceError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn rejected_member_batch_does_not_persist_a_partial_candidate() {
        let (service, user_id, _) = service().await;
        let valid_device = Uuid::new_v4();
        register_device(&service, user_id, valid_device).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        assert!(matches!(
            service
                .add_members(
                    user_id,
                    network_id,
                    AddMembersReq {
                        device_ids: vec![valid_device.to_string(), Uuid::new_v4().to_string()],
                        temporary: false,
                        ttl_seconds: None,
                    },
                )
                .await,
            Err(CentralNetworkServiceError::NotFound(_))
        ));
        let intent = service
            .db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert!(intent.members.is_empty());
        assert!(intent.credentials.is_empty());
    }

    #[tokio::test]
    async fn concurrent_mutations_do_not_overwrite_each_others_intent() {
        let (service, user_id, _) = service().await;
        let service = Arc::new(service);
        let first_device = Uuid::new_v4();
        let second_device = Uuid::new_v4();
        register_device(&service, user_id, first_device).await;
        register_device(&service, user_id, second_device).await;
        let network = service
            .create_network(user_id, standalone_settings(), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();

        let add_first = {
            let service = service.clone();
            tokio::spawn(async move {
                service
                    .add_members(
                        user_id,
                        network_id,
                        AddMembersReq {
                            device_ids: vec![first_device.to_string()],
                            temporary: false,
                            ttl_seconds: None,
                        },
                    )
                    .await
            })
        };
        let add_second = {
            let service = service.clone();
            tokio::spawn(async move {
                service
                    .add_members(
                        user_id,
                        network_id,
                        AddMembersReq {
                            device_ids: vec![second_device.to_string()],
                            temporary: false,
                            ttl_seconds: None,
                        },
                    )
                    .await
            })
        };
        add_first.await.unwrap().unwrap();
        add_second.await.unwrap().unwrap();

        let intent = service
            .db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(intent.members.len(), 2);
    }

    #[tokio::test]
    async fn credential_peer_remains_visible_in_member_and_credential_views() {
        let (service, user_id, observation) = service_with_gateway_observation().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: true,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let intent = service.load(user_id, network_id).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if service
                    .network_instances()
                    .unwrap()
                    .observe_network(user_id, network_id)
                    .await
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Gateway runtime did not converge");
        let credential = &intent.credentials[0];
        let private: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(&credential.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
        *observation.lock().unwrap() = crate::central_network::gateway::GatewayNetworkObservation {
            connections: vec![vela_proto::core_peer::peer::PeerConnInfo {
                peer_id: 42,
                network_name: intent.network_name,
                peer_identity_type: vela_proto::peer_rpc::PeerIdentityType::Credential as i32,
                noise_remote_static_pubkey: public.as_bytes().to_vec(),
                ..Default::default()
            }],
            routes: vec![vela_proto::core_peer::peer::Route {
                peer_id: 42,
                hostname: "registered-temporary-device".to_owned(),
                version: "2.7.0".to_owned(),
                ..Default::default()
            }],
        };

        let credentials = service.list_credentials(user_id, network_id).await.unwrap();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].online_peers.len(), 1);
        assert_eq!(
            credentials[0].online_peers[0].hostname.as_deref(),
            Some("registered-temporary-device")
        );

        let members = service.list_members(user_id, network_id).await.unwrap();
        assert_eq!(members.members.len(), 1);
        assert_eq!(members.temporary_peers.len(), 1);
        assert_eq!(members.temporary_peers[0].peer_id, 42);
    }

    #[tokio::test]
    async fn service_reconciler_restores_tenants_and_retires_orphan_gateways() {
        let (service, user_id) = service_with_gateway().await;
        let second_user = service
            .db
            .auto_create_user("second-gateway-owner")
            .await
            .unwrap()
            .id;
        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        let mut second = service.load(user_id, network_id).await.unwrap();
        second.user_id = second_user;
        second.network_name = "second-mesh".to_owned();
        service
            .db
            .save_central_network_intent(second)
            .await
            .unwrap();
        let instances = service.network_instances().unwrap().clone();
        instances.remove(user_id, network_id).await;
        assert!(instances.network_ids().await.is_empty());

        // Startup uses the same service worker as subsequent complete publishes.
        let service = Arc::new(service);
        service.start_reconciler();
        tokio::time::timeout(Duration::from_secs(2), async {
            while instances.network_ids().await.len() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            instances.actual_mesh_name(user_id, network_id).await,
            Some(network.network_name)
        );
        assert_eq!(
            instances.actual_mesh_name(second_user, network_id).await,
            Some("second-mesh".to_owned())
        );

        // Simulate a committed deletion with no immediate publication. The
        // runtime owner is still visited even with no devices or intents left.
        service
            .db
            .delete_central_network_intent(user_id, network_id)
            .await
            .unwrap();
        service.reconcile_all().await.unwrap();
        assert_eq!(instances.actual_mesh_name(user_id, network_id).await, None);
        assert!(
            instances
                .actual_mesh_name(second_user, network_id)
                .await
                .is_some()
        );

        let mut second = service.load(second_user, network_id).await.unwrap();
        second.mode = NetworkMode::Standalone;
        service
            .db
            .save_central_network_intent(second)
            .await
            .unwrap();
        service.reconcile_all().await.unwrap();
        assert!(instances.network_ids().await.is_empty());
    }

    #[tokio::test]
    async fn service_reconcile_retries_gateway_build_and_start_failures() {
        let (service, user_id) = service_with_gateway_factory(Arc::new(FailingGatewayFactory {
            fail_build: AtomicBool::new(true),
            fail_start: AtomicBool::new(true),
        }))
        .await;
        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        let instances = service.network_instances().unwrap();
        assert!(instances.network_ids().await.is_empty());
        assert!(service.load(user_id, network_id).await.is_ok());

        service.reconcile_all().await.unwrap();
        assert!(instances.network_ids().await.is_empty());
        service.reconcile_all().await.unwrap();
        assert_eq!(instances.network_ids().await, vec![(user_id, network_id)]);
        service.delete_network(user_id, network_id).await.unwrap();
        assert!(instances.network_ids().await.is_empty());
    }

    #[tokio::test]
    async fn failed_gateway_replacement_keeps_clients_on_previous_published_mesh() {
        let factory = Arc::new(FailingGatewayFactory {
            fail_build: AtomicBool::new(false),
            fail_start: AtomicBool::new(false),
        });
        let (service, user_id) = service_with_gateway_factory(factory.clone()).await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let network = service
            .create_network(user_id, gateway_settings(vec![]), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        service
            .add_members(
                user_id,
                network_id,
                AddMembersReq {
                    device_ids: vec![device_id.to_string()],
                    temporary: false,
                    ttl_seconds: None,
                },
            )
            .await
            .unwrap();
        let previous_revision = service
            .db
            .get_managed_config_revision((user_id, device_id))
            .await
            .unwrap();
        factory.fail_build.store(true, Ordering::Release);
        let mut settings = gateway_settings(vec![]);
        settings.network_name = Some("replacement-mesh".into());
        let saved = service
            .update_network(
                user_id,
                network_id,
                UpdateNetworkReq {
                    settings,
                    network_secret: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(saved.network_name, "replacement-mesh");
        assert_eq!(saved.deployment.state, "failed");
        assert!(saved.deployment.gateway.as_ref().unwrap().running);
        assert_eq!(
            service
                .network_instances()
                .unwrap()
                .actual_mesh_name(user_id, network_id)
                .await
                .as_deref(),
            Some(network.network_name.as_str())
        );
        assert_eq!(
            service
                .db
                .get_managed_config_revision((user_id, device_id))
                .await
                .unwrap(),
            previous_revision
        );
        let published: String = sqlx::query_scalar("SELECT network_config FROM user_running_network_configs WHERE user_id = ? AND device_id = ? AND network_instance_id = ?")
            .bind(user_id).bind(device_id.to_string()).bind(network_id.to_string()).fetch_one(&service.db.inner()).await.unwrap();
        let published: NetworkConfig = serde_json::from_str(&published).unwrap();
        assert_eq!(
            published.network_name.as_deref(),
            Some(network.network_name.as_str())
        );
        service.reconcile_all().await.unwrap();
        assert_eq!(
            service
                .network_instances()
                .unwrap()
                .actual_mesh_name(user_id, network_id)
                .await
                .as_deref(),
            Some("replacement-mesh")
        );
        assert_ne!(
            service
                .db
                .get_managed_config_revision((user_id, device_id))
                .await
                .unwrap(),
            previous_revision
        );
        assert_eq!(
            service
                .get_network(user_id, network_id)
                .await
                .unwrap()
                .deployment
                .state,
            "waiting_offline"
        );
        service.delete_network(user_id, network_id).await.unwrap();
    }

    #[tokio::test]
    async fn invalid_full_snapshot_does_not_retire_a_published_gateway() {
        let (service, user_id) = service_with_gateway().await;
        let network = service
            .create_network(user_id, gateway_settings(Vec::new()), None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        // A committed but invalid full snapshot must not partially remove the
        // previous runtime before the whole tenant intent can be compiled.
        sqlx::query("UPDATE networks SET networking_method = 'Standalone', network_name = '' WHERE user_id = ? AND id = ?")
            .bind(user_id).bind(network_id.to_string())
            .execute(&service.db.inner()).await.unwrap();
        service.reconcile_all().await.unwrap();
        assert_eq!(
            service.network_instances().unwrap().network_ids().await,
            vec![(user_id, network_id)]
        );
        sqlx::query("UPDATE networks SET network_name = ? WHERE user_id = ? AND id = ?")
            .bind(network.network_name)
            .bind(user_id)
            .bind(network_id.to_string())
            .execute(&service.db.inner())
            .await
            .unwrap();
        service.reconcile_all().await.unwrap();
        assert!(
            service
                .network_instances()
                .unwrap()
                .network_ids()
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn full_publish_aggregates_networks_and_retries_deletion_after_restart() {
        use vela_core::management::remote_client::{ListNetworkProps, Storage as _};
        let (service, user_id, _) = service().await;
        let device_id = Uuid::new_v4();
        register_device(&service, user_id, device_id).await;
        let mut network_ids = Vec::new();
        for name in ["first", "second"] {
            let mut settings = standalone_settings();
            settings.network_name = Some(name.into());
            let network = service
                .create_network(user_id, settings, None)
                .await
                .unwrap();
            let network_id = Uuid::parse_str(&network.network_id).unwrap();
            network_ids.push(network_id);
            service
                .add_members(
                    user_id,
                    network_id,
                    AddMembersReq {
                        device_ids: vec![device_id.to_string()],
                        temporary: false,
                        ttl_seconds: None,
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(
            service
                .db
                .list_network_configs((user_id, device_id), ListNetworkProps::All)
                .await
                .unwrap()
                .len(),
            2
        );
        let revision = service
            .db
            .get_managed_config_revision((user_id, device_id))
            .await
            .unwrap();
        service.reconcile_all().await.unwrap();
        assert_eq!(
            service
                .db
                .get_managed_config_revision((user_id, device_id))
                .await
                .unwrap(),
            revision
        );

        // Ownership and its generated rows must disappear atomically.
        sqlx::query("CREATE TRIGGER fail_config_delete BEFORE DELETE ON user_running_network_configs BEGIN SELECT RAISE(ABORT, 'forced publish failure'); END")
            .execute(&service.db.inner()).await.unwrap();
        assert!(
            service
                .delete_network(user_id, network_ids[0])
                .await
                .is_err()
        );
        assert!(
            service
                .db
                .load_central_network_intent(user_id, network_ids[0])
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            service
                .db
                .list_network_configs((user_id, device_id), ListNetworkProps::All)
                .await
                .unwrap()
                .len(),
            2
        );
        sqlx::query("DROP TRIGGER fail_config_delete")
            .execute(&service.db.inner())
            .await
            .unwrap();

        let restarted =
            CentralNetworkService::new(service.db.clone(), service.client_manager.clone());
        restarted
            .delete_network(user_id, network_ids[0])
            .await
            .unwrap();
        restarted.reconcile_all().await.unwrap();
        let configs = service
            .db
            .list_network_configs((user_id, device_id), ListNetworkProps::All)
            .await
            .unwrap();
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].network_instance_id, network_ids[1].to_string());

        // Crash after the last intent disappears: generated rows are gone in
        // the same transaction, and the registered offline device is republished.
        service
            .db
            .delete_central_network_intent(user_id, network_ids[1])
            .await
            .unwrap();
        restarted.reconcile_all().await.unwrap();
        assert!(
            service
                .db
                .list_network_configs((user_id, device_id), ListNetworkProps::All)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            service
                .db
                .get_managed_config_revision((user_id, device_id))
                .await
                .unwrap()
                .unwrap()
                .starts_with("central:")
        );
    }

    #[tokio::test]
    async fn removing_member_revokes_published_credentials_and_clears_its_configs() {
        use vela_core::management::remote_client::{
            ListNetworkProps, PersistentConfig as _, Storage as _,
        };
        let (service, user_id, _) = service().await;
        let permanent = Uuid::new_v4();
        let temporary = Uuid::new_v4();
        for device_id in [permanent, temporary] {
            register_device(&service, user_id, device_id).await;
        }
        let mut settings = standalone_settings();
        settings.secure_mode = true;
        let network = service
            .create_network(user_id, settings, None)
            .await
            .unwrap();
        let network_id = Uuid::parse_str(&network.network_id).unwrap();
        for (device_id, is_temporary) in [(permanent, false), (temporary, true)] {
            service
                .add_members(
                    user_id,
                    network_id,
                    AddMembersReq {
                        device_ids: vec![device_id.to_string()],
                        temporary: is_temporary,
                        ttl_seconds: None,
                    },
                )
                .await
                .unwrap();
        }
        let before = service
            .db
            .get_network_config((user_id, permanent), &network_id.to_string())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            before
                .get_network_config()
                .unwrap()
                .managed_credentials
                .len(),
            1
        );
        service
            .remove_member(user_id, network_id, temporary)
            .await
            .unwrap();
        let after = service
            .db
            .get_network_config((user_id, permanent), &network_id.to_string())
            .await
            .unwrap()
            .unwrap();
        assert!(
            after
                .get_network_config()
                .unwrap()
                .managed_credentials
                .is_empty()
        );
        assert!(
            service
                .db
                .list_network_configs((user_id, temporary), ListNetworkProps::All)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn standalone_proxy_plane_works_without_any_mesh_network() {
        let (service, user_id, _) = service().await;
        let client_dev = Uuid::new_v4();
        let exit_dev = Uuid::new_v4();
        register_device(&service, user_id, client_dev).await;
        register_device(&service, user_id, exit_dev).await;

        assert!(service.list_networks(user_id).await.unwrap().is_empty());

        // 1. Declare exit_dev as a standalone proxy exit (no mesh network membership!).
        let created_exit = service
            .upsert_proxy_exit(
                user_id,
                UpsertProxyExitReq {
                    device_id: exit_dev.to_string(),
                    name: Some("tw-exit".to_owned()),
                    enabled: Some(true),
                    proxy_exit: ProxyExitUpdateReq {
                        region: Some("TW".to_owned()),
                        public_endpoints: Some(vec!["203.0.113.10:443".to_owned()]),
                        isolation: Some(ProxyIsolationMode::ProxyOnly),
                        ..Default::default()
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(created_exit.virtual_ipv4, "100.127.0.10");
        assert!(!created_exit.proxy_exit.reality_public_key.is_empty());
        assert!(!created_exit.proxy_exit.reality_short_id.is_empty());

        // 2. Enable client_dev as a standalone proxy client (still 0 mesh networks!).
        let enabled_client = service
            .set_proxy_client_enabled(user_id, client_dev, true)
            .await
            .unwrap();
        assert!(enabled_client.proxy_enabled);
        assert_eq!(enabled_client.virtual_ipv4.as_deref(), Some("100.127.1.1"));

        // Confirm exit_dev cannot simultaneously become a proxy client.
        assert!(
            service
                .set_proxy_client_enabled(user_id, exit_dev, true)
                .await
                .is_err()
        );

        // Verify standalone proxy plane configs were published to BOTH devices despite 0 mesh networks!
        use vela_core::management::remote_client::{ListNetworkProps, Storage as _};
        let exit_cfgs = service
            .db
            .list_network_configs((user_id, exit_dev), ListNetworkProps::All)
            .await
            .unwrap();
        assert_eq!(exit_cfgs.len(), 1);
        let client_cfgs = service
            .db
            .list_network_configs((user_id, client_dev), ListNetworkProps::All)
            .await
            .unwrap();
        assert_eq!(client_cfgs.len(), 1);

        // 3. Verify tenant-level proxy policy auto-merges standalone native exit + external provider.
        let mut view = service.get_proxy_policy(user_id).await.unwrap();
        assert!(!view.policy.enabled);
        assert!(view.policy.endpoints.iter().any(|e| {
            e.kind == vela_routing::OutboundKind::VelaNative
                && e.region == "TW"
                && e.native_peer_ip == Some("100.127.0.10".parse().unwrap())
        }));

        view.policy.enabled = true;
        view.policy.mode = vela_routing::RoutingMode::SmartRule;
        let saved = service
            .update_proxy_policy(user_id, view.policy)
            .await
            .unwrap();
        assert!(saved.policy.enabled);
        assert!(!saved.revision_sha256.is_empty());

        let mut prov = ExternalProxyProviderRecord {
            id: "prov-test".to_owned(),
            name: "test-sub".to_owned(),
            url: "https://example.invalid/sub.yaml".to_owned(),
            format: "clash".to_owned(),
            update_interval_secs: 3600,
            include_regex: None,
            exclude_regex: Some("免费".to_owned()),
            enabled: true,
            last_sync_unix: Some(1_700_000_000),
            last_error: None,
            content_sha256: Some("abc".to_owned()),
            cached_endpoints: vec![vela_routing::OutboundEndpointSpec {
                id: "hk-ext".to_owned(),
                name: "HK Airport".to_owned(),
                kind: vela_routing::OutboundKind::External,
                region: "HK".to_owned(),
                tags: vec!["hk".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: None,
                weight: 1,
                enabled: true,
            }],
        };
        prov = service
            .upsert_external_provider(user_id, prov)
            .await
            .unwrap();
        assert_eq!(prov.id, "prov-test");

        let runtime = service.query_proxy_runtime(user_id, None).await.unwrap();
        assert!(runtime.enabled);
        assert_eq!(runtime.mode, "smart_rule");
        assert!(
            runtime
                .endpoints
                .iter()
                .any(|e| e.kind == "vela_native" && e.region == "TW")
        );
        assert!(
            runtime
                .endpoints
                .iter()
                .any(|e| e.kind == "external" && e.region == "HK")
        );
        assert!(
            runtime
                .groups
                .iter()
                .any(|g| g.name == "PROXY" && g.candidates.len() == 2)
        );
        assert!(service.list_networks(user_id).await.unwrap().is_empty());
    }
}
