use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::Path,
    http::StatusCode,
    routing::{delete, get, patch, post, put},
};
use uuid::Uuid;

use super::{AppStateInner, Error, HttpHandleError, authed_user_id, users::AuthSession};
use crate::central_network::{
    model::{AclPolicy, ProxyPolicyBundle},
    service::{
        AddMembersReq, CentralNetworkService, CentralNetworkServiceError, GenerateCredentialReq,
        MemberInfo, MembersView, NetworkCredentialInfo, NetworkDetail, NetworkSettings,
        NetworkSummary, ProxyClientDeviceView, ProxyEndpointRuntimeDto, ProxyPolicyView,
        ProxyRuntimeView, SelectProxyGroupReq, SetProxyClientReq, StandaloneProxyExitView,
        TriggerProxyProbeReq, UpdateCredentialReq, UpdateMemberReq, UpdateNetworkReq,
        UpdateProxyExitReq, UpsertProxyExitReq,
    },
};
use crate::db::ExternalProxyProviderRecord;

type Service = Extension<Arc<CentralNetworkService>>;

pub(super) fn convert_error(error: CentralNetworkServiceError) -> HttpHandleError {
    let status = match error {
        CentralNetworkServiceError::Invalid(_) => StatusCode::BAD_REQUEST,
        CentralNetworkServiceError::NotFound(_) => StatusCode::NOT_FOUND,
        CentralNetworkServiceError::Conflict(_) => StatusCode::CONFLICT,
        CentralNetworkServiceError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(Error {
            message: error.to_string(),
            code: None,
            current_config_revision: None,
        }),
    )
}

#[derive(Debug, serde::Deserialize)]
struct CreateNetworkJsonReq {
    settings: NetworkSettings,
    network_secret: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct ListNetworksJsonResp {
    networks: Vec<NetworkSummary>,
}

#[derive(Debug, serde::Serialize)]
struct ListCredentialsJsonResp {
    credentials: Vec<NetworkCredentialInfo>,
}

#[derive(Debug, serde::Deserialize)]
struct SetMemberConfigJsonReq {
    config: vela::common::config::NetworkConfig,
}

#[derive(Debug, serde::Serialize)]
struct AclPolicyInfo {
    policy: AclPolicy,
}

#[derive(Debug, serde::Serialize)]
struct GatewayInfoJsonResp {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    peer_urls: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shared_listeners: Vec<String>,
    relay_data: bool,
}

pub struct CentralNetworkApi;

impl CentralNetworkApi {
    async fn list_networks(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<ListNetworksJsonResp>, HttpHandleError> {
        let networks = service
            .list_networks(authed_user_id(&auth).await?)
            .await
            .map_err(convert_error)?;
        Ok(Json(ListNetworksJsonResp { networks }))
    }

    async fn create_network(
        auth: AuthSession,
        Extension(service): Service,
        Json(request): Json<CreateNetworkJsonReq>,
    ) -> Result<Json<NetworkDetail>, HttpHandleError> {
        service
            .create_network(
                authed_user_id(&auth).await?,
                request.settings,
                request.network_secret,
            )
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn get_network(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
    ) -> Result<Json<NetworkDetail>, HttpHandleError> {
        service
            .get_network(authed_user_id(&auth).await?, network_id)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn update_network(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
        Json(request): Json<UpdateNetworkReq>,
    ) -> Result<Json<NetworkDetail>, HttpHandleError> {
        service
            .update_network(authed_user_id(&auth).await?, network_id, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn delete_network(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .delete_network(authed_user_id(&auth).await?, network_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn list_members(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
    ) -> Result<Json<MembersView>, HttpHandleError> {
        service
            .list_members(authed_user_id(&auth).await?, network_id)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn add_members(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
        Json(request): Json<AddMembersReq>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .add_members(authed_user_id(&auth).await?, network_id, request)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn update_member(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, device_id)): Path<(Uuid, Uuid)>,
        Json(request): Json<UpdateMemberReq>,
    ) -> Result<Json<MemberInfo>, HttpHandleError> {
        service
            .update_member(authed_user_id(&auth).await?, network_id, device_id, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn remove_member(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, device_id)): Path<(Uuid, Uuid)>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .remove_member(authed_user_id(&auth).await?, network_id, device_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn get_member_config(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, device_id)): Path<(Uuid, Uuid)>,
    ) -> Result<Json<vela::common::config::NetworkConfig>, HttpHandleError> {
        service
            .get_member_config(authed_user_id(&auth).await?, network_id, device_id)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn set_member_config(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, device_id)): Path<(Uuid, Uuid)>,
        Json(request): Json<SetMemberConfigJsonReq>,
    ) -> Result<Json<MemberInfo>, HttpHandleError> {
        service
            .set_member_config(
                authed_user_id(&auth).await?,
                network_id,
                device_id,
                request.config,
            )
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn clear_member_config(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, device_id)): Path<(Uuid, Uuid)>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .clear_member_config(authed_user_id(&auth).await?, network_id, device_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn get_acl_policy(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
    ) -> Result<Json<AclPolicyInfo>, HttpHandleError> {
        let policy = service
            .get_acl_policy(authed_user_id(&auth).await?, network_id)
            .await
            .map_err(convert_error)?;
        Ok(Json(AclPolicyInfo { policy }))
    }

    async fn update_acl_policy(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
        Json(policy): Json<AclPolicy>,
    ) -> Result<Json<AclPolicyInfo>, HttpHandleError> {
        let policy = service
            .update_acl_policy(authed_user_id(&auth).await?, network_id, policy)
            .await
            .map_err(convert_error)?;
        Ok(Json(AclPolicyInfo { policy }))
    }

    async fn list_credentials(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
    ) -> Result<Json<ListCredentialsJsonResp>, HttpHandleError> {
        let credentials = service
            .list_credentials(authed_user_id(&auth).await?, network_id)
            .await
            .map_err(convert_error)?;
        Ok(Json(ListCredentialsJsonResp { credentials }))
    }

    async fn generate_credential(
        auth: AuthSession,
        Extension(service): Service,
        Path(network_id): Path<Uuid>,
        Json(request): Json<GenerateCredentialReq>,
    ) -> Result<Json<NetworkCredentialInfo>, HttpHandleError> {
        service
            .generate_credential(authed_user_id(&auth).await?, network_id, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn update_credential(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, credential_id)): Path<(Uuid, String)>,
        Json(request): Json<UpdateCredentialReq>,
    ) -> Result<Json<NetworkCredentialInfo>, HttpHandleError> {
        service
            .update_credential(
                authed_user_id(&auth).await?,
                network_id,
                &credential_id,
                request,
            )
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn revoke_credential(
        auth: AuthSession,
        Extension(service): Service,
        Path((network_id, credential_id)): Path<(Uuid, String)>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .revoke_credential(authed_user_id(&auth).await?, network_id, &credential_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn gateway_info(Extension(service): Service) -> Json<GatewayInfoJsonResp> {
        let config = service.gateway_config();
        Json(GatewayInfoJsonResp {
            enabled: config.is_some(),
            peer_url: config.map(|config| config.peer_url.clone()),
            peer_urls: config
                .map(|config| config.all_peer_urls())
                .unwrap_or_default(),
            shared_listeners: config
                .map(|config| config.shared_listeners())
                .unwrap_or_default(),
            relay_data: config.is_some_and(|config| config.relay_data),
        })
    }

    async fn get_proxy_policy(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<ProxyPolicyView>, HttpHandleError> {
        service
            .get_proxy_policy(authed_user_id(&auth).await?)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn update_proxy_policy(
        auth: AuthSession,
        Extension(service): Service,
        Json(policy): Json<ProxyPolicyBundle>,
    ) -> Result<Json<ProxyPolicyView>, HttpHandleError> {
        service
            .update_proxy_policy(authed_user_id(&auth).await?, policy)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn query_proxy_runtime(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<ProxyRuntimeView>, HttpHandleError> {
        service
            .query_proxy_runtime(authed_user_id(&auth).await?, None)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn select_proxy_group_target(
        auth: AuthSession,
        Extension(service): Service,
        Path(group_name): Path<String>,
        Json(request): Json<SelectProxyGroupReq>,
    ) -> Result<Json<serde_json::Value>, HttpHandleError> {
        let active_target = service
            .select_proxy_group_target(authed_user_id(&auth).await?, &group_name, request)
            .await
            .map_err(convert_error)?;
        Ok(Json(serde_json::json!({ "active_target": active_target })))
    }

    async fn trigger_proxy_probe(
        auth: AuthSession,
        Extension(service): Service,
        Json(request): Json<TriggerProxyProbeReq>,
    ) -> Result<Json<Vec<ProxyEndpointRuntimeDto>>, HttpHandleError> {
        service
            .trigger_proxy_probe(authed_user_id(&auth).await?, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn list_proxy_exits(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<Vec<StandaloneProxyExitView>>, HttpHandleError> {
        service
            .list_proxy_exits(authed_user_id(&auth).await?)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn upsert_proxy_exit(
        auth: AuthSession,
        Extension(service): Service,
        Json(request): Json<UpsertProxyExitReq>,
    ) -> Result<Json<StandaloneProxyExitView>, HttpHandleError> {
        service
            .upsert_proxy_exit(authed_user_id(&auth).await?, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn update_proxy_exit(
        auth: AuthSession,
        Extension(service): Service,
        Path(device_id): Path<Uuid>,
        Json(request): Json<UpdateProxyExitReq>,
    ) -> Result<Json<StandaloneProxyExitView>, HttpHandleError> {
        service
            .update_proxy_exit(authed_user_id(&auth).await?, device_id, request)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn delete_proxy_exit(
        auth: AuthSession,
        Extension(service): Service,
        Path(device_id): Path<Uuid>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .delete_proxy_exit(authed_user_id(&auth).await?, device_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn list_proxy_clients(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<Vec<ProxyClientDeviceView>>, HttpHandleError> {
        service
            .list_proxy_clients(authed_user_id(&auth).await?)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn set_proxy_client(
        auth: AuthSession,
        Extension(service): Service,
        Path(device_id): Path<Uuid>,
        Json(request): Json<SetProxyClientReq>,
    ) -> Result<Json<ProxyClientDeviceView>, HttpHandleError> {
        service
            .set_proxy_client_enabled(authed_user_id(&auth).await?, device_id, request.enabled)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn list_proxy_providers(
        auth: AuthSession,
        Extension(service): Service,
    ) -> Result<Json<Vec<ExternalProxyProviderRecord>>, HttpHandleError> {
        service
            .list_external_providers(authed_user_id(&auth).await?)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn upsert_proxy_provider(
        auth: AuthSession,
        Extension(service): Service,
        Json(provider): Json<ExternalProxyProviderRecord>,
    ) -> Result<Json<ExternalProxyProviderRecord>, HttpHandleError> {
        service
            .upsert_external_provider(authed_user_id(&auth).await?, provider)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    async fn delete_proxy_provider(
        auth: AuthSession,
        Extension(service): Service,
        Path(provider_id): Path<String>,
    ) -> Result<StatusCode, HttpHandleError> {
        service
            .delete_external_provider(authed_user_id(&auth).await?, &provider_id)
            .await
            .map_err(convert_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn sync_proxy_provider(
        auth: AuthSession,
        Extension(service): Service,
        Path(provider_id): Path<String>,
    ) -> Result<Json<ExternalProxyProviderRecord>, HttpHandleError> {
        service
            .sync_external_provider(authed_user_id(&auth).await?, &provider_id)
            .await
            .map(Json)
            .map_err(convert_error)
    }

    pub fn build_route() -> Router<AppStateInner> {
        Router::new()
            .route(
                "/api/v1/networks",
                get(Self::list_networks).post(Self::create_network),
            )
            .route("/api/v1/networks/gateway-info", get(Self::gateway_info))
            .route(
                "/api/v1/networks/{network-id}",
                get(Self::get_network)
                    .patch(Self::update_network)
                    .delete(Self::delete_network),
            )
            .route(
                "/api/v1/networks/{network-id}/acl-policy",
                get(Self::get_acl_policy).put(Self::update_acl_policy),
            )
            .route(
                "/api/v1/proxy/policy",
                get(Self::get_proxy_policy).put(Self::update_proxy_policy),
            )
            .route("/api/v1/proxy/runtime", get(Self::query_proxy_runtime))
            .route(
                "/api/v1/proxy/groups/{group-name}/select",
                post(Self::select_proxy_group_target),
            )
            .route("/api/v1/proxy/probe", post(Self::trigger_proxy_probe))
            .route(
                "/api/v1/proxy/exits",
                get(Self::list_proxy_exits).post(Self::upsert_proxy_exit),
            )
            .route(
                "/api/v1/proxy/exits/{device-id}",
                patch(Self::update_proxy_exit).delete(Self::delete_proxy_exit),
            )
            .route("/api/v1/proxy/clients", get(Self::list_proxy_clients))
            .route(
                "/api/v1/proxy/clients/{device-id}",
                put(Self::set_proxy_client),
            )
            .route(
                "/api/v1/proxy/providers",
                get(Self::list_proxy_providers).post(Self::upsert_proxy_provider),
            )
            .route(
                "/api/v1/proxy/providers/{provider-id}",
                delete(Self::delete_proxy_provider),
            )
            .route(
                "/api/v1/proxy/providers/{provider-id}/sync",
                post(Self::sync_proxy_provider),
            )
            .route(
                "/api/v1/networks/{network-id}/members",
                get(Self::list_members).post(Self::add_members),
            )
            .route(
                "/api/v1/networks/{network-id}/members/{device-id}",
                patch(Self::update_member).delete(Self::remove_member),
            )
            .route(
                "/api/v1/networks/{network-id}/members/{device-id}/config",
                get(Self::get_member_config)
                    .put(Self::set_member_config)
                    .delete(Self::clear_member_config),
            )
            .route(
                "/api/v1/networks/{network-id}/credentials",
                get(Self::list_credentials).post(Self::generate_credential),
            )
            .route(
                "/api/v1/networks/{network-id}/credentials/{credential-id}",
                delete(Self::revoke_credential).patch(Self::update_credential),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_errors_map_to_stable_http_statuses() {
        assert_eq!(
            convert_error(CentralNetworkServiceError::Invalid("x".into())).0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            convert_error(CentralNetworkServiceError::NotFound("x".into())).0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            convert_error(CentralNetworkServiceError::Conflict("x".into())).0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            convert_error(CentralNetworkServiceError::Database("x".into())).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn gateway_info_is_disabled_without_runtime_lifecycle() {
        let db = crate::db::Db::memory_db().await;
        let manager = Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            crate::client_manager::HeartbeatPolicy::default(),
            Arc::new(crate::FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        let service = Arc::new(CentralNetworkService::new(db, manager));
        let Json(info) = CentralNetworkApi::gateway_info(Extension(service)).await;
        assert!(!info.enabled);
        assert_eq!(info.peer_url, None);
        assert!(!info.relay_data);
    }

    #[tokio::test]
    async fn gateway_info_exposes_enabled_runtime_configuration() {
        let db = crate::db::Db::memory_db().await;
        let instances = Arc::new(
            crate::central_network::gateway::NetworkInstanceManager::new(
                crate::central_network::gateway::GatewayConfig::with_shared_listeners(
                    vec![
                        "udp://gateway.example:22020".to_owned(),
                        "tcp://gateway.example:22020".to_owned(),
                        "wss://gateway.example/et-ws".to_owned(),
                    ],
                    vec![
                        "udp://0.0.0.0:22020".to_owned(),
                        "tcp://0.0.0.0:22020".to_owned(),
                    ],
                    true,
                ),
            ),
        );
        let manager = Arc::new(crate::client_manager::ClientManager::new(
            db.clone(),
            None,
            crate::client_manager::HeartbeatPolicy::default(),
            Arc::new(crate::FeatureFlags::default()),
            Arc::new(crate::webhook::WebhookConfig::new(
                None, None, None, None, None,
            )),
        ));
        let service = Arc::new(CentralNetworkService::with_gateway(
            db,
            manager,
            Some(instances),
        ));

        let Json(info) = CentralNetworkApi::gateway_info(Extension(service)).await;

        assert!(info.enabled);
        assert_eq!(
            info.peer_url.as_deref(),
            Some("udp://gateway.example:22020")
        );
        assert_eq!(
            info.peer_urls,
            vec![
                "udp://gateway.example:22020".to_owned(),
                "tcp://gateway.example:22020".to_owned(),
                "wss://gateway.example/et-ws".to_owned(),
            ]
        );
        assert_eq!(
            info.shared_listeners,
            vec![
                "udp://0.0.0.0:22020".to_owned(),
                "tcp://0.0.0.0:22020".to_owned(),
            ]
        );
        assert!(info.relay_data);
    }
}
