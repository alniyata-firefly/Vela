use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::Path,
    http::StatusCode,
    routing::{delete, get, patch},
};
use uuid::Uuid;

use super::{AppStateInner, Error, HttpHandleError, authed_user_id, users::AuthSession};
use crate::central_network::{
    model::AclPolicy,
    service::{
        AddMembersReq, CentralNetworkService, CentralNetworkServiceError, GenerateCredentialReq,
        MemberInfo, MembersView, NetworkCredentialInfo, NetworkDetail, NetworkSettings,
        NetworkSummary, UpdateCredentialReq, UpdateMemberReq, UpdateNetworkReq,
    },
};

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

    #[tokio::test]
    async fn removed_controller_proxy_control_routes_all_return_404_on_http_router() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt as _;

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
        let service = Arc::new(CentralNetworkService::new(db, manager.clone()));
        let app = CentralNetworkApi::build_route()
            .layer(Extension(service))
            .with_state(manager);

        let id = Uuid::new_v4();
        let removed_cases = [
            // Retired global proxy plane routes
            ("GET", "/api/v1/proxy/policy".to_owned()),
            ("PUT", "/api/v1/proxy/policy".to_owned()),
            ("GET", "/api/v1/proxy/runtime".to_owned()),
            ("POST", "/api/v1/proxy/groups/PROXY/select".to_owned()),
            ("POST", "/api/v1/proxy/probe".to_owned()),
            ("GET", "/api/v1/proxy/exits".to_owned()),
            ("POST", "/api/v1/proxy/exits".to_owned()),
            ("PATCH", format!("/api/v1/proxy/exits/{id}")),
            ("DELETE", format!("/api/v1/proxy/exits/{id}")),
            ("GET", "/api/v1/proxy/clients".to_owned()),
            ("PUT", format!("/api/v1/proxy/clients/{id}")),
            ("GET", "/api/v1/proxy/providers".to_owned()),
            ("POST", "/api/v1/proxy/providers".to_owned()),
            ("DELETE", format!("/api/v1/proxy/providers/{id}")),
            ("POST", format!("/api/v1/proxy/providers/{id}/sync")),
            // Removed controller proxy policy, template, ruleset-cache, rule-testing, and device control routes
            ("GET", "/api/v1/proxy/templates".to_owned()),
            ("POST", "/api/v1/proxy/templates".to_owned()),
            ("GET", format!("/api/v1/proxy/templates/{id}")),
            ("PUT", format!("/api/v1/proxy/templates/{id}")),
            ("DELETE", format!("/api/v1/proxy/templates/{id}")),
            ("POST", "/api/v1/proxy/parse-rules".to_owned()),
            ("GET", "/api/v1/proxy/ruleset-cache".to_owned()),
            ("POST", "/api/v1/proxy/ruleset-cache/refresh".to_owned()),
            ("POST", "/api/v1/proxy/test-rule".to_owned()),
            ("GET", format!("/api/v1/devices/{id}/proxy-policy")),
            ("PUT", format!("/api/v1/devices/{id}/proxy-policy")),
            ("DELETE", format!("/api/v1/devices/{id}/proxy-policy")),
            ("POST", format!("/api/v1/devices/{id}/proxy-policy/refresh")),
            ("POST", format!("/api/v1/devices/{id}/proxy-import")),
            ("GET", format!("/api/v1/devices/{id}/proxy-runtime")),
            ("POST", format!("/api/v1/devices/{id}/proxy-probe")),
            (
                "POST",
                format!("/api/v1/devices/{id}/proxy-groups/PROXY/select"),
            ),
        ];
        for (method, uri) in removed_cases {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "removed controller proxy route {method} {uri} must return 404"
            );
        }

        // Gateway info route still responds 200 OK.
        let gw_info = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/networks/gateway-info")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(gw_info.status(), StatusCode::OK);
    }
}
