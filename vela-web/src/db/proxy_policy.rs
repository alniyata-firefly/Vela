//! SQLite persistence for the tenant-scoped standalone proxy plane:
//! - `proxy_plane_configs`: hidden proxy-plane transport identity + `ProxyPolicyBundle`
//! - `proxy_exits`: standalone native Vela proxy exit devices (decoupled from mesh networks)
//! - `proxy_clients`: devices authorized to enable the standalone proxy plane
//! - `proxy_providers`: external Clash / sing-box subscription providers

use std::collections::HashSet;

use base64::Engine as _;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vela_routing::{OutboundEndpointSpec, ProxyPolicyBundle};

use crate::central_network::model::ProxyExitSpec;

use super::{Db, UserIdInDb, sqlx_db_error};

#[derive(Clone, Debug)]
pub struct ProxyPlaneConfigRecord {
    pub plane_instance_id: Uuid,
    pub plane_network_name: String,
    pub plane_network_secret: String,
    pub policy: ProxyPolicyBundle,
    pub revision_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyExitRecord {
    pub device_id: String,
    pub name: String,
    pub region: String,
    pub virtual_ipv4: String,
    pub spec: ProxyExitSpec,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyClientRecord {
    pub device_id: String,
    pub virtual_ipv4: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalProxyProviderRecord {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default = "default_interval")]
    pub update_interval_secs: u64,
    #[serde(default)]
    pub include_regex: Option<String>,
    #[serde(default)]
    pub exclude_regex: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub last_sync_unix: Option<i64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub content_sha256: Option<String>,
    #[serde(default)]
    pub cached_endpoints: Vec<OutboundEndpointSpec>,
}

fn default_format() -> String {
    "auto".to_owned()
}
fn default_interval() -> u64 {
    86_400
}
fn default_true() -> bool {
    true
}

fn generate_plane_secret() -> String {
    let mut raw = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

impl Db {
    pub async fn load_proxy_plane_optional(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Option<ProxyPlaneConfigRecord>, sea_orm::DbErr> {
        let row: Option<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT plane_instance_id, plane_network_name, plane_network_secret, \
                    policy_json, revision_sha256 \
             FROM proxy_plane_configs WHERE user_id = ?",
        )
        .bind(user_id)
        .fetch_optional(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        let Some((inst_str, net_name, net_secret, policy_json, revision_sha256)) = row else {
            return Ok(None);
        };
        let plane_instance_id = Uuid::parse_str(&inst_str)
            .map_err(|e| sea_orm::DbErr::Custom(format!("invalid plane_instance_id: {e}")))?;
        let policy: ProxyPolicyBundle = serde_json::from_str(&policy_json)
            .map_err(|e| sea_orm::DbErr::Json(format!("invalid proxy policy JSON: {e}")))?;
        Ok(Some(ProxyPlaneConfigRecord {
            plane_instance_id,
            plane_network_name: net_name,
            plane_network_secret: net_secret,
            policy,
            revision_sha256,
        }))
    }

    pub async fn load_or_init_proxy_plane(
        &self,
        user_id: UserIdInDb,
        default_policy: impl FnOnce() -> ProxyPolicyBundle,
    ) -> Result<ProxyPlaneConfigRecord, sea_orm::DbErr> {
        if let Some(existing) = self.load_proxy_plane_optional(user_id).await? {
            return Ok(existing);
        }
        let plane_instance_id = Uuid::new_v4();
        let short = plane_instance_id.simple().to_string();
        let plane_network_name = format!("vela-proxy-{}", &short[..12]);
        let plane_network_secret = generate_plane_secret();
        let policy = default_policy();
        let revision_sha256 = policy.revision_sha256();
        let policy_json =
            serde_json::to_string(&policy).map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT OR IGNORE INTO proxy_plane_configs (
                user_id, plane_instance_id, plane_network_name, plane_network_secret,
                policy_json, revision_sha256, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(user_id)
        .bind(plane_instance_id.to_string())
        .bind(&plane_network_name)
        .bind(&plane_network_secret)
        .bind(&policy_json)
        .bind(&revision_sha256)
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        self.load_proxy_plane_optional(user_id)
            .await?
            .ok_or_else(|| sea_orm::DbErr::Custom("proxy plane config init vanished".into()))
    }

    pub async fn save_proxy_plane_policy(
        &self,
        user_id: UserIdInDb,
        bundle: &ProxyPolicyBundle,
    ) -> Result<String, sea_orm::DbErr> {
        let _ = self
            .load_or_init_proxy_plane(user_id, || bundle.clone())
            .await?;
        let rev = bundle.revision_sha256();
        let json =
            serde_json::to_string(bundle).map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            UPDATE proxy_plane_configs
            SET policy_json = ?, revision_sha256 = ?, update_time = ?
            WHERE user_id = ?
            "#,
        )
        .bind(json)
        .bind(&rev)
        .bind(now)
        .bind(user_id)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(rev)
    }

    pub async fn list_proxy_exits(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<ProxyExitRecord>, sea_orm::DbErr> {
        type Row = (String, String, String, String, String, bool);
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT device_id, name, region, virtual_ipv4, proxy_exit_config, enabled
            FROM proxy_exits
            WHERE user_id = ?
            ORDER BY name, device_id
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?;

        rows.into_iter()
            .map(
                |(device_id, name, region, virtual_ipv4, config_json, enabled)| {
                    let mut spec: ProxyExitSpec =
                        serde_json::from_str(&config_json).map_err(|e| {
                            sea_orm::DbErr::Json(format!("invalid proxy_exit_config JSON: {e}"))
                        })?;
                    if spec.region.is_empty() && !region.is_empty() {
                        spec.region = region.clone();
                    }
                    let effective_region = if !spec.region.is_empty() {
                        spec.region.clone()
                    } else {
                        region
                    };
                    Ok(ProxyExitRecord {
                        device_id,
                        name,
                        region: effective_region,
                        virtual_ipv4,
                        spec,
                        enabled,
                    })
                },
            )
            .collect()
    }

    pub async fn get_proxy_exit(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
    ) -> Result<Option<ProxyExitRecord>, sea_orm::DbErr> {
        Ok(self
            .list_proxy_exits(user_id)
            .await?
            .into_iter()
            .find(|e| e.device_id == device_id))
    }

    pub async fn allocate_proxy_exit_ipv4(
        &self,
        user_id: UserIdInDb,
    ) -> Result<String, sea_orm::DbErr> {
        let used: HashSet<String> = sqlx::query_scalar(
            "SELECT virtual_ipv4 FROM proxy_exits WHERE user_id = ? \
             UNION SELECT virtual_ipv4 FROM proxy_clients WHERE user_id = ?",
        )
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?
        .into_iter()
        .collect();
        for host in 10u8..=250u8 {
            let candidate = format!("100.127.0.{host}");
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(sea_orm::DbErr::Custom(
            "proxy exit IPv4 address pool exhausted".into(),
        ))
    }

    pub async fn allocate_proxy_client_ipv4(
        &self,
        user_id: UserIdInDb,
    ) -> Result<String, sea_orm::DbErr> {
        let used: HashSet<String> = sqlx::query_scalar(
            "SELECT virtual_ipv4 FROM proxy_exits WHERE user_id = ? \
             UNION SELECT virtual_ipv4 FROM proxy_clients WHERE user_id = ?",
        )
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?
        .into_iter()
        .collect();
        for third in 1u8..=254u8 {
            for fourth in 1u8..=254u8 {
                let candidate = format!("100.127.{third}.{fourth}");
                if !used.contains(&candidate) {
                    return Ok(candidate);
                }
            }
        }
        Err(sea_orm::DbErr::Custom(
            "proxy client IPv4 address pool exhausted".into(),
        ))
    }

    pub async fn upsert_proxy_exit(
        &self,
        user_id: UserIdInDb,
        exit: &ProxyExitRecord,
    ) -> Result<(), sea_orm::DbErr> {
        let config_json =
            serde_json::to_string(&exit.spec).map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT INTO proxy_exits (
                user_id, device_id, name, region, virtual_ipv4, proxy_exit_config,
                enabled, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, device_id) DO UPDATE SET
                name = excluded.name,
                region = excluded.region,
                virtual_ipv4 = excluded.virtual_ipv4,
                proxy_exit_config = excluded.proxy_exit_config,
                enabled = excluded.enabled,
                update_time = excluded.update_time
            "#,
        )
        .bind(user_id)
        .bind(&exit.device_id)
        .bind(&exit.name)
        .bind(&exit.region)
        .bind(&exit.virtual_ipv4)
        .bind(config_json)
        .bind(exit.enabled)
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        // A device acting as a proxy exit cannot simultaneously be a proxy client.
        sqlx::query("DELETE FROM proxy_clients WHERE user_id = ? AND device_id = ?")
            .bind(user_id)
            .bind(&exit.device_id)
            .execute(&self.db)
            .await
            .map_err(sqlx_db_error)?;
        Ok(())
    }

    pub async fn delete_proxy_exit(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
    ) -> Result<bool, sea_orm::DbErr> {
        let res = sqlx::query("DELETE FROM proxy_exits WHERE user_id = ? AND device_id = ?")
            .bind(user_id)
            .bind(device_id)
            .execute(&self.db)
            .await
            .map_err(sqlx_db_error)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_proxy_clients(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<ProxyClientRecord>, sea_orm::DbErr> {
        let rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT device_id, virtual_ipv4, enabled FROM proxy_clients \
             WHERE user_id = ? ORDER BY device_id",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(rows
            .into_iter()
            .map(|(device_id, virtual_ipv4, enabled)| ProxyClientRecord {
                device_id,
                virtual_ipv4,
                enabled,
            })
            .collect())
    }

    pub async fn set_proxy_client_enabled(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
        enabled: bool,
    ) -> Result<ProxyClientRecord, sea_orm::DbErr> {
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT virtual_ipv4 FROM proxy_clients WHERE user_id = ? AND device_id = ?",
        )
        .bind(user_id)
        .bind(device_id)
        .fetch_optional(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        let virtual_ipv4 = match existing {
            Some((ip,)) => ip,
            None => self.allocate_proxy_client_ipv4(user_id).await?,
        };
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT INTO proxy_clients (
                user_id, device_id, virtual_ipv4, enabled, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, device_id) DO UPDATE SET
                enabled = excluded.enabled,
                update_time = excluded.update_time
            "#,
        )
        .bind(user_id)
        .bind(device_id)
        .bind(&virtual_ipv4)
        .bind(enabled)
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(ProxyClientRecord {
            device_id: device_id.to_owned(),
            virtual_ipv4,
            enabled,
        })
    }

    pub async fn list_proxy_providers(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<ExternalProxyProviderRecord>, sea_orm::DbErr> {
        type Row = (
            String,
            String,
            String,
            String,
            i64,
            Option<String>,
            Option<String>,
            bool,
            Option<i64>,
            Option<String>,
            Option<String>,
            String,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, name, url, format, update_interval_secs, include_regex, exclude_regex,
                enabled, last_sync_unix, last_error, content_sha256, cached_endpoints_json
            FROM proxy_providers
            WHERE user_id = ?
            ORDER BY name, id
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?;

        rows.into_iter()
            .map(
                |(
                    id,
                    name,
                    url,
                    format,
                    update_interval_secs,
                    include_regex,
                    exclude_regex,
                    enabled,
                    last_sync_unix,
                    last_error,
                    content_sha256,
                    cached_endpoints_json,
                )| {
                    let cached_endpoints: Vec<OutboundEndpointSpec> =
                        serde_json::from_str(&cached_endpoints_json).unwrap_or_default();
                    Ok(ExternalProxyProviderRecord {
                        id,
                        name,
                        url,
                        format,
                        update_interval_secs: update_interval_secs.max(60) as u64,
                        include_regex,
                        exclude_regex,
                        enabled,
                        last_sync_unix,
                        last_error,
                        content_sha256,
                        cached_endpoints,
                    })
                },
            )
            .collect()
    }

    pub async fn upsert_proxy_provider(
        &self,
        user_id: UserIdInDb,
        provider: &ExternalProxyProviderRecord,
    ) -> Result<(), sea_orm::DbErr> {
        let endpoints_json = serde_json::to_string(&provider.cached_endpoints)
            .map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT INTO proxy_providers (
                user_id, id, name, url, format, update_interval_secs,
                include_regex, exclude_regex, enabled, last_sync_unix, last_error,
                content_sha256, cached_endpoints_json, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, id) DO UPDATE SET
                name = excluded.name,
                url = excluded.url,
                format = excluded.format,
                update_interval_secs = excluded.update_interval_secs,
                include_regex = excluded.include_regex,
                exclude_regex = excluded.exclude_regex,
                enabled = excluded.enabled,
                last_sync_unix = excluded.last_sync_unix,
                last_error = excluded.last_error,
                content_sha256 = excluded.content_sha256,
                cached_endpoints_json = excluded.cached_endpoints_json,
                update_time = excluded.update_time
            "#,
        )
        .bind(user_id)
        .bind(&provider.id)
        .bind(&provider.name)
        .bind(&provider.url)
        .bind(&provider.format)
        .bind(provider.update_interval_secs as i64)
        .bind(&provider.include_regex)
        .bind(&provider.exclude_regex)
        .bind(provider.enabled)
        .bind(provider.last_sync_unix)
        .bind(&provider.last_error)
        .bind(&provider.content_sha256)
        .bind(endpoints_json)
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(())
    }

    pub async fn delete_proxy_provider(
        &self,
        user_id: UserIdInDb,
        provider_id: &str,
    ) -> Result<bool, sea_orm::DbErr> {
        let res = sqlx::query("DELETE FROM proxy_providers WHERE user_id = ? AND id = ?")
            .bind(user_id)
            .bind(provider_id)
            .execute(&self.db)
            .await
            .map_err(sqlx_db_error)?;
        Ok(res.rows_affected() > 0)
    }
}
