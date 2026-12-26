//! SQLite persistence for per-network `ProxyPolicyBundle` and `ExternalProxyProvider` snapshots.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vela_routing::{OutboundEndpointSpec, ProxyPolicyBundle};

use super::{Db, UserIdInDb, sqlx_db_error};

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

impl Db {
    pub async fn load_network_proxy_policy(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<Option<(ProxyPolicyBundle, String)>, sea_orm::DbErr> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT policy_json, revision_sha256 FROM network_proxy_policies \
             WHERE user_id = ? AND network_id = ?",
        )
        .bind(user_id)
        .bind(network_id.to_string())
        .fetch_optional(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        let Some((json, rev)) = row else {
            return Ok(None);
        };
        let bundle: ProxyPolicyBundle = serde_json::from_str(&json)
            .map_err(|e| sea_orm::DbErr::Json(format!("invalid proxy policy JSON: {e}")))?;
        Ok(Some((bundle, rev)))
    }

    pub async fn save_network_proxy_policy(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        bundle: &ProxyPolicyBundle,
    ) -> Result<String, sea_orm::DbErr> {
        let rev = bundle.revision_sha256();
        let json = serde_json::to_string(bundle)
            .map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT INTO network_proxy_policies (
                user_id, network_id, policy_json, revision_sha256, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, network_id) DO UPDATE SET
                policy_json = excluded.policy_json,
                revision_sha256 = excluded.revision_sha256,
                update_time = excluded.update_time
            "#,
        )
        .bind(user_id)
        .bind(network_id.to_string())
        .bind(json)
        .bind(&rev)
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(rev)
    }

    pub async fn list_external_proxy_providers(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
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
            FROM external_proxy_providers
            WHERE user_id = ? AND network_id = ?
            ORDER BY name, id
            "#,
        )
        .bind(user_id)
        .bind(network_id.to_string())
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

    pub async fn upsert_external_proxy_provider(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        provider: &ExternalProxyProviderRecord,
    ) -> Result<(), sea_orm::DbErr> {
        let endpoints_json = serde_json::to_string(&provider.cached_endpoints)
            .map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
        let now = sqlx::types::chrono::Local::now().fixed_offset();
        sqlx::query(
            r#"
            INSERT INTO external_proxy_providers (
                user_id, network_id, id, name, url, format, update_interval_secs,
                include_regex, exclude_regex, enabled, last_sync_unix, last_error,
                content_sha256, cached_endpoints_json, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, network_id, id) DO UPDATE SET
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
        .bind(network_id.to_string())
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

    pub async fn delete_external_proxy_provider(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
        provider_id: &str,
    ) -> Result<bool, sea_orm::DbErr> {
        let res = sqlx::query(
            "DELETE FROM external_proxy_providers WHERE user_id = ? AND network_id = ? AND id = ?",
        )
        .bind(user_id)
        .bind(network_id.to_string())
        .bind(provider_id)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(res.rows_affected() > 0)
    }
}
