use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use base64::Engine as _;
use sha2::{Digest as _, Sha256};
use sqlx::Sqlite;
use uuid::Uuid;

use crate::central_network::{
    compiler::{CompileError, compile},
    model::{
        CentralNetworkIntent, CredentialGrant, NetworkCredentialIntent, NetworkMemberIntent,
        NetworkMode,
    },
};

use super::{Db, UserIdInDb, sqlx_db_error};

#[derive(Debug, thiserror::Error)]
pub(crate) enum CentralIntentError {
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error("database error: {0}")]
    Database(#[from] sea_orm::DbErr),
    #[error("invalid device id in central network intent: {0}")]
    InvalidDeviceId(String),
    #[error("invalid persisted central network intent: {0}")]
    InvalidStoredData(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CentralOwnedRuntimeConfig {
    pub instance_id: Uuid,
    pub network_name: String,
}

struct PreparedMember {
    id: String,
    device_id: Uuid,
    hostname: Option<String>,
    virtual_ipv4: Option<String>,
    allocated_ipv4: Option<String>,
    override_config: Option<String>,
    credential_id: Option<String>,
    acl_group_secret: Option<String>,
    role: String,
    proxy_exit_config: Option<String>,
}

struct PreparedCredential {
    id: String,
    secret: String,
    expiry_unix: i64,
    acl_groups: String,
    allow_relay: bool,
    allowed_proxy_cidrs: String,
    reusable: bool,
}

struct PreparedIntent {
    intent: CentralNetworkIntent,
    networking_method: &'static str,
    public_server_url: Option<String>,
    peer_urls: String,
    gateway_listeners: String,
    acl_policy: Option<String>,
    transport_config: String,
    members: Vec<PreparedMember>,
    credentials: Vec<PreparedCredential>,
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, CentralIntentError> {
    serde_json::to_string(value)
        .map_err(|error| CentralIntentError::Database(sea_orm::DbErr::Json(error.to_string())))
}

fn sqlx_context(context: &str, error: sqlx::Error) -> CentralIntentError {
    CentralIntentError::Database(sea_orm::DbErr::Custom(format!("{context}: {error}")))
}

fn prepare_intent(intent: CentralNetworkIntent) -> Result<PreparedIntent, CentralIntentError> {
    let compiled = compile(&intent)?;
    let (networking_method, public_server_url, raw_peer_urls, raw_gateway_listeners) =
        match &intent.mode {
            NetworkMode::PublicServer { url } => {
                ("PublicServer", Some(url.clone()), Vec::new(), Vec::new())
            }
            NetworkMode::Manual { peer_urls } => ("Manual", None, peer_urls.clone(), Vec::new()),
            NetworkMode::Standalone => ("Standalone", None, Vec::new(), Vec::new()),
            NetworkMode::Gateway {
                peer_urls,
                listeners,
            } => ("Gateway", None, peer_urls.clone(), listeners.clone()),
        };
    let compiled_by_member: HashMap<_, _> = compiled
        .members
        .iter()
        .map(|member| (member.member_id, member))
        .collect();
    let mut members = Vec::with_capacity(intent.members.len());
    for member in &intent.members {
        let device_id = Uuid::parse_str(&member.device_id)
            .map_err(|_| CentralIntentError::InvalidDeviceId(member.device_id.clone()))?;
        let compiled = compiled_by_member.get(&member.id).ok_or_else(|| {
            CentralIntentError::InvalidStoredData(format!("compiler omitted member {}", member.id))
        })?;
        members.push(PreparedMember {
            id: member.id.to_string(),
            device_id,
            hostname: member.hostname.clone(),
            virtual_ipv4: member.virtual_ipv4.clone(),
            allocated_ipv4: member
                .virtual_ipv4
                .is_none()
                .then(|| compiled.network_config.virtual_ipv4.clone())
                .flatten(),
            override_config: member.config_override.as_ref().map(json).transpose()?,
            credential_id: member.credential_id.clone(),
            acl_group_secret: member.acl_group_secret.clone(),
            role: member.role.as_str().to_owned(),
            proxy_exit_config: member.proxy_exit.as_ref().map(json).transpose()?,
        });
    }
    members.sort_by_key(|member| member.device_id);

    let mut credentials = Vec::with_capacity(intent.credentials.len());
    for credential in &intent.credentials {
        credentials.push(PreparedCredential {
            id: credential.id.clone(),
            secret: credential.secret.clone(),
            expiry_unix: credential.expiry_unix,
            acl_groups: json(&credential.grant.acl_groups)?,
            allow_relay: credential.grant.allow_relay,
            allowed_proxy_cidrs: json(&credential.grant.allowed_proxy_cidrs)?,
            reusable: credential.grant.reusable,
        });
    }
    credentials.sort_by(|left, right| left.id.cmp(&right.id));

    Ok(PreparedIntent {
        peer_urls: json(&raw_peer_urls)?,
        gateway_listeners: json(&raw_gateway_listeners)?,
        acl_policy: intent.acl_policy.as_ref().map(json).transpose()?,
        transport_config: json(&intent.transport)?,
        intent,
        networking_method,
        public_server_url,
        members,
        credentials,
    })
}

fn allowed_devices_for_exit(
    intent: &CentralNetworkIntent,
    exit_member: &NetworkMemberIntent,
) -> BTreeSet<String> {
    let Some(spec) = &exit_member.proxy_exit else {
        return BTreeSet::new();
    };
    let non_exit_ids: BTreeSet<String> = intent
        .members
        .iter()
        .filter(|member| {
            member.role != vela_routing::MemberRole::ProxyExit
                && member.device_id != exit_member.device_id
        })
        .map(|member| member.device_id.clone())
        .collect();
    if !spec.restrict_to_allowed_members {
        non_exit_ids
    } else {
        spec.allowed_member_device_ids
            .iter()
            .filter(|id| non_exit_ids.contains(id.as_str()))
            .cloned()
            .collect()
    }
}

/// Unified transactional exit-access revocation diff helper.
///
/// Computes `old_allowed(exit) \ new_allowed(exit)` for every `ProxyExit` member across
/// `old_intent` and `new_intent`:
/// - Whenever any device loses access to an exit that still exists in `new_intent`, automatically
///   rotates that exit's `reality_short_id` and increments `revocation_epoch`.
/// - Records revoked endpoint tombstones (`native:{network_id}:{exit_device_id}`) for revoked
///   devices and clears stale tombstones for newly/currently authorized devices.
/// - Advances `device_proxy_sync_states.sync_seq += 1` inside the SAME SQLite transaction for
///   every device in `old_members ∪ new_members`.
pub(crate) async fn apply_exit_access_revocation_diff_in_tx(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    network_id: Uuid,
    old_intent: Option<&CentralNetworkIntent>,
    mut new_intent: Option<&mut CentralNetworkIntent>,
) -> Result<Vec<Uuid>, CentralIntentError> {
    let old_members: BTreeSet<String> = old_intent
        .map(|intent| {
            intent
                .members
                .iter()
                .map(|member| member.device_id.clone())
                .collect()
        })
        .unwrap_or_default();
    let new_members: BTreeSet<String> = new_intent
        .as_deref()
        .map(|intent| {
            intent
                .members
                .iter()
                .map(|member| member.device_id.clone())
                .collect()
        })
        .unwrap_or_default();

    let old_exits: BTreeMap<
        String,
        (
            BTreeSet<String>,
            crate::central_network::model::ProxyExitSpec,
            Option<String>,
        ),
    > = old_intent
        .map(|intent| {
            intent
                .members
                .iter()
                .filter_map(|member| {
                    if member.role != vela_routing::MemberRole::ProxyExit {
                        return None;
                    }
                    let spec = member.proxy_exit.as_ref()?.clone();
                    Some((
                        member.device_id.clone(),
                        (
                            allowed_devices_for_exit(intent, member),
                            spec,
                            member.hostname.clone(),
                        ),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();

    let new_exits_snapshot: BTreeMap<
        String,
        (
            BTreeSet<String>,
            crate::central_network::model::ProxyExitSpec,
            Option<String>,
        ),
    > = new_intent
        .as_deref()
        .map(|intent| {
            intent
                .members
                .iter()
                .filter_map(|member| {
                    if member.role != vela_routing::MemberRole::ProxyExit {
                        return None;
                    }
                    let spec = member.proxy_exit.as_ref()?.clone();
                    Some((
                        member.device_id.clone(),
                        (
                            allowed_devices_for_exit(intent, member),
                            spec,
                            member.hostname.clone(),
                        ),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut revoked_by_device: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut authorized_by_device: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rotated_exits: BTreeMap<String, (String, u64)> = BTreeMap::new();

    for (exit_device_id, (old_allowed, old_spec, _)) in &old_exits {
        let new_allowed = new_exits_snapshot
            .get(exit_device_id)
            .map(|(allowed, _, _)| allowed);
        let revoked_devices: Vec<String> = old_allowed
            .iter()
            .filter(|dev| !new_allowed.is_some_and(|set| set.contains(*dev)))
            .cloned()
            .collect();
        if !revoked_devices.is_empty() {
            let endpoint_id = format!("native:{network_id}:{exit_device_id}");
            for revoked_dev in revoked_devices {
                revoked_by_device
                    .entry(revoked_dev)
                    .or_default()
                    .push(endpoint_id.clone());
            }
            if new_exits_snapshot.contains_key(exit_device_id) {
                rotated_exits.insert(
                    exit_device_id.clone(),
                    (old_spec.reality_short_id.clone(), old_spec.revocation_epoch),
                );
            }
        }
    }

    if let Some(intent) = new_intent.as_deref_mut() {
        for member in &mut intent.members {
            if member.role == vela_routing::MemberRole::ProxyExit
                && let Some((old_short_id, old_epoch)) = rotated_exits.get(&member.device_id)
                && let Some(spec) = &mut member.proxy_exit
            {
                spec.rotate_short_id_for_revocation(old_short_id, *old_epoch);
            }
        }
    }

    for (exit_device_id, (new_allowed, _, _)) in &new_exits_snapshot {
        let endpoint_id = format!("native:{network_id}:{exit_device_id}");
        for dev in new_allowed {
            authorized_by_device
                .entry(dev.clone())
                .or_default()
                .push(endpoint_id.clone());
        }
    }

    let members_changed = old_members != new_members;
    let network_deleted = old_intent.is_some() && new_intent.is_none();
    let exits_changed = old_exits != new_exits_snapshot || !rotated_exits.is_empty();
    let display_name_changed_with_exits = !new_exits_snapshot.is_empty()
        && old_intent.map(|intent| intent.display_name.as_str())
            != new_intent
                .as_deref()
                .map(|intent| intent.display_name.as_str());

    if !members_changed && !network_deleted && !exits_changed && !display_name_changed_with_exits {
        return Ok(Vec::new());
    }

    let affected_devices: BTreeSet<String> = old_members.union(&new_members).cloned().collect();
    if affected_devices.is_empty() {
        return Ok(Vec::new());
    }

    let authoritative_networks = [network_id.to_string()];
    let mut affected_uuids = Vec::with_capacity(affected_devices.len());
    for device_id in &affected_devices {
        let add_revoked = revoked_by_device
            .get(device_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let remove_revoked = authorized_by_device
            .get(device_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        super::proxy_policy::advance_device_proxy_sync_state_in_tx(
            transaction,
            user_id,
            device_id,
            &authoritative_networks,
            add_revoked,
            remove_revoked,
        )
        .await?;
        if let Ok(uuid) = Uuid::parse_str(device_id) {
            affected_uuids.push(uuid);
        }
    }

    Ok(affected_uuids)
}

pub(super) async fn remove_device_from_central_intents(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    device_id: Uuid,
) -> Result<Vec<Uuid>, CentralIntentError> {
    let network_ids = sqlx::query_scalar::<_, String>(
        r#"
        SELECT network_id
        FROM network_members
        WHERE user_id = ? AND device_id = ?
        ORDER BY network_id
        "#,
    )
    .bind(user_id)
    .bind(device_id.to_string())
    .fetch_all(&mut **transaction)
    .await
    .map_err(sqlx_db_error)?;
    let mut affected = BTreeSet::new();
    for network_id in network_ids {
        let network_id = Uuid::parse_str(&network_id).map_err(|_| {
            CentralIntentError::InvalidStoredData(format!("invalid network id {network_id}"))
        })?;
        let old_intent = load_intent(transaction, user_id, network_id)
            .await?
            .ok_or_else(|| {
                CentralIntentError::InvalidStoredData(format!(
                    "network {network_id} disappeared while deleting device {device_id}"
                ))
            })?;
        let mut new_intent = old_intent.clone();
        if !new_intent.remove_device(device_id) {
            continue;
        }
        let network_affected = apply_exit_access_revocation_diff_in_tx(
            transaction,
            user_id,
            network_id,
            Some(&old_intent),
            Some(&mut new_intent),
        )
        .await?;
        affected.extend(network_affected);
        let prepared = prepare_intent(new_intent)?;
        persist_intent(transaction, &prepared).await?;
    }
    Ok(affected.into_iter().collect())
}

impl Db {
    pub(crate) async fn publish_central_device_configs(
        &self,
        user_id: UserIdInDb,
        device_id: Uuid,
        configs: Vec<crate::webhook::ManagedNetworkConfig>,
    ) -> Result<(String, bool), CentralIntentError> {
        let mut transaction = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sqlx_db_error)?;
        let owned: HashSet<String> = sqlx::query_scalar(
            "SELECT network_id FROM network_members WHERE user_id = ? AND device_id = ?",
        )
        .bind(user_id)
        .bind(device_id.to_string())
        .fetch_all(&mut *transaction)
        .await
        .map_err(sqlx_db_error)?
        .into_iter()
        .collect();
        let stored: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT network_instance_id, network_config, disabled \
             FROM user_running_network_configs WHERE user_id = ? AND device_id = ? AND source = 'web'",
        )
        .bind(user_id).bind(device_id.to_string())
        .fetch_all(&mut *transaction).await.map_err(sqlx_db_error)?;
        let mut merged = BTreeMap::new();
        for (id, config, disabled) in stored {
            if !owned.contains(&id) {
                let config: serde_json::Value = serde_json::from_str(&config)
                    .map_err(|error| CentralIntentError::InvalidStoredData(error.to_string()))?;
                merged.insert(id, (config, disabled));
            }
        }
        for config in &configs {
            merged.insert(
                config.instance_id.clone(),
                (config.network_config.clone(), false),
            );
        }
        let revision = format!(
            "central:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(json(&merged)?.as_bytes()))
        );
        if super::read_managed_config_revision(&mut transaction, user_id, device_id)
            .await?
            .as_deref()
            == Some(&revision)
        {
            transaction.commit().await.map_err(sqlx_db_error)?;
            return Ok((revision, false));
        }
        // Keep direct rows, including their disabled state, unchanged. The
        // runtime Full reconcile reads the resulting combined Web snapshot.
        for instance_id in owned {
            if !merged.contains_key(&instance_id) {
                delete_member_config(
                    &mut transaction,
                    user_id,
                    &device_id.to_string(),
                    &instance_id,
                )
                .await?;
            }
        }
        for config in configs {
            let instance_id = Uuid::parse_str(&config.instance_id)
                .map_err(|error| CentralIntentError::InvalidStoredData(error.to_string()))?;
            if !super::upsert_network_config(
                &mut transaction,
                user_id,
                device_id,
                instance_id,
                &json(&config.network_config)?,
                vela::common::config::ConfigSource::Web,
                true,
            )
            .await?
            {
                return Err(CentralIntentError::InvalidStoredData(format!(
                    "central instance {instance_id} conflicts with a user-owned configuration"
                )));
            }
        }
        super::write_managed_config_revision(&mut transaction, user_id, device_id, &revision)
            .await?;
        transaction.commit().await.map_err(sqlx_db_error)?;
        Ok((revision, true))
    }

    pub(crate) async fn central_owned_runtime_configs(
        &self,
        user_id: UserIdInDb,
        device_id: Uuid,
    ) -> Result<Vec<CentralOwnedRuntimeConfig>, sea_orm::DbErr> {
        let rows = sqlx::query_as::<_, (String, String)>(
            r#"
            SELECT networks.id, networks.network_name
            FROM networks JOIN network_members
                ON networks.user_id = network_members.user_id
                AND networks.id = network_members.network_id
            WHERE network_members.user_id = ? AND network_members.device_id = ?
            ORDER BY networks.id
            "#,
        )
        .bind(user_id)
        .bind(device_id.to_string())
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        rows.into_iter()
            .map(|(instance_id, network_name)| {
                Ok(CentralOwnedRuntimeConfig {
                    instance_id: Uuid::parse_str(&instance_id).map_err(|_| {
                        sea_orm::DbErr::Custom("invalid central instance id".into())
                    })?,
                    network_name,
                })
            })
            .collect()
    }

    pub(crate) async fn save_central_network_intent(
        &self,
        intent: CentralNetworkIntent,
    ) -> Result<(), CentralIntentError> {
        let _ = self
            .save_central_network_intent_with_proxy_diff(intent)
            .await?;
        Ok(())
    }

    pub(crate) async fn save_central_network_intent_with_proxy_diff(
        &self,
        mut intent: CentralNetworkIntent,
    ) -> Result<Vec<Uuid>, CentralIntentError> {
        let mut transaction = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sqlx_db_error)?;
        let result = async {
            let old_intent = load_intent(&mut transaction, intent.user_id, intent.id).await?;
            let affected = apply_exit_access_revocation_diff_in_tx(
                &mut transaction,
                intent.user_id,
                intent.id,
                old_intent.as_ref(),
                Some(&mut intent),
            )
            .await?;
            let prepared = prepare_intent(intent)?;
            persist_intent(&mut transaction, &prepared).await?;
            Ok::<Vec<Uuid>, CentralIntentError>(affected)
        }
        .await;
        match result {
            Ok(affected) => {
                transaction.commit().await.map_err(sqlx_db_error)?;
                Ok(affected)
            }
            Err(error) => {
                transaction.rollback().await.map_err(sqlx_db_error)?;
                Err(error)
            }
        }
    }

    pub(crate) async fn load_central_network_intent(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<Option<CentralNetworkIntent>, CentralIntentError> {
        let mut transaction = self.db.begin().await.map_err(sqlx_db_error)?;
        let result = load_intent(&mut transaction, user_id, network_id).await;
        match result {
            Ok(intent) => {
                transaction.commit().await.map_err(sqlx_db_error)?;
                Ok(intent)
            }
            Err(error) => {
                transaction.rollback().await.map_err(sqlx_db_error)?;
                Err(error)
            }
        }
    }

    pub(crate) async fn delete_central_network_intent(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<(), CentralIntentError> {
        let _ = self
            .delete_central_network_intent_with_proxy_diff(user_id, network_id)
            .await?;
        Ok(())
    }

    pub(crate) async fn delete_central_network_intent_with_proxy_diff(
        &self,
        user_id: UserIdInDb,
        network_id: Uuid,
    ) -> Result<Vec<Uuid>, CentralIntentError> {
        let mut transaction = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sqlx_db_error)?;
        let result = async {
            let old_intent = load_intent(&mut transaction, user_id, network_id).await?;
            let affected = apply_exit_access_revocation_diff_in_tx(
                &mut transaction,
                user_id,
                network_id,
                old_intent.as_ref(),
                None,
            )
            .await?;
            remove_obsolete_member_configs(&mut transaction, user_id, network_id, &[]).await?;
            sqlx::query("DELETE FROM networks WHERE user_id = ? AND id = ?")
                .bind(user_id)
                .bind(network_id.to_string())
                .execute(&mut *transaction)
                .await
                .map_err(sqlx_db_error)?;
            Ok::<Vec<Uuid>, CentralIntentError>(affected)
        }
        .await;
        match result {
            Ok(affected) => {
                transaction.commit().await.map_err(sqlx_db_error)?;
                Ok(affected)
            }
            Err(error) => {
                transaction.rollback().await.map_err(sqlx_db_error)?;
                Err(error)
            }
        }
    }
}

async fn delete_member_config(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    device_id: &str,
    network_id: &str,
) -> Result<(), CentralIntentError> {
    sqlx::query("DELETE FROM user_running_network_configs WHERE user_id = ? AND device_id = ? AND network_instance_id = ? AND source = 'web'")
        .bind(user_id).bind(device_id).bind(network_id)
        .execute(&mut **transaction).await.map_err(sqlx_db_error)?;
    sqlx::query("DELETE FROM managed_config_revisions WHERE user_id = ? AND device_id = ?")
        .bind(user_id)
        .bind(device_id)
        .execute(&mut **transaction)
        .await
        .map_err(sqlx_db_error)?;
    Ok(())
}

async fn remove_obsolete_member_configs(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    network_id: Uuid,
    members: &[PreparedMember],
) -> Result<(), CentralIntentError> {
    let retained: HashSet<_> = members
        .iter()
        .map(|member| member.device_id.to_string())
        .collect();
    let previous: Vec<String> = sqlx::query_scalar(
        "SELECT device_id FROM network_members WHERE user_id = ? AND network_id = ?",
    )
    .bind(user_id)
    .bind(network_id.to_string())
    .fetch_all(&mut **transaction)
    .await
    .map_err(sqlx_db_error)?;
    for device_id in previous {
        if !retained.contains(&device_id) {
            delete_member_config(transaction, user_id, &device_id, &network_id.to_string()).await?;
        }
    }
    Ok(())
}

async fn persist_intent(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    prepared: &PreparedIntent,
) -> Result<(), CentralIntentError> {
    let now = sqlx::types::chrono::Local::now().fixed_offset();
    sqlx::query(
        r#"
        INSERT INTO networks (
            user_id, id, display_name, network_name, network_secret,
            networking_method, public_server_url, peer_urls, gateway_listeners, virtual_cidr,
            secure_mode, prefer_ipv6, acl_policy, transport_config, create_time, update_time
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, id) DO UPDATE SET
            display_name = excluded.display_name,
            network_name = excluded.network_name,
            network_secret = excluded.network_secret,
            networking_method = excluded.networking_method,
            public_server_url = excluded.public_server_url,
            peer_urls = excluded.peer_urls,
            gateway_listeners = excluded.gateway_listeners,
            virtual_cidr = excluded.virtual_cidr,
            secure_mode = excluded.secure_mode,
            prefer_ipv6 = excluded.prefer_ipv6,
            transport_config = excluded.transport_config,
            acl_policy = excluded.acl_policy,
            update_time = excluded.update_time
        "#,
    )
    .bind(prepared.intent.user_id)
    .bind(prepared.intent.id.to_string())
    .bind(&prepared.intent.display_name)
    .bind(&prepared.intent.network_name)
    .bind(&prepared.intent.network_secret)
    .bind(prepared.networking_method)
    .bind(&prepared.public_server_url)
    .bind(&prepared.peer_urls)
    .bind(&prepared.gateway_listeners)
    .bind(&prepared.intent.virtual_cidr)
    .bind(prepared.intent.secure_mode)
    .bind(prepared.intent.prefer_ipv6)
    .bind(&prepared.acl_policy)
    .bind(&prepared.transport_config)
    .bind(now)
    .bind(now)
    .execute(&mut **transaction)
    .await
    .map_err(|error| sqlx_context("write central network", error))?;

    remove_obsolete_member_configs(
        transaction,
        prepared.intent.user_id,
        prepared.intent.id,
        &prepared.members,
    )
    .await?;
    sqlx::query("DELETE FROM network_members WHERE user_id = ? AND network_id = ?")
        .bind(prepared.intent.user_id)
        .bind(prepared.intent.id.to_string())
        .execute(&mut **transaction)
        .await
        .map_err(|error| sqlx_context("clear central network members", error))?;
    sqlx::query("DELETE FROM network_credentials WHERE user_id = ? AND network_id = ?")
        .bind(prepared.intent.user_id)
        .bind(prepared.intent.id.to_string())
        .execute(&mut **transaction)
        .await
        .map_err(|error| sqlx_context("clear central network credentials", error))?;

    for credential in &prepared.credentials {
        sqlx::query(
            r#"
            INSERT INTO network_credentials (
                user_id, network_id, credential_id, credential_secret,
                expiry_unix, acl_groups, allow_relay, allowed_proxy_cidrs,
                reusable, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(prepared.intent.user_id)
        .bind(prepared.intent.id.to_string())
        .bind(&credential.id)
        .bind(&credential.secret)
        .bind(credential.expiry_unix)
        .bind(&credential.acl_groups)
        .bind(credential.allow_relay)
        .bind(&credential.allowed_proxy_cidrs)
        .bind(credential.reusable)
        .bind(now)
        .bind(now)
        .execute(&mut **transaction)
        .await
        .map_err(|error| sqlx_context("write central network credential", error))?;
    }
    for member in &prepared.members {
        sqlx::query(
            r#"
            INSERT INTO network_members (
                user_id, network_id, id, device_id, hostname_override,
                virtual_ipv4, allocated_ipv4, override_config, credential_id,
                acl_group_secret, role, proxy_exit_config, create_time, update_time
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(prepared.intent.user_id)
        .bind(prepared.intent.id.to_string())
        .bind(&member.id)
        .bind(member.device_id.to_string())
        .bind(&member.hostname)
        .bind(&member.virtual_ipv4)
        .bind(&member.allocated_ipv4)
        .bind(&member.override_config)
        .bind(&member.credential_id)
        .bind(&member.acl_group_secret)
        .bind(&member.role)
        .bind(&member.proxy_exit_config)
        .bind(now)
        .bind(now)
        .execute(&mut **transaction)
        .await
        .map_err(|error| {
            sqlx_context(
                &format!(
                    "write central network member {} with credential {:?}",
                    member.id, member.credential_id
                ),
                error,
            )
        })?;
    }
    Ok(())
}

async fn load_intent(
    transaction: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    network_id: Uuid,
) -> Result<Option<CentralNetworkIntent>, CentralIntentError> {
    type NetworkRow = (
        String,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        Option<String>,
        bool,
        bool,
        Option<String>,
        String,
    );
    let row: Option<NetworkRow> = sqlx::query_as(
        r#"
        SELECT display_name, network_name, network_secret, networking_method,
            public_server_url, peer_urls, gateway_listeners, virtual_cidr, secure_mode, prefer_ipv6, acl_policy, transport_config
        FROM networks WHERE user_id = ? AND id = ?
        "#,
    )
    .bind(user_id)
    .bind(network_id.to_string())
    .fetch_optional(&mut **transaction)
    .await
    .map_err(sqlx_db_error)?;
    let Some((
        display_name,
        network_name,
        network_secret,
        networking_method,
        public_server_url,
        peer_urls,
        gateway_listeners,
        virtual_cidr,
        secure_mode,
        prefer_ipv6,
        acl_policy,
        transport_config,
    )) = row
    else {
        return Ok(None);
    };
    let peer_urls: Vec<String> = serde_json::from_str(&peer_urls).map_err(|error| {
        CentralIntentError::InvalidStoredData(format!("invalid peer URLs: {error}"))
    })?;
    let gateway_listeners: Vec<String> =
        serde_json::from_str(&gateway_listeners).map_err(|error| {
            CentralIntentError::InvalidStoredData(format!("invalid gateway listeners: {error}"))
        })?;
    let transport = serde_json::from_str(&transport_config).map_err(|error| {
        CentralIntentError::InvalidStoredData(format!(
            "invalid network transport settings: {error}"
        ))
    })?;
    let mode = match networking_method.as_str() {
        "PublicServer" => NetworkMode::PublicServer {
            url: public_server_url.ok_or_else(|| {
                CentralIntentError::InvalidStoredData("missing public server URL".to_owned())
            })?,
        },
        "Manual" => NetworkMode::Manual { peer_urls },
        "Standalone" => NetworkMode::Standalone,
        "Gateway" => {
            if peer_urls.is_empty() {
                return Err(CentralIntentError::InvalidStoredData(
                    "missing Gateway peer URL".to_owned(),
                ));
            }
            NetworkMode::Gateway {
                peer_urls,
                listeners: gateway_listeners,
            }
        }
        other => {
            return Err(CentralIntentError::InvalidStoredData(format!(
                "unknown networking method {other}"
            )));
        }
    };
    let acl_policy = acl_policy
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| {
            CentralIntentError::InvalidStoredData(format!("invalid ACL policy: {error}"))
        })?;

    type CredentialRow = (String, String, i64, String, bool, String, bool);
    let credential_rows: Vec<CredentialRow> = sqlx::query_as(
        r#"
        SELECT credential_id, credential_secret, expiry_unix, acl_groups,
            allow_relay, allowed_proxy_cidrs, reusable
        FROM network_credentials
        WHERE user_id = ? AND network_id = ?
        ORDER BY credential_id
        "#,
    )
    .bind(user_id)
    .bind(network_id.to_string())
    .fetch_all(&mut **transaction)
    .await
    .map_err(sqlx_db_error)?;
    let credentials = credential_rows
        .into_iter()
        .map(
            |(id, secret, expiry_unix, acl_groups, allow_relay, allowed_proxy_cidrs, reusable)| {
                Ok(NetworkCredentialIntent {
                    id,
                    secret,
                    expiry_unix,
                    grant: CredentialGrant {
                        acl_groups: serde_json::from_str(&acl_groups).map_err(|error| {
                            CentralIntentError::InvalidStoredData(format!(
                                "invalid credential ACL groups: {error}"
                            ))
                        })?,
                        allow_relay,
                        allowed_proxy_cidrs: serde_json::from_str(&allowed_proxy_cidrs).map_err(
                            |error| {
                                CentralIntentError::InvalidStoredData(format!(
                                    "invalid credential proxy CIDRs: {error}"
                                ))
                            },
                        )?,
                        reusable,
                    },
                })
            },
        )
        .collect::<Result<Vec<_>, CentralIntentError>>()?;

    type MemberRow = (
        Option<String>,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
    );
    let member_rows: Vec<MemberRow> = sqlx::query_as(
        r#"
        SELECT allocated_ipv4, id, device_id, hostname_override, virtual_ipv4,
            override_config, credential_id, acl_group_secret, role, proxy_exit_config
        FROM network_members
        WHERE user_id = ? AND network_id = ?
        ORDER BY id
        "#,
    )
    .bind(user_id)
    .bind(network_id.to_string())
    .fetch_all(&mut **transaction)
    .await
    .map_err(sqlx_db_error)?;
    let members = member_rows
        .into_iter()
        .map(
            |(
                allocated_ipv4,
                id,
                device_id,
                hostname,
                virtual_ipv4,
                override_config,
                credential_id,
                acl_group_secret,
                role,
                proxy_exit_config,
            )| {
                let role = vela_routing::MemberRole::parse(&role).ok_or_else(|| {
                    CentralIntentError::InvalidStoredData(format!("invalid member role {role}"))
                })?;
                let proxy_exit = proxy_exit_config
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|error| {
                        CentralIntentError::InvalidStoredData(format!(
                            "invalid proxy_exit config: {error}"
                        ))
                    })?;
                Ok(NetworkMemberIntent {
                    id: Uuid::parse_str(&id).map_err(|_| {
                        CentralIntentError::InvalidStoredData(format!("invalid member id {id}"))
                    })?,
                    device_id,
                    hostname,
                    virtual_ipv4,
                    allocated_ipv4,
                    config_override: override_config
                        .as_deref()
                        .map(serde_json::from_str)
                        .transpose()
                        .map_err(|error| {
                            CentralIntentError::InvalidStoredData(format!(
                                "invalid member override: {error}"
                            ))
                        })?,
                    credential_id,
                    acl_group_secret,
                    role,
                    proxy_exit,
                })
            },
        )
        .collect::<Result<Vec<_>, CentralIntentError>>()?;

    Ok(Some(CentralNetworkIntent {
        id: network_id,
        user_id,
        display_name,
        network_name,
        network_secret,
        mode,
        virtual_cidr,
        secure_mode,
        prefer_ipv6,
        transport,
        members,
        credentials,
        acl_policy,
    }))
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use uuid::Uuid;
    use vela_core::management::remote_client::{ListNetworkProps, Storage as _};

    use super::*;
    use crate::{
        central_network::model::{
            AclAction, AclDestination, AclPolicy, AclProtocol, AclProtocolTarget, AclRule,
            AclSource, CentralNetworkIntent, CredentialGrant, NetworkCredentialIntent,
            NetworkMemberIntent, NetworkMode,
        },
        db::{DeviceHeartbeatRecord, UserIdInDb},
    };

    fn member(id: u128, device_id: Uuid, credential_id: Option<&str>) -> NetworkMemberIntent {
        NetworkMemberIntent {
            id: Uuid::from_u128(id),
            device_id: device_id.to_string(),
            hostname: Some(format!("device-{id}")),
            virtual_ipv4: None,
            allocated_ipv4: None,
            config_override: None,
            credential_id: credential_id.map(str::to_owned),
            acl_group_secret: None,
            role: vela_routing::MemberRole::Mesh,
            proxy_exit: None,
        }
    }

    fn intent(user_id: UserIdInDb, network_id: Uuid, devices: [Uuid; 2]) -> CentralNetworkIntent {
        let temporary = member(2, devices[1], Some("temporary"));
        let mut permanent = member(1, devices[0], None);
        permanent.acl_group_secret = Some("permanent-group-secret".to_owned());
        CentralNetworkIntent {
            id: network_id,
            user_id,
            display_name: "Engineering".to_owned(),
            network_name: format!("engineering-{network_id}"),
            network_secret: "network-secret".to_owned(),
            mode: NetworkMode::Standalone,
            virtual_cidr: Some("10.42.0.0/29".to_owned()),
            secure_mode: true,
            prefer_ipv6: false,
            transport: Default::default(),
            members: vec![temporary.clone(), permanent],
            credentials: vec![NetworkCredentialIntent {
                id: "temporary".to_owned(),
                secret: BASE64_STANDARD.encode([1u8; 32]),
                expiry_unix: 2_000_000_000,
                grant: CredentialGrant {
                    acl_groups: vec![crate::central_network::model::member_group_name(
                        temporary.id,
                    )],
                    allow_relay: true,
                    allowed_proxy_cidrs: vec!["10.90.0.0/24".to_owned()],
                    reusable: false,
                },
            }],
            acl_policy: None,
        }
    }

    async fn register_devices(db: &Db, user_id: UserIdInDb, devices: &[Uuid]) {
        for (index, device_id) in devices.iter().enumerate() {
            db.upsert_device_heartbeat(DeviceHeartbeatRecord {
                user_id,
                machine_id: *device_id,
                hostname: format!("device-{index}"),
                easytier_version: "test".to_owned(),
                device_os: "{}".to_owned(),
                client_url: format!("tcp://127.0.0.1:{}", 11010 + index),
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn network_transport_roundtrips_and_missing_legacy_json_inherits() {
        use crate::central_network::model::NetworkTransportSettings;
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("transport-roundtrip").await.unwrap().id;
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;
        let network_id = Uuid::new_v4();
        let mut intent = intent(user_id, network_id, devices);
        intent.transport = NetworkTransportSettings {
            enable_udp_fec: None,
            enable_udp_fec_kcp: None,
            enable_udp_fec_quic: None,
            enable_mss_clamp: None,
            data_compress_algo: Some(2),
            enable_kcp_proxy: Some(false),
            disable_kcp_input: Some(false),
            enable_quic_proxy: Some(true),
            disable_quic_input: Some(true),
            encryption_algorithm: Some("aes-256-gcm".to_owned()),
            disable_encryption: Some(false),
            default_protocol: Some("udp".to_owned()),
            tld_dns_zone: Some("transport.mesh.".to_owned()),
        };
        db.save_central_network_intent(intent.clone())
            .await
            .unwrap();
        let loaded = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.transport, intent.transport);
        assert_eq!(loaded.members.len(), 2);
        assert_eq!(loaded.credentials, intent.credentials);
        let mut legacy = serde_json::to_value(&intent).unwrap();
        legacy.as_object_mut().unwrap().remove("transport");
        let legacy: CentralNetworkIntent = serde_json::from_value(legacy).unwrap();
        assert_eq!(legacy.transport, NetworkTransportSettings::default());
        db.save_central_network_intent(legacy).await.unwrap();
        let inherited = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inherited.transport, NetworkTransportSettings::default());
    }

    #[tokio::test]
    async fn global_prefer_ipv6_legacy_intent_and_migrated_rows_default_false() {
        use sea_orm_migration::MigratorTrait as _;

        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("legacy-ipv6-policy").await.unwrap().id;
        let network_id = Uuid::new_v4();
        let mut original = intent(user_id, network_id, [Uuid::new_v4(), Uuid::new_v4()]);
        original.members.clear();
        original.credentials.clear();
        let mut legacy_json = serde_json::to_value(original).unwrap();
        legacy_json.as_object_mut().unwrap().remove("prefer_ipv6");
        let legacy: CentralNetworkIntent = serde_json::from_value(legacy_json).unwrap();
        assert!(!legacy.prefer_ipv6);

        // Create a row against the actual pre-feature schema, then upgrade it.
        crate::migrator::Migrator::down(db.orm_db(), Some(2))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO networks (user_id,id,display_name,network_name,network_secret,\
             networking_method,peer_urls,virtual_cidr,secure_mode,create_time,update_time) \
             VALUES (?,?,?,?,?,'Standalone','[]',?,1,?,?)",
        )
        .bind(user_id)
        .bind(network_id.to_string())
        .bind(&legacy.display_name)
        .bind(&legacy.network_name)
        .bind(&legacy.network_secret)
        .bind(&legacy.virtual_cidr)
        .bind("2026-10-14T00:00:00+00:00")
        .bind("2026-10-14T00:00:00+00:00")
        .execute(&db.db)
        .await
        .unwrap();
        crate::migrator::Migrator::up(db.orm_db(), None)
            .await
            .unwrap();
        let loaded = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!loaded.prefer_ipv6);
        assert_eq!(loaded.id, network_id);
        assert_eq!(loaded.network_name, legacy.network_name);
        assert!(loaded.members.is_empty());
    }

    #[tokio::test]
    async fn save_loads_business_intent_without_publishing_configs() {
        let db = Db::memory_db().await;
        let user_id = db
            .auto_create_user("central-intent-roundtrip")
            .await
            .unwrap()
            .id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;

        db.save_central_network_intent(intent(user_id, network_id, devices))
            .await
            .unwrap();
        let loaded = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.id, network_id);
        assert_eq!(loaded.user_id, user_id);
        assert_eq!(loaded.credentials.len(), 1);
        assert_eq!(loaded.credentials[0].grant.acl_groups.len(), 1);
        assert!(loaded.credentials[0].grant.allow_relay);
        assert_eq!(
            loaded.credentials[0].grant.allowed_proxy_cidrs,
            vec!["10.90.0.0/24"]
        );
        assert!(!loaded.credentials[0].grant.reusable);
        assert!(
            loaded
                .members
                .iter()
                .all(|member| member.virtual_ipv4.is_none() && member.allocated_ipv4.is_some())
        );

        for device_id in devices {
            assert!(
                db.list_network_configs((user_id, device_id), ListNetworkProps::All)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn load_intent_does_not_require_the_writer_lock() {
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("central-reader").await.unwrap().id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;
        db.save_central_network_intent(intent(user_id, network_id, devices))
            .await
            .unwrap();

        let writer = db.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let loaded = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            db.load_central_network_intent(user_id, network_id),
        )
        .await
        .expect("reading intent should not wait for the writer")
        .unwrap()
        .unwrap();
        assert_eq!(loaded.id, network_id);
        assert_eq!(loaded.members.len(), 2);
        assert_eq!(loaded.credentials.len(), 1);
        writer.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_member_config_keeps_persisted_intent_unchanged() {
        let db = Db::memory_db().await;
        let user_id = db
            .auto_create_user("central-invalid-config")
            .await
            .unwrap()
            .id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;
        db.save_central_network_intent(intent(user_id, network_id, devices))
            .await
            .unwrap();
        let original = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        let mut candidate = original.clone();
        candidate.display_name = "must not be saved".to_owned();
        candidate.members[0].config_override = Some(vela::common::config::NetworkConfig {
            proxy_cidrs: vec!["2001:db8:240::/64".to_owned()],
            ..Default::default()
        });
        assert!(matches!(
            db.save_central_network_intent(candidate).await,
            Err(CentralIntentError::Compile(
                CompileError::InvalidMemberConfig { .. }
            ))
        ));
        let after = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after, original);
    }

    #[tokio::test]
    async fn persisted_effective_ips_do_not_shift_when_an_earlier_device_is_added() {
        let db = Db::memory_db().await;
        let user_id = db
            .auto_create_user("central-intent-stable-ip")
            .await
            .unwrap()
            .id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::from_u128(100), Uuid::from_u128(200)];
        register_devices(&db, user_id, &devices).await;
        db.save_central_network_intent(intent(user_id, network_id, devices))
            .await
            .unwrap();
        let mut replacement = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        let previous_ips: HashMap<_, _> = replacement
            .members
            .iter()
            .map(|member| (member.device_id.clone(), member.allocated_ipv4.clone()))
            .collect();
        let earlier_device = Uuid::from_u128(1);
        register_devices(&db, user_id, &[earlier_device]).await;
        replacement.members.push(member(3, earlier_device, None));

        db.save_central_network_intent(replacement).await.unwrap();
        let loaded = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        for member in loaded
            .members
            .iter()
            .filter(|member| member.device_id != earlier_device.to_string())
        {
            assert_eq!(member.allocated_ipv4, previous_ips[&member.device_id]);
        }
        assert_eq!(
            loaded
                .members
                .iter()
                .find(|member| member.device_id == earlier_device.to_string())
                .unwrap()
                .allocated_ipv4
                .as_deref(),
            Some("10.42.0.3")
        );
    }

    #[tokio::test]
    async fn deleting_registered_member_safely_shrinks_acl_selectors() {
        let db = Db::memory_db().await;
        let user_id = db
            .auto_create_user("central-device-delete-acl")
            .await
            .unwrap()
            .id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;
        let mut candidate = intent(user_id, network_id, devices);
        let retained_member_id = candidate
            .members
            .iter()
            .find(|member| member.device_id == devices[0].to_string())
            .unwrap()
            .id;
        let deleted_member_id = candidate
            .members
            .iter()
            .find(|member| member.device_id == devices[1].to_string())
            .unwrap()
            .id;
        let protocols = vec![AclProtocolTarget {
            protocol: AclProtocol::Any,
            ports: Vec::new(),
            stateful: false,
        }];
        candidate.acl_policy = Some(AclPolicy {
            default_action: AclAction::Deny,
            member_defaults: [
                (retained_member_id, AclAction::Allow),
                (deleted_member_id, AclAction::Deny),
            ]
            .into_iter()
            .collect(),
            rules: vec![
                AclRule {
                    id: "deleted-only".to_owned(),
                    name: "deleted only".to_owned(),
                    enabled: true,
                    action: AclAction::Allow,
                    sources: vec![AclSource::Member {
                        member_id: deleted_member_id,
                    }],
                    destinations: vec![AclDestination::Member {
                        member_id: retained_member_id,
                    }],
                    protocols: protocols.clone(),
                },
                AclRule {
                    id: "mixed".to_owned(),
                    name: "mixed selectors".to_owned(),
                    enabled: true,
                    action: AclAction::Deny,
                    sources: vec![
                        AclSource::Member {
                            member_id: retained_member_id,
                        },
                        AclSource::Member {
                            member_id: deleted_member_id,
                        },
                    ],
                    destinations: vec![
                        AclDestination::Member {
                            member_id: retained_member_id,
                        },
                        AclDestination::Subnet {
                            member_id: deleted_member_id,
                            cidrs: vec!["10.42.0.0/29".to_owned()],
                        },
                    ],
                    protocols,
                },
            ],
        });
        db.save_central_network_intent(candidate).await.unwrap();

        db.delete_device_with_optional_block((user_id, devices[1]), false)
            .await
            .unwrap();

        let loaded = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        let policy = loaded.acl_policy.unwrap();
        assert_eq!(policy.member_defaults.len(), 1);
        assert_eq!(
            policy.member_defaults.get(&retained_member_id),
            Some(&AclAction::Allow)
        );
        assert!(!policy.member_defaults.contains_key(&deleted_member_id));
        let rules = &policy.rules;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "mixed");
        assert_eq!(
            rules[0].sources,
            vec![AclSource::Member {
                member_id: retained_member_id,
            }]
        );
        assert_eq!(
            rules[0].destinations,
            vec![AclDestination::Member {
                member_id: retained_member_id,
            }]
        );
    }

    #[tokio::test]
    async fn failed_device_delete_rolls_back_members_credentials_and_block() {
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("delete-rollback").await.unwrap().id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        register_devices(&db, user_id, &devices).await;
        db.save_central_network_intent(intent(user_id, network_id, devices))
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER fail_device_delete BEFORE DELETE ON devices BEGIN SELECT RAISE(ABORT, 'forced device deletion failure'); END")
            .execute(&db.inner()).await.unwrap();
        assert!(
            db.delete_device_with_optional_block((user_id, devices[1]), true)
                .await
                .is_err()
        );
        let retained = db
            .load_central_network_intent(user_id, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.members.len(), 2);
        assert_eq!(retained.credentials.len(), 1);
        let blocked: i64 =
            sqlx::query_scalar("SELECT count(*) FROM blocked_devices WHERE user_id = ?")
                .bind(user_id)
                .fetch_one(&db.inner())
                .await
                .unwrap();
        assert_eq!(blocked, 0);
    }

    #[tokio::test]
    async fn deleting_network_is_tenant_scoped_and_leaves_other_business_intent() {
        let db = Db::memory_db().await;
        let user_a = db.auto_create_user("delete-tenant-a").await.unwrap().id;
        let user_b = db.auto_create_user("delete-tenant-b").await.unwrap().id;
        let network_id = Uuid::new_v4();
        let devices = [Uuid::new_v4(), Uuid::new_v4()];
        for user_id in [user_a, user_b] {
            register_devices(&db, user_id, &devices).await;
            db.save_central_network_intent(intent(user_id, network_id, devices))
                .await
                .unwrap();
        }
        db.delete_central_network_intent(user_a, network_id)
            .await
            .unwrap();
        assert!(
            db.load_central_network_intent(user_a, network_id)
                .await
                .unwrap()
                .is_none()
        );
        let retained = db
            .load_central_network_intent(user_b, network_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.members.len(), 2);
        assert_eq!(retained.credentials.len(), 1);
        assert!(
            db.central_owned_runtime_configs(user_a, devices[0])
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.central_owned_runtime_configs(user_b, devices[0])
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
