//! SQLite persistence for monotonic per-device native proxy exit directory sync state
//! (`device_proxy_sync_states`): monotonic `sync_seq` watermark, authoritative network scopes,
//! revoked native endpoint tombstones, and client ACK / apply status.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sqlx::Sqlite;

use super::{Db, UserIdInDb, sqlx_db_error};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProxySyncStateRecord {
    pub device_id: String,
    pub sync_seq: u64,
    pub controller_revision_sha256: String,
    pub authoritative_network_ids: Vec<String>,
    pub revoked_endpoint_ids: Vec<String>,
    pub last_acked_sync_seq: u64,
    pub persisted_controller_rev: String,
    pub applied_effective_rev: String,
    pub apply_state: String,
    pub last_apply_error: Option<String>,
    pub update_time: String,
}

type SyncStateRow = (
    String,
    i64,
    String,
    String,
    String,
    i64,
    String,
    String,
    String,
    Option<String>,
    String,
);

fn parse_sync_state_row(row: SyncStateRow) -> Result<DeviceProxySyncStateRecord, sea_orm::DbErr> {
    let (
        device_id,
        sync_seq,
        controller_revision_sha256,
        authoritative_networks_json,
        revoked_endpoints_json,
        last_acked_sync_seq,
        persisted_controller_rev,
        applied_effective_rev,
        apply_state,
        last_apply_error,
        update_time,
    ) = row;
    let authoritative_network_ids: Vec<String> = serde_json::from_str(&authoritative_networks_json)
        .map_err(|e| sea_orm::DbErr::Json(format!("invalid authoritative_networks_json: {e}")))?;
    let revoked_endpoint_ids: Vec<String> = serde_json::from_str(&revoked_endpoints_json)
        .map_err(|e| sea_orm::DbErr::Json(format!("invalid revoked_endpoints_json: {e}")))?;
    Ok(DeviceProxySyncStateRecord {
        device_id,
        sync_seq: sync_seq.max(0) as u64,
        controller_revision_sha256,
        authoritative_network_ids,
        revoked_endpoint_ids,
        last_acked_sync_seq: last_acked_sync_seq.max(0) as u64,
        persisted_controller_rev,
        applied_effective_rev,
        apply_state,
        last_apply_error,
        update_time,
    })
}

pub(crate) async fn load_device_proxy_sync_state_in_tx(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    device_id: &str,
) -> Result<Option<DeviceProxySyncStateRecord>, sea_orm::DbErr> {
    let row: Option<SyncStateRow> = sqlx::query_as(
        r#"
        SELECT device_id, sync_seq, controller_revision_sha256,
               authoritative_networks_json, revoked_endpoints_json,
               last_acked_sync_seq, persisted_controller_rev,
               applied_effective_rev, apply_state, last_apply_error, update_time
        FROM device_proxy_sync_states
        WHERE user_id = ? AND device_id = ?
        "#,
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(sqlx_db_error)?;
    row.map(parse_sync_state_row).transpose()
}

/// Atomically creates or updates a device's `device_proxy_sync_states` ledger row inside an
/// active SQLite transaction: merges authoritative network scopes and revoked endpoint tombstones
/// (removing any endpoint ID that became authorized again) and strictly increments `sync_seq += 1`.
pub(crate) async fn advance_device_proxy_sync_state_in_tx(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: UserIdInDb,
    device_id: &str,
    add_authoritative_networks: &[String],
    add_revoked_endpoints: &[String],
    remove_revoked_endpoints: &[String],
) -> Result<u64, sea_orm::DbErr> {
    let existing = load_device_proxy_sync_state_in_tx(tx, user_id, device_id).await?;
    let mut auth_nets: BTreeSet<String> = existing
        .as_ref()
        .map(|row| row.authoritative_network_ids.iter().cloned().collect())
        .unwrap_or_default();
    for net in add_authoritative_networks {
        if !net.trim().is_empty() {
            auth_nets.insert(net.clone());
        }
    }

    let mut revoked: BTreeSet<String> = existing
        .as_ref()
        .map(|row| row.revoked_endpoint_ids.iter().cloned().collect())
        .unwrap_or_default();
    for ep in add_revoked_endpoints {
        if !ep.trim().is_empty() {
            revoked.insert(ep.clone());
        }
    }
    for ep in remove_revoked_endpoints {
        revoked.remove(ep);
    }

    let next_seq = existing
        .as_ref()
        .map_or(1u64, |row| row.sync_seq.saturating_add(1));
    let auth_json = serde_json::to_string(&auth_nets.into_iter().collect::<Vec<_>>())
        .map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
    let revoked_json = serde_json::to_string(&revoked.into_iter().collect::<Vec<_>>())
        .map_err(|e| sea_orm::DbErr::Json(e.to_string()))?;
    let now = sqlx::types::chrono::Local::now()
        .fixed_offset()
        .to_rfc3339();

    sqlx::query(
        r#"
        INSERT INTO device_proxy_sync_states (
            user_id, device_id, sync_seq, controller_revision_sha256,
            authoritative_networks_json, revoked_endpoints_json,
            last_acked_sync_seq, persisted_controller_rev,
            applied_effective_rev, apply_state, last_apply_error, update_time
        ) VALUES (?, ?, ?, '', ?, ?, 0, '', '', 'pending', NULL, ?)
        ON CONFLICT(user_id, device_id) DO UPDATE SET
            sync_seq = excluded.sync_seq,
            authoritative_networks_json = excluded.authoritative_networks_json,
            revoked_endpoints_json = excluded.revoked_endpoints_json,
            apply_state = 'pending',
            update_time = excluded.update_time
        "#,
    )
    .bind(user_id)
    .bind(device_id)
    .bind(next_seq as i64)
    .bind(auth_json)
    .bind(revoked_json)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(sqlx_db_error)?;

    Ok(next_seq)
}

impl Db {
    pub async fn load_device_proxy_sync_state(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
    ) -> Result<Option<DeviceProxySyncStateRecord>, sea_orm::DbErr> {
        let row: Option<SyncStateRow> = sqlx::query_as(
            r#"
            SELECT device_id, sync_seq, controller_revision_sha256,
                   authoritative_networks_json, revoked_endpoints_json,
                   last_acked_sync_seq, persisted_controller_rev,
                   applied_effective_rev, apply_state, last_apply_error, update_time
            FROM device_proxy_sync_states
            WHERE user_id = ? AND device_id = ?
            "#,
        )
        .bind(user_id)
        .bind(device_id)
        .fetch_optional(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        row.map(parse_sync_state_row).transpose()
    }

    /// Ensures a persisted `device_proxy_sync_states` row exists with `sync_seq >= 1`.
    pub async fn ensure_device_proxy_sync_state(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
    ) -> Result<DeviceProxySyncStateRecord, sea_orm::DbErr> {
        if let Some(existing) = self
            .load_device_proxy_sync_state(user_id, device_id)
            .await?
            && existing.sync_seq >= 1
        {
            return Ok(existing);
        }
        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sqlx_db_error)?;
        let existing = load_device_proxy_sync_state_in_tx(&mut tx, user_id, device_id).await?;
        if existing.as_ref().is_none_or(|row| row.sync_seq == 0) {
            let _ =
                advance_device_proxy_sync_state_in_tx(&mut tx, user_id, device_id, &[], &[], &[])
                    .await?;
        }
        let state = load_device_proxy_sync_state_in_tx(&mut tx, user_id, device_id)
            .await?
            .ok_or_else(|| {
                sea_orm::DbErr::Custom("device_proxy_sync_states row vanished after init".into())
            })?;
        tx.commit().await.map_err(sqlx_db_error)?;
        Ok(state)
    }

    pub async fn update_device_proxy_controller_revision(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
        expected_sync_seq: u64,
        controller_revision_sha256: &str,
    ) -> Result<(), sea_orm::DbErr> {
        let now = sqlx::types::chrono::Local::now()
            .fixed_offset()
            .to_rfc3339();
        sqlx::query(
            r#"
            UPDATE device_proxy_sync_states
            SET controller_revision_sha256 = ?, update_time = ?
            WHERE user_id = ? AND device_id = ? AND sync_seq = ?
            "#,
        )
        .bind(controller_revision_sha256)
        .bind(now)
        .bind(user_id)
        .bind(device_id)
        .bind(expected_sync_seq as i64)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_device_proxy_sync_ack(
        &self,
        user_id: UserIdInDb,
        device_id: &str,
        acked_sync_seq: u64,
        controller_revision_sha256: &str,
        persisted_controller_rev: &str,
        applied_effective_rev: &str,
        apply_state: &str,
        last_apply_error: Option<&str>,
    ) -> Result<bool, sea_orm::DbErr> {
        let now = sqlx::types::chrono::Local::now()
            .fixed_offset()
            .to_rfc3339();
        let res = sqlx::query(
            r#"
            UPDATE device_proxy_sync_states
            SET last_acked_sync_seq = ?,
                controller_revision_sha256 = CASE
                    WHEN sync_seq = ? THEN ?
                    ELSE controller_revision_sha256
                END,
                persisted_controller_rev = CASE
                    WHEN sync_seq = ? THEN ?
                    ELSE persisted_controller_rev
                END,
                applied_effective_rev = CASE
                    WHEN sync_seq = ? THEN ?
                    ELSE applied_effective_rev
                END,
                apply_state = CASE
                    WHEN sync_seq = ? THEN ?
                    ELSE apply_state
                END,
                last_apply_error = CASE
                    WHEN sync_seq = ? THEN ?
                    ELSE last_apply_error
                END,
                update_time = ?
            WHERE user_id = ? AND device_id = ? AND last_acked_sync_seq <= ?
            "#,
        )
        .bind(acked_sync_seq as i64)
        .bind(acked_sync_seq as i64)
        .bind(controller_revision_sha256)
        .bind(acked_sync_seq as i64)
        .bind(persisted_controller_rev)
        .bind(acked_sync_seq as i64)
        .bind(applied_effective_rev)
        .bind(acked_sync_seq as i64)
        .bind(apply_state)
        .bind(acked_sync_seq as i64)
        .bind(last_apply_error)
        .bind(now)
        .bind(user_id)
        .bind(device_id)
        .bind(acked_sync_seq as i64)
        .execute(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn list_device_proxy_sync_states_for_user(
        &self,
        user_id: UserIdInDb,
    ) -> Result<Vec<DeviceProxySyncStateRecord>, sea_orm::DbErr> {
        let rows: Vec<SyncStateRow> = sqlx::query_as(
            r#"
            SELECT device_id, sync_seq, controller_revision_sha256,
                   authoritative_networks_json, revoked_endpoints_json,
                   last_acked_sync_seq, persisted_controller_rev,
                   applied_effective_rev, apply_state, last_apply_error, update_time
            FROM device_proxy_sync_states
            WHERE user_id = ?
            ORDER BY device_id
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await
        .map_err(sqlx_db_error)?;
        rows.into_iter().map(parse_sync_state_row).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stale_ack_does_not_clobber_newer_pending_sync_state() {
        let db = Db::memory_db().await;
        let user_id = db.auto_create_user("ack-owner").await.unwrap().id;
        let device_id = uuid::Uuid::new_v4().to_string();

        let seq1 = {
            let mut tx = db.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let seq = advance_device_proxy_sync_state_in_tx(
                &mut tx,
                user_id,
                &device_id,
                &["net-1".into()],
                &[],
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            seq
        };
        assert_eq!(seq1, 1);

        assert!(
            db.record_device_proxy_sync_ack(
                user_id,
                &device_id,
                seq1,
                "ctrl-1",
                "persisted-1",
                "eff-1",
                "applied",
                None,
            )
            .await
            .unwrap()
        );
        let state1 = db
            .load_device_proxy_sync_state(user_id, &device_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state1.apply_state, "applied");
        assert_eq!(state1.persisted_controller_rev, "persisted-1");
        assert_eq!(state1.applied_effective_rev, "eff-1");

        // Advance to seq=2 (pending) with a fresh error marker cleared/replaced.
        let seq2 = {
            let mut tx = db.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let seq = advance_device_proxy_sync_state_in_tx(
                &mut tx,
                user_id,
                &device_id,
                &["net-1".into()],
                &["native:net-1:exit-a".into()],
                &[],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            seq
        };
        assert_eq!(seq2, 2);

        // Late/replayed ACK for seq=1 must advance only last_acked_sync_seq, not overwrite seq=2 state.
        assert!(
            db.record_device_proxy_sync_ack(
                user_id,
                &device_id,
                seq1,
                "ctrl-stale",
                "persisted-stale",
                "eff-stale",
                "applied",
                Some("stale error"),
            )
            .await
            .unwrap()
        );
        let after_stale = db
            .load_device_proxy_sync_state(user_id, &device_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_stale.sync_seq, seq2);
        assert_eq!(after_stale.last_acked_sync_seq, seq1);
        assert_eq!(after_stale.apply_state, "pending");
        assert_eq!(after_stale.controller_revision_sha256, "ctrl-1");
        assert_eq!(after_stale.persisted_controller_rev, "persisted-1");
        assert_eq!(after_stale.applied_effective_rev, "eff-1");
        assert_eq!(after_stale.last_apply_error, None);

        // Matching ACK for seq=2 updates all status fields.
        assert!(
            db.record_device_proxy_sync_ack(
                user_id,
                &device_id,
                seq2,
                "ctrl-2",
                "persisted-2",
                "eff-2",
                "applied",
                None,
            )
            .await
            .unwrap()
        );
        let after_current = db
            .load_device_proxy_sync_state(user_id, &device_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_current.last_acked_sync_seq, seq2);
        assert_eq!(after_current.apply_state, "applied");
        assert_eq!(after_current.controller_revision_sha256, "ctrl-2");
        assert_eq!(after_current.persisted_controller_rev, "persisted-2");
        assert_eq!(after_current.applied_effective_rev, "eff-2");
    }
}
