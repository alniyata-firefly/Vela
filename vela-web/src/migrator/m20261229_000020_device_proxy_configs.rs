use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS device_proxy_configs (
                user_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                remote_override_enabled BOOLEAN NOT NULL DEFAULT 0,
                policy_json TEXT NOT NULL,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS device_proxy_sync_states (
                user_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                sync_seq BIGINT NOT NULL DEFAULT 0,
                controller_revision_sha256 TEXT NOT NULL DEFAULT '',
                authoritative_networks_json TEXT NOT NULL DEFAULT '[]',
                revoked_endpoints_json TEXT NOT NULL DEFAULT '[]',
                last_acked_sync_seq BIGINT NOT NULL DEFAULT 0,
                persisted_controller_rev TEXT NOT NULL DEFAULT '',
                applied_effective_rev TEXT NOT NULL DEFAULT '',
                apply_state TEXT NOT NULL DEFAULT 'pending',
                last_apply_error TEXT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            )
            "#,
        )
        .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP TABLE IF EXISTS device_proxy_sync_states")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS device_proxy_configs")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    #[tokio::test]
    async fn migrates_device_proxy_configs_and_sync_states_preserving_legacy_tables() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            r#"
            CREATE TABLE proxy_plane_configs (
                user_id INTEGER PRIMARY KEY,
                plane_instance_id TEXT NOT NULL,
                plane_network_name TEXT NOT NULL,
                plane_network_secret TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL
            );
            INSERT INTO proxy_plane_configs VALUES (
                1, 'inst-1', 'vela-proxy-1', 'secret', '{}', 'rev', '2026-12-27', '2026-12-27'
            );
            "#,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();

        db.execute_unprepared(
            r#"
            INSERT INTO device_proxy_configs (
                user_id, device_id, policy_json, create_time, update_time
            ) VALUES (1, 'dev-1', '{"enabled":false}', '2026-12-29', '2026-12-29');
            INSERT INTO device_proxy_sync_states (
                user_id, device_id, update_time
            ) VALUES (1, 'dev-1', '2026-12-29');
            "#,
        )
        .await
        .unwrap();

        let cfg_row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT remote_override_enabled, policy_json FROM device_proxy_configs WHERE user_id = 1 AND device_id = 'dev-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !cfg_row
                .try_get::<bool>("", "remote_override_enabled")
                .unwrap()
        );
        assert_eq!(
            cfg_row.try_get::<String>("", "policy_json").unwrap(),
            r#"{"enabled":false}"#
        );

        let sync_row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT sync_seq, controller_revision_sha256, authoritative_networks_json, \
                        revoked_endpoints_json, last_acked_sync_seq, persisted_controller_rev, \
                        applied_effective_rev, apply_state, last_apply_error \
                 FROM device_proxy_sync_states WHERE user_id = 1 AND device_id = 'dev-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sync_row.try_get::<i64>("", "sync_seq").unwrap(), 0);
        assert_eq!(
            sync_row
                .try_get::<String>("", "controller_revision_sha256")
                .unwrap(),
            ""
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "authoritative_networks_json")
                .unwrap(),
            "[]"
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "revoked_endpoints_json")
                .unwrap(),
            "[]"
        );
        assert_eq!(
            sync_row.try_get::<i64>("", "last_acked_sync_seq").unwrap(),
            0
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "persisted_controller_rev")
                .unwrap(),
            ""
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "applied_effective_rev")
                .unwrap(),
            ""
        );
        assert_eq!(
            sync_row.try_get::<String>("", "apply_state").unwrap(),
            "pending"
        );
        assert!(
            sync_row
                .try_get::<Option<String>>("", "last_apply_error")
                .unwrap()
                .is_none()
        );

        Migration.down(&manager).await.unwrap();

        // New tables are removed by down(), while legacy proxy tables remain untouched.
        assert!(
            db.query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM device_proxy_configs",
            ))
            .await
            .is_err()
        );
        assert!(
            db.query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM device_proxy_sync_states",
            ))
            .await
            .is_err()
        );
        let legacy_cnt = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM proxy_plane_configs",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(legacy_cnt.try_get::<i64>("", "cnt").unwrap(), 1);
    }
}
