use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP INDEX IF EXISTS idx_device_proxy_configs_template")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_policy_templates")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS device_proxy_configs")
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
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
                template_id TEXT NULL,
                PRIMARY KEY (user_id, device_id)
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS proxy_policy_templates (
                user_id INTEGER NOT NULL,
                template_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                policy_json TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL DEFAULT '',
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, template_id)
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            "CREATE INDEX IF NOT EXISTS idx_device_proxy_configs_template \
             ON device_proxy_configs (user_id, template_id)",
        )
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    #[tokio::test]
    async fn drops_controller_proxy_policy_tables_idempotently_and_preserves_sync_states() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            r#"
            CREATE TABLE device_proxy_configs (
                user_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                remote_override_enabled BOOLEAN NOT NULL DEFAULT 0,
                policy_json TEXT NOT NULL,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                template_id TEXT NULL,
                PRIMARY KEY (user_id, device_id)
            );
            CREATE TABLE proxy_policy_templates (
                user_id INTEGER NOT NULL,
                template_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                policy_json TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL DEFAULT '',
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, template_id)
            );
            CREATE INDEX idx_device_proxy_configs_template
                ON device_proxy_configs (user_id, template_id);
            CREATE TABLE device_proxy_sync_states (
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
            );
            INSERT INTO proxy_policy_templates VALUES (
                1, 'tpl-1', 'Legacy Template', 'desc', '{"enabled":true}', 'sha-tpl', '2026-12-31', '2026-12-31'
            );
            INSERT INTO device_proxy_configs VALUES (
                1, 'dev-1', 1, '{"enabled":true}', '2026-12-29', '2026-12-31', 'tpl-1'
            );
            INSERT INTO device_proxy_sync_states VALUES (
                1, 'dev-1', 7, 'ctrl-rev-7', '["net-1"]', '["native:net-1:exit-old"]',
                6, 'ctrl-rev-6', 'eff-rev-6', 'applied', NULL, '2026-12-31'
            );
            "#,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&db);
        // First up() drops legacy controller policy tables.
        Migration.up(&manager).await.unwrap();
        // Second up() remains idempotent.
        Migration.up(&manager).await.unwrap();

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
                "SELECT COUNT(*) AS cnt FROM proxy_policy_templates",
            ))
            .await
            .is_err()
        );

        // `device_proxy_sync_states` data must be completely preserved across up().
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
        assert_eq!(sync_row.try_get::<i64>("", "sync_seq").unwrap(), 7);
        assert_eq!(
            sync_row
                .try_get::<String>("", "controller_revision_sha256")
                .unwrap(),
            "ctrl-rev-7"
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "authoritative_networks_json")
                .unwrap(),
            r#"["net-1"]"#
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "revoked_endpoints_json")
                .unwrap(),
            r#"["native:net-1:exit-old"]"#
        );
        assert_eq!(
            sync_row.try_get::<i64>("", "last_acked_sync_seq").unwrap(),
            6
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "persisted_controller_rev")
                .unwrap(),
            "ctrl-rev-6"
        );
        assert_eq!(
            sync_row
                .try_get::<String>("", "applied_effective_rev")
                .unwrap(),
            "eff-rev-6"
        );
        assert_eq!(
            sync_row.try_get::<String>("", "apply_state").unwrap(),
            "applied"
        );
        assert!(
            sync_row
                .try_get::<Option<String>>("", "last_apply_error")
                .unwrap()
                .is_none()
        );

        // down() recreates empty tables cleanly without touching `device_proxy_sync_states`.
        Migration.down(&manager).await.unwrap();
        Migration.down(&manager).await.unwrap();

        let cfg_cnt = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM device_proxy_configs",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cfg_cnt.try_get::<i64>("", "cnt").unwrap(), 0);

        let tpl_cnt = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM proxy_policy_templates",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tpl_cnt.try_get::<i64>("", "cnt").unwrap(), 0);

        let preserved_sync = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT sync_seq FROM device_proxy_sync_states WHERE user_id = 1 AND device_id = 'dev-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(preserved_sync.try_get::<i64>("", "sync_seq").unwrap(), 7);
    }
}
