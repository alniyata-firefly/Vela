use sea_orm::Statement;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

async fn device_proxy_configs_has_template_id(
    conn: &SchemaManagerConnection<'_>,
) -> Result<bool, DbErr> {
    let columns = conn
        .query_all_raw(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA table_info(device_proxy_configs)".to_owned(),
        ))
        .await?;
    Ok(columns.iter().any(|row| {
        row.try_get::<String>("", "name")
            .is_ok_and(|name| name.eq_ignore_ascii_case("template_id"))
    }))
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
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

        if !device_proxy_configs_has_template_id(conn).await? {
            conn.execute_unprepared(
                "ALTER TABLE device_proxy_configs ADD COLUMN template_id TEXT NULL",
            )
            .await?;
        }

        conn.execute_unprepared(
            "CREATE INDEX IF NOT EXISTS idx_device_proxy_configs_template \
             ON device_proxy_configs (user_id, template_id)",
        )
        .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP INDEX IF EXISTS idx_device_proxy_configs_template")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_policy_templates")
            .await?;
        if device_proxy_configs_has_template_id(conn).await? {
            conn.execute_unprepared("ALTER TABLE device_proxy_configs DROP COLUMN template_id")
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::Database;

    #[tokio::test]
    async fn migrates_proxy_policy_templates_idempotently_and_preserves_device_configs() {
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
                PRIMARY KEY (user_id, device_id)
            );
            INSERT INTO device_proxy_configs VALUES (
                1, 'dev-1', 1, '{"enabled":true}', '2026-12-29', '2026-12-29'
            );
            "#,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&db);
        // First up() applies schema cleanly.
        Migration.up(&manager).await.unwrap();
        // Second up() must remain idempotent on already-migrated databases.
        Migration.up(&manager).await.unwrap();

        // Existing device_proxy_configs row is preserved with template_id = NULL.
        let cfg_row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT remote_override_enabled, policy_json, template_id \
                 FROM device_proxy_configs WHERE user_id = 1 AND device_id = 'dev-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert!(
            cfg_row
                .try_get::<bool>("", "remote_override_enabled")
                .unwrap()
        );
        assert_eq!(
            cfg_row.try_get::<String>("", "policy_json").unwrap(),
            r#"{"enabled":true}"#
        );
        assert!(
            cfg_row
                .try_get::<Option<String>>("", "template_id")
                .unwrap()
                .is_none()
        );

        // Template table accepts rows with defaults and binding works.
        db.execute_unprepared(
            r#"
            INSERT INTO proxy_policy_templates (
                user_id, template_id, name, policy_json, create_time, update_time
            ) VALUES (1, 'tpl-1', 'Default Split', '{"enabled":true}', '2026-12-31', '2026-12-31');
            UPDATE device_proxy_configs SET template_id = 'tpl-1'
            WHERE user_id = 1 AND device_id = 'dev-1';
            "#,
        )
        .await
        .unwrap();

        let tpl_row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT name, description, revision_sha256 \
                 FROM proxy_policy_templates WHERE user_id = 1 AND template_id = 'tpl-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tpl_row.try_get::<String>("", "name").unwrap(),
            "Default Split"
        );
        assert_eq!(tpl_row.try_get::<String>("", "description").unwrap(), "");
        assert_eq!(
            tpl_row.try_get::<String>("", "revision_sha256").unwrap(),
            ""
        );

        // down() removes template table and template_id column while preserving device_proxy_configs rows.
        Migration.down(&manager).await.unwrap();
        // Idempotent down() does not fail if already rolled back.
        Migration.down(&manager).await.unwrap();

        assert!(
            db.query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM proxy_policy_templates",
            ))
            .await
            .is_err()
        );
        let preserved = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT policy_json FROM device_proxy_configs WHERE user_id = 1 AND device_id = 'dev-1'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            preserved.try_get::<String>("", "policy_json").unwrap(),
            r#"{"enabled":true}"#
        );
        assert!(
            db.query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT template_id FROM device_proxy_configs",
            ))
            .await
            .is_err()
        );
    }
}
