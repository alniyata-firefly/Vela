use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS proxy_plane_configs (
                user_id INTEGER PRIMARY KEY,
                plane_instance_id TEXT NOT NULL,
                plane_network_name TEXT NOT NULL,
                plane_network_secret TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS proxy_exits (
                user_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                name TEXT NOT NULL,
                region TEXT NOT NULL DEFAULT '',
                virtual_ipv4 TEXT NOT NULL,
                proxy_exit_config TEXT NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS proxy_clients (
                user_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                virtual_ipv4 TEXT NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            )
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS proxy_providers (
                user_id INTEGER NOT NULL,
                id TEXT NOT NULL,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                format TEXT NOT NULL DEFAULT 'auto',
                update_interval_secs INTEGER NOT NULL DEFAULT 86400,
                include_regex TEXT NULL,
                exclude_regex TEXT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                last_sync_unix INTEGER NULL,
                last_error TEXT NULL,
                content_sha256 TEXT NULL,
                cached_endpoints_json TEXT NOT NULL DEFAULT '[]',
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, id)
            )
            "#,
        )
        .await?;

        // Upgrade any legacy network-scoped proxy policies/providers/exits into the standalone plane.
        conn.execute_unprepared(
            r#"
            INSERT OR IGNORE INTO proxy_plane_configs (
                user_id, plane_instance_id, plane_network_name, plane_network_secret,
                policy_json, revision_sha256, create_time, update_time
            )
            SELECT
                p.user_id,
                p.network_id,
                'vela-proxy-' || substr(replace(p.network_id, '-', ''), 1, 12),
                hex(randomblob(24)),
                p.policy_json,
                p.revision_sha256,
                p.create_time,
                p.update_time
            FROM network_proxy_policies p
            INNER JOIN (
                SELECT user_id, MAX(update_time) AS max_u
                FROM network_proxy_policies
                GROUP BY user_id
            ) latest ON latest.user_id = p.user_id AND latest.max_u = p.update_time
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            INSERT OR IGNORE INTO proxy_providers (
                user_id, id, name, url, format, update_interval_secs,
                include_regex, exclude_regex, enabled, last_sync_unix, last_error,
                content_sha256, cached_endpoints_json, create_time, update_time
            )
            SELECT
                user_id, id, name, url, format, update_interval_secs,
                include_regex, exclude_regex, enabled, last_sync_unix, last_error,
                content_sha256, cached_endpoints_json, create_time, update_time
            FROM external_proxy_providers
            "#,
        )
        .await?;

        conn.execute_unprepared(
            r#"
            INSERT OR IGNORE INTO proxy_exits (
                user_id, device_id, name, region, virtual_ipv4, proxy_exit_config,
                enabled, create_time, update_time
            )
            SELECT
                m.user_id,
                m.device_id,
                COALESCE(NULLIF(m.hostname_override, ''), m.device_id),
                '',
                '100.127.0.' || (10 + (ROW_NUMBER() OVER (PARTITION BY m.user_id ORDER BY m.create_time, m.device_id) - 1)),
                m.proxy_exit_config,
                1,
                m.create_time,
                m.update_time
            FROM network_members m
            WHERE m.role = 'proxy_exit' AND m.proxy_exit_config IS NOT NULL
            "#,
        )
        .await?;

        // Detach migrated legacy proxy_exit rows from mesh network_members so mesh and proxy stay cleanly separated.
        conn.execute_unprepared("DELETE FROM network_members WHERE role = 'proxy_exit'")
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_providers")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_clients")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_exits")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS proxy_plane_configs")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    #[tokio::test]
    async fn migrates_legacy_network_proxy_data_to_standalone_proxy_plane() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            r#"
            CREATE TABLE network_members (
                user_id INTEGER, network_id TEXT, id TEXT, device_id TEXT,
                hostname_override TEXT, role TEXT, proxy_exit_config TEXT,
                create_time TEXT, update_time TEXT
            );
            CREATE TABLE network_proxy_policies (
                user_id INTEGER, network_id TEXT, policy_json TEXT,
                revision_sha256 TEXT, create_time TEXT, update_time TEXT
            );
            CREATE TABLE external_proxy_providers (
                user_id INTEGER, network_id TEXT, id TEXT, name TEXT, url TEXT,
                format TEXT, update_interval_secs INTEGER, include_regex TEXT,
                exclude_regex TEXT, enabled BOOLEAN, last_sync_unix INTEGER,
                last_error TEXT, content_sha256 TEXT, cached_endpoints_json TEXT,
                create_time TEXT, update_time TEXT
            );
            INSERT INTO network_members VALUES (
                1, '11111111-1111-1111-1111-111111111111', 'm-exit', 'dev-exit',
                'tw-exit', 'proxy_exit', '{"region":"TW"}', '2026-12-26', '2026-12-26'
            );
            INSERT INTO network_members VALUES (
                1, '11111111-1111-1111-1111-111111111111', 'm-mesh', 'dev-mesh',
                'macbook', 'mesh', NULL, '2026-12-26', '2026-12-26'
            );
            INSERT INTO network_proxy_policies VALUES (
                1, '11111111-1111-1111-1111-111111111111', '{"enabled":true}',
                'rev1', '2026-12-26', '2026-12-26'
            );
            INSERT INTO external_proxy_providers VALUES (
                1, '11111111-1111-1111-1111-111111111111', 'p-1', 'sub', 'https://a',
                'clash', 3600, NULL, NULL, 1, 100, NULL, 'sha', '[]', '2026-12-26', '2026-12-26'
            );
            "#,
        )
        .await
        .unwrap();

        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();

        let exit_row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT device_id, name, virtual_ipv4 FROM proxy_exits WHERE user_id = 1",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            exit_row.try_get::<String>("", "device_id").unwrap(),
            "dev-exit"
        );
        assert_eq!(exit_row.try_get::<String>("", "name").unwrap(), "tw-exit");
        assert_eq!(
            exit_row.try_get::<String>("", "virtual_ipv4").unwrap(),
            "100.127.0.10"
        );

        let remaining_members = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM network_members",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(remaining_members.try_get::<i64>("", "cnt").unwrap(), 1);

        let prov_cnt = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS cnt FROM proxy_providers WHERE user_id = 1",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prov_cnt.try_get::<i64>("", "cnt").unwrap(), 1);

        Migration.down(&manager).await.unwrap();
    }
}
