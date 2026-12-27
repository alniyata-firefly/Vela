use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared(
            "ALTER TABLE network_members ADD COLUMN role TEXT NOT NULL DEFAULT 'mesh'",
        )
        .await?;
        conn.execute_unprepared(
            "ALTER TABLE network_members ADD COLUMN proxy_exit_config TEXT NULL",
        )
        .await?;
        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS network_proxy_policies (
                user_id INTEGER NOT NULL,
                network_id TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                revision_sha256 TEXT NOT NULL,
                create_time TEXT NOT NULL,
                update_time TEXT NOT NULL,
                PRIMARY KEY (user_id, network_id)
            )
            "#,
        )
        .await?;
        conn.execute_unprepared(
            r#"
            CREATE TABLE IF NOT EXISTS external_proxy_providers (
                user_id INTEGER NOT NULL,
                network_id TEXT NOT NULL,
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
                PRIMARY KEY (user_id, network_id, id)
            )
            "#,
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_unprepared("DROP TABLE IF EXISTS external_proxy_providers")
            .await?;
        conn.execute_unprepared("DROP TABLE IF EXISTS network_proxy_policies")
            .await?;
        conn.execute_unprepared("ALTER TABLE network_members DROP COLUMN proxy_exit_config")
            .await?;
        conn.execute_unprepared("ALTER TABLE network_members DROP COLUMN role")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    #[tokio::test]
    async fn migrates_member_roles_and_proxy_policy_tables() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE network_members (user_id INTEGER, network_id TEXT, id TEXT); \
             INSERT INTO network_members VALUES (1, 'net-1', 'm-1')",
        )
        .await
        .unwrap();
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();
        let row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT role, proxy_exit_config FROM network_members WHERE id = 'm-1'".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<String>("", "role").unwrap(), "mesh");
        assert!(
            row.try_get::<Option<String>>("", "proxy_exit_config")
                .unwrap()
                .is_none()
        );
        Migration.down(&manager).await.unwrap();
    }
}
