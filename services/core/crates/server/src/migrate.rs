//! `truvia migrate`: applies the embedded migrations as the owner role
//! (docs/architecture.md §4.1, §16). It reads `TRUVIA_DATABASE_MIGRATION_URL` only and is
//! idempotent: applied migrations are skipped, and concurrent runs serialize on sqlx's
//! advisory lock.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::Context as _;
use tracing::info;
use truvia_store::{MIGRATOR, PgPool};

use crate::config::{self, Env, MigrateConfig};
use crate::db;

/// How long `migrate` keeps retrying an unreachable database.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(30);

/// Loads the configuration, then connects and migrates.
pub fn main(env: &Env) -> anyhow::Result<()> {
    let config = config::load_migrate(env)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")?;
    runtime.block_on(run(&config))
}

async fn run(config: &MigrateConfig) -> anyhow::Result<()> {
    let pool = db::connect_with_retry(
        &config.database_url,
        2,
        CONNECT_BUDGET,
        config::DATABASE_MIGRATION_URL.name,
    )
    .await?;
    let result = migrate(&pool).await;
    pool.close().await;
    result
}

async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    let before = applied_versions(pool).await?;
    MIGRATOR
        .run(pool)
        .await
        .context("applying the migrations failed")?;
    let after = applied_versions(pool).await?;

    let mut newly_applied: usize = 0;
    for migration in MIGRATOR.iter() {
        if after.contains(&migration.version) && !before.contains(&migration.version) {
            newly_applied += 1;
            info!(
                version = migration.version,
                description = %migration.description,
                "migration applied"
            );
        }
    }
    let latest = after.last().copied();
    if newly_applied == 0 {
        info!(
            applied = 0,
            total = after.len(),
            latest_version = latest,
            "database schema is up to date"
        );
    } else {
        info!(
            applied = newly_applied,
            total = after.len(),
            latest_version = latest,
            "migrations complete"
        );
    }
    Ok(())
}

/// The versions recorded as successfully applied (empty on a fresh database).
async fn applied_versions(pool: &PgPool) -> anyhow::Result<BTreeSet<i64>> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await
        .context("could not read the applied migrations")?;
    if !exists {
        return Ok(BTreeSet::new());
    }
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(pool)
            .await
            .context("could not read the applied migrations")?;
    Ok(versions.into_iter().collect())
}
