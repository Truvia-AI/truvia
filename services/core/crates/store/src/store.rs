//! The store handle, tenant transactions and pre-authentication lookups
//! (docs/architecture.md §3.2, §5.4, §6.1, §10).

use std::fmt;
use std::time::{Duration, Instant};

use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use truvia_domain::ids::{ApiKeyId, ProjectId, SessionId, TenantId};
use truvia_domain::tenancy::Environment;
use uuid::Uuid;

use crate::error::StoreError;

/// The PostgreSQL side of Truvia. Cheap to clone: it wraps a connection pool.
///
/// The pool should connect as `truvia_app` (see [`crate::connect`]). Tenant data is reached
/// only through [`Store::begin`], which opens a [`TenantTx`]; the other methods are the
/// pre-authentication lookups, the retention purge and health checks.
#[derive(Clone)]
pub struct Store {
    pool: PgPool,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

/// Whose data a [`TenantTx`] may see: one tenant, and for project-scoped principals one of
/// its projects. Tenant-level tables (`tenants`, `projects`) need only the tenant; every
/// other table also needs the project. `audit_events` is split: events about project-owned
/// targets are visible only in their project's scope, tenant-level events only in a tenant
/// scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    /// The tenant (`app.tenant_id`).
    pub tenant_id: TenantId,
    /// The project (`app.project_id`), when the principal is project-scoped.
    pub project_id: Option<ProjectId>,
}

impl Scope {
    /// Tenant-level scope: project-owned tables are invisible.
    #[must_use]
    pub const fn tenant(tenant_id: TenantId) -> Self {
        Self {
            tenant_id,
            project_id: None,
        }
    }

    /// Project-level scope, as for API keys and client tokens.
    #[must_use]
    pub const fn project(tenant_id: TenantId, project_id: ProjectId) -> Self {
        Self {
            tenant_id,
            project_id: Some(project_id),
        }
    }
}

/// A tenant-scoped unit of work: a database transaction that began with
/// `SET LOCAL ROLE truvia_app` and transaction-local `app.tenant_id` / `app.project_id`
/// settings, so row-level security applies to everything inside it.
///
/// Every repository function takes `&mut TenantTx<'_>`. Dropping it without
/// [`TenantTx::commit`] rolls back.
pub struct TenantTx<'a> {
    tx: Transaction<'a, Postgres>,
    scope: Scope,
}

impl fmt::Debug for TenantTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantTx")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl TenantTx<'_> {
    /// The scope the transaction runs in.
    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// Commits the transaction.
    pub async fn commit(self) -> Result<(), StoreError> {
        Ok(self.tx.commit().await?)
    }

    /// Rolls the transaction back explicitly (dropping it does the same).
    pub async fn rollback(self) -> Result<(), StoreError> {
        Ok(self.tx.rollback().await?)
    }

    /// Narrows a tenant-scoped transaction to one of its tenant's projects, transaction-locally
    /// (`set_config('app.project_id', $1, true)`), so one atomic unit of work can write
    /// tenant-level rows first and project-owned rows after (bootstrap). Fails with a misuse
    /// error when the transaction is already project-scoped.
    pub async fn enter_project(&mut self, project_id: ProjectId) -> Result<(), StoreError> {
        if self.scope.project_id.is_some() {
            return Err(StoreError::misuse(
                "enter_project needs a tenant-scoped TenantTx",
            ));
        }
        sqlx::query("SELECT set_config('app.project_id', $1, true)")
            .bind(project_id.as_uuid().to_string())
            .execute(&mut *self.tx)
            .await?;
        self.scope = Scope::project(self.scope.tenant_id, project_id);
        Ok(())
    }

    /// The transaction's connection, for repositories only.
    pub(crate) fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// The tenant, for the explicit `tenant_id` filters repositories add on top of RLS.
    pub(crate) const fn tenant_id(&self) -> TenantId {
        self.scope.tenant_id
    }

    /// The tenant and project of a project-scoped transaction.
    pub(crate) fn project_scope(&self) -> Result<(TenantId, ProjectId), StoreError> {
        match self.scope.project_id {
            Some(project_id) => Ok((self.scope.tenant_id, project_id)),
            None => Err(StoreError::misuse(
                "a project-scoped TenantTx is required for project-owned tables",
            )),
        }
    }
}

/// A usable API key, as returned by `auth_resolve_api_key` (§5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiKeyAuth {
    /// The key.
    pub api_key_id: ApiKeyId,
    /// Its tenant (active).
    pub tenant_id: TenantId,
    /// Its project.
    pub project_id: ProjectId,
    /// The project's environment. Authentication must fail unless it matches the key's
    /// `tvsk_live_` / `tvsk_test_` prefix.
    pub environment: Environment,
}

/// A usable client token, as returned by `auth_resolve_client_token` (§5.4): the session
/// is not past `expires_at` or `purge_after` and its tenant is active, whatever the status.
/// The project's environment is not part of the lookup; read it with
/// [`crate::projects::get`] inside the request's [`TenantTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAuth {
    /// The session the token belongs to.
    pub session_id: SessionId,
    /// Its tenant (active).
    pub tenant_id: TenantId,
    /// Its project.
    pub project_id: ProjectId,
}

#[derive(sqlx::FromRow)]
struct ApiKeyAuthRow {
    api_key_id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    environment: String,
}

#[derive(sqlx::FromRow)]
struct ClientAuthRow {
    session_id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
}

/// Restricts table names reported by the RLS self-check to plain identifiers, so the error
/// never carries arbitrary catalog text.
fn reportable_table_name(name: &str) -> &str {
    let plain = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain { name } else { "<non-identifier name>" }
}

impl Store {
    /// Wraps a pool. It should connect as `truvia_app`; see [`crate::connect`].
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Closes the pool, waiting for checked-out connections to return (graceful shutdown).
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Round-trips `SELECT 1` and returns the latency.
    pub async fn ping(&self) -> Result<Duration, StoreError> {
        let started = Instant::now();
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(started.elapsed())
    }

    /// The startup RLS self-check (§6.1): in a rolled-back transaction, as `truvia_app`,
    /// lists the relations in schema `public` (except `_sqlx_migrations`) for which
    /// row-level security is not active. Any such table (RLS not enabled, a bypassing role,
    /// or `truvia_app` owning the table) fails the check with [`StoreError::Internal`]
    /// naming the tables.
    pub async fn rls_self_check(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE truvia_app")
            .execute(&mut *tx)
            .await?;
        let unprotected: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text
               FROM pg_catalog.pg_class AS c
               JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
              WHERE n.nspname = 'public'
                AND c.relkind IN ('r', 'p', 'm', 'f')
                AND c.relname <> '_sqlx_migrations'
                AND NOT pg_catalog.row_security_active(c.oid)
              ORDER BY c.relname",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.rollback().await?;
        if unprotected.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = unprotected
            .iter()
            .map(|name| reportable_table_name(name))
            .collect();
        Err(StoreError::Internal(format!(
            "rls self-check failed: row-level security is not active for truvia_app on: {}",
            names.join(", ")
        )))
    }

    /// Whether the pool's login role (`session_user`) is a superuser or bypasses RLS. In
    /// production, `truvia serve` refuses to start when it is (§6.1).
    pub async fn session_user_is_privileged(&self) -> Result<bool, StoreError> {
        let privileged: Option<bool> = sqlx::query_scalar(
            "SELECT rolsuper OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = session_user",
        )
        .fetch_optional(&self.pool)
        .await?;
        // A login role always exists; if it somehow does not, assume the worst.
        Ok(privileged.unwrap_or(true))
    }

    /// Resolves an API key by its lookup hash through `auth_resolve_api_key`. `None` unless
    /// the key is usable: not revoked, not expired, tenant active.
    pub async fn resolve_api_key(
        &self,
        key_hash: &[u8; 32],
    ) -> Result<Option<ApiKeyAuth>, StoreError> {
        let row: Option<ApiKeyAuthRow> = sqlx::query_as(
            "SELECT api_key_id, tenant_id, project_id, environment
               FROM public.auth_resolve_api_key($1)",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let environment = Environment::try_from(row.environment)
                .map_err(|_| StoreError::invalid_stored("projects.environment"))?;
            Ok(ApiKeyAuth {
                api_key_id: ApiKeyId::from_uuid(row.api_key_id),
                tenant_id: TenantId::from_uuid(row.tenant_id),
                project_id: ProjectId::from_uuid(row.project_id),
                environment,
            })
        })
        .transpose()
    }

    /// Resolves a client token by its lookup hash through `auth_resolve_client_token`.
    /// `None` once the session is past `expires_at` or `purge_after` (redacted), or its
    /// tenant is suspended.
    pub async fn resolve_client_token(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<ClientAuth>, StoreError> {
        let row: Option<ClientAuthRow> = sqlx::query_as(
            "SELECT session_id, tenant_id, project_id
               FROM public.auth_resolve_client_token($1)",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| ClientAuth {
            session_id: SessionId::from_uuid(row.session_id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            project_id: ProjectId::from_uuid(row.project_id),
        }))
    }

    /// Runs the retention purge once through `purge_expired_sessions` (§10): hard-deletes up
    /// to `batch` session aggregates past `purge_after`, writes one `retention.purged`
    /// audit event per affected tenant, and returns the number of sessions purged. Call it
    /// in a loop until it returns less than `batch` to drain a backlog. `batch` must be at
    /// least 1.
    pub async fn purge_expired_sessions(&self, batch: i32) -> Result<i32, StoreError> {
        if batch < 1 {
            return Err(StoreError::misuse("the purge batch must be at least 1"));
        }
        let purged: i32 = sqlx::query_scalar("SELECT public.purge_expired_sessions($1)")
            .bind(batch)
            .fetch_one(&self.pool)
            .await?;
        Ok(purged)
    }

    /// Begins a [`TenantTx`]: `BEGIN`, `SET LOCAL ROLE truvia_app`, then
    /// `set_config('app.tenant_id', $1, true)` and `set_config('app.project_id', $2, true)`
    /// (empty for a tenant-level scope). The settings are transaction-local, so they never
    /// leak to the next user of the pooled connection.
    pub async fn begin(&self, scope: Scope) -> Result<TenantTx<'_>, StoreError> {
        let mut tx = self.pool.begin().await?;
        // SET takes no bind parameters; the role name is a literal.
        sqlx::query("SET LOCAL ROLE truvia_app")
            .execute(&mut *tx)
            .await?;
        let project = scope
            .project_id
            .map(|project_id| project_id.as_uuid().to_string())
            .unwrap_or_default();
        sqlx::query(
            "SELECT set_config('app.tenant_id', $1, true), set_config('app.project_id', $2, true)",
        )
        .bind(scope.tenant_id.as_uuid().to_string())
        .bind(project)
        .execute(&mut *tx)
        .await?;
        Ok(TenantTx { tx, scope })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_constructors() {
        let tenant = TenantId::new();
        let project = ProjectId::new();
        assert_eq!(Scope::tenant(tenant).project_id, None);
        assert_eq!(Scope::project(tenant, project).project_id, Some(project));
        assert_eq!(Scope::project(tenant, project).tenant_id, tenant);
    }

    #[test]
    fn only_plain_identifiers_are_reported() {
        assert_eq!(reportable_table_name("probe_table"), "probe_table");
        assert_eq!(
            reportable_table_name("Robert'); DROP TABLE x;--"),
            "<non-identifier name>"
        );
        assert_eq!(reportable_table_name(""), "<non-identifier name>");
    }
}
