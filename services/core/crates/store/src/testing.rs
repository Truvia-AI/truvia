//! Fixtures for integration tests (cargo feature `testing`, off by default and enabled only
//! through dev-dependencies). Used by this crate's tests and by truvia-core and truvia-api.
//!
//! Pools follow docs/architecture.md §14: the store's pool runs `SET ROLE truvia_app` on
//! every new connection, so code that bypasses [`TenantTx`] fails as it would in
//! production; a separate superuser pool serves only fixtures that must bypass row-level
//! security (backdating, suspending a tenant) and assertions.
//!
//! ```ignore
//! #[sqlx::test(migrations = "../../migrations")]
//! async fn example(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
//!     let db = TestDb::new(&connect_opts).await.unwrap();
//!     let project = create_tenant_project(&db.store, Environment::Test).await.unwrap();
//!     // ...
//!     db.close().await;
//! }
//! ```
//!
//! The harness's `PgPoolOptions` are not used: they draw from a parent pool shared by every
//! test in the binary, which parallel tests holding several connections can exhaust.
//! Close the pools at the end of each test so the harness can drop the database.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::credentials::{ApiKey, ClientToken, CredentialHasher, Pepper};
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::{ApiKeyId, PolicyId, ProjectId, SessionId, TenantId};
use truvia_domain::policy::{CheckSpecInput, PolicySpec, PolicySpecInput};
use truvia_domain::tenancy::{Environment, TenantStatus};
use truvia_domain::validation::{ExternalRef, Metadata, Name};

use crate::api_keys::{self, ApiKeyRecord, NewApiKey};
use crate::error::StoreError;
use crate::policies::{self, NewPolicy, PolicyRecord};
use crate::projects::{self, NewProject};
use crate::sessions::{self, NewSession, SessionAggregate};
use crate::store::{Scope, Store, TenantTx};
use crate::tenants;

/// The fixed pepper of [`test_hasher`] (32 bytes). Test-only: never configure it anywhere.
pub const TEST_PEPPER: &[u8; 32] = b"truvia-store-test-pepper-32bytes";

/// Options for the superuser fixture pool: small, idle connections closed quickly.
#[must_use]
pub fn admin_pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(3)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(30))
        .idle_timeout(Some(Duration::from_secs(1)))
}

/// Options for the store's pool in tests: every new connection runs `SET ROLE truvia_app`
/// (session level), as if the pool logged in as `truvia_app`.
#[must_use]
pub fn app_pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(5)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(30))
        .idle_timeout(Some(Duration::from_secs(1)))
        .after_connect(|conn, _metadata| {
            Box::pin(async move {
                sqlx::query("SET ROLE truvia_app")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
}

/// Connects the superuser pool to the test database (`connect_opts` from `#[sqlx::test]`).
pub async fn admin_pool(connect_opts: &PgConnectOptions) -> Result<PgPool, StoreError> {
    Ok(admin_pool_options()
        .connect_with(connect_opts.clone())
        .await?)
}

/// Connects the `truvia_app`-role pool to the test database.
pub async fn app_pool(connect_opts: &PgConnectOptions) -> Result<PgPool, StoreError> {
    Ok(app_pool_options()
        .connect_with(connect_opts.clone())
        .await?)
}

/// The pools of one test database.
#[derive(Debug, Clone)]
pub struct TestDb {
    /// Superuser pool: fixtures and assertions only.
    pub admin: PgPool,
    /// The `truvia_app`-role pool behind `store`.
    pub app: PgPool,
    /// The store under test.
    pub store: Store,
}

impl TestDb {
    /// Connects both pools.
    pub async fn new(connect_opts: &PgConnectOptions) -> Result<Self, StoreError> {
        let admin = admin_pool(connect_opts).await?;
        let app = app_pool(connect_opts).await?;
        Ok(Self {
            store: Store::new(app.clone()),
            admin,
            app,
        })
    }

    /// Closes both pools, so the harness can drop the test database.
    pub async fn close(self) {
        self.app.close().await;
        self.admin.close().await;
    }
}

/// A credential hasher with the fixed [`TEST_PEPPER`].
pub fn test_hasher() -> Result<CredentialHasher, StoreError> {
    let pepper = Pepper::from_bytes(TEST_PEPPER.to_vec())
        .map_err(|_| StoreError::misuse("invalid test pepper"))?;
    Ok(CredentialHasher::new(&pepper))
}

fn fixture_name(value: &str) -> Result<Name, StoreError> {
    Name::parse(value).map_err(|_| StoreError::misuse("invalid fixture name"))
}

/// A tenant and one of its projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectFixture {
    /// The tenant.
    pub tenant_id: TenantId,
    /// The project.
    pub project_id: ProjectId,
    /// The project's environment.
    pub environment: Environment,
}

impl ProjectFixture {
    /// The project scope (as an API key or client token would have).
    #[must_use]
    pub const fn scope(&self) -> Scope {
        Scope::project(self.tenant_id, self.project_id)
    }

    /// The tenant-level scope.
    #[must_use]
    pub const fn tenant_scope(&self) -> Scope {
        Scope::tenant(self.tenant_id)
    }
}

/// Creates an active tenant and a project in `environment`, through the store as
/// `truvia_app` (bootstrap in tenant scope).
pub async fn create_tenant_project(
    store: &Store,
    environment: Environment,
) -> Result<ProjectFixture, StoreError> {
    let tenant_id = TenantId::new();
    let mut tx = store.begin(Scope::tenant(tenant_id)).await?;
    tenants::insert(&mut tx, &fixture_name("Test tenant")?).await?;
    tx.commit().await?;
    create_project(store, tenant_id, environment).await
}

/// Creates another project in an existing tenant.
pub async fn create_project(
    store: &Store,
    tenant_id: TenantId,
    environment: Environment,
) -> Result<ProjectFixture, StoreError> {
    let project_id = ProjectId::new();
    let mut tx = store.begin(Scope::tenant(tenant_id)).await?;
    projects::insert(
        &mut tx,
        &NewProject {
            id: project_id,
            name: fixture_name("Test project")?,
            environment,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ProjectFixture {
        tenant_id,
        project_id,
        environment,
    })
}

/// An API key whose plaintext the test knows.
#[derive(Debug, Clone)]
pub struct ApiKeyFixture {
    /// The stored key.
    pub record: ApiKeyRecord,
    /// The plaintext key (`expose_secret()`).
    pub key: ApiKey,
    /// Its lookup hash under [`test_hasher`].
    pub hash: [u8; 32],
}

impl ApiKeyFixture {
    /// The key's id.
    #[must_use]
    pub const fn id(&self) -> ApiKeyId {
        self.record.id
    }
}

/// Creates an API key for the project (matching its environment), hashed with `hasher`.
pub async fn create_api_key(
    store: &Store,
    project: &ProjectFixture,
    hasher: &CredentialHasher,
) -> Result<ApiKeyFixture, StoreError> {
    let key = ApiKey::generate(project.environment)
        .map_err(|_| StoreError::Internal("randomness unavailable".into()))?;
    let hash = hasher.hash_api_key(&key);
    let mut tx = store.begin(project.scope()).await?;
    let record = api_keys::insert(
        &mut tx,
        &NewApiKey {
            name: fixture_name("Test key")?,
            key_hash: hash,
            display_prefix: key.display_prefix().to_owned(),
            expires_at: None,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ApiKeyFixture { record, key, hash })
}

/// An expanded, valid spec with the given checks (defaults for everything else).
pub fn policy_spec(checks: Vec<CheckSpecInput>) -> Result<PolicySpec, StoreError> {
    PolicySpecInput {
        checks,
        decision: Default::default(),
        session: Default::default(),
    }
    .expand()
    .map_err(|_| StoreError::misuse("invalid fixture policy spec"))
}

/// The documented example spec: one required `face_liveness` check, all defaults.
pub fn liveness_spec() -> Result<PolicySpec, StoreError> {
    policy_spec(vec![CheckSpecInput::new(EngineKind::FaceLiveness)])
}

/// Creates a policy (version 1) in the project.
pub async fn create_policy(
    store: &Store,
    project: &ProjectFixture,
    spec: &PolicySpec,
) -> Result<PolicyRecord, StoreError> {
    let mut tx = store.begin(project.scope()).await?;
    let policy = policies::create(
        &mut tx,
        &NewPolicy {
            name: fixture_name("Test policy")?,
            spec: spec.clone(),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(policy)
}

/// A session whose client token the test knows.
#[derive(Debug, Clone)]
pub struct SessionFixture {
    /// The session as created.
    pub aggregate: SessionAggregate,
    /// The plaintext client token.
    pub token: ClientToken,
    /// Its lookup hash under the hasher passed to [`create_session`].
    pub token_hash: [u8; 32],
}

impl SessionFixture {
    /// The session's id.
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.aggregate.session.id
    }
}

/// Creates a session for `policy_id` with an optional `external_ref`, a fresh client token
/// hashed with `hasher`, no return URL and empty metadata.
pub async fn create_session(
    store: &Store,
    project: &ProjectFixture,
    policy_id: PolicyId,
    external_ref: Option<&str>,
    hasher: &CredentialHasher,
) -> Result<SessionFixture, StoreError> {
    let token = ClientToken::generate()
        .map_err(|_| StoreError::Internal("randomness unavailable".into()))?;
    let token_hash = hasher.hash_client_token(&token);
    let external_ref = external_ref
        .map(|value| {
            ExternalRef::parse(value)
                .map_err(|_| StoreError::misuse("invalid fixture external_ref"))
        })
        .transpose()?;
    let mut tx = store.begin(project.scope()).await?;
    let aggregate = sessions::insert(
        &mut tx,
        &NewSession {
            policy_id,
            external_ref,
            return_url: None,
            metadata: Metadata::default(),
            client_token_hash: token_hash,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(SessionFixture {
        aggregate,
        token,
        token_hash,
    })
}

fn millis(ago: Duration) -> Result<i64, StoreError> {
    i64::try_from(ago.as_millis()).map_err(|_| StoreError::misuse("backdating out of range"))
}

/// Sets a session's `expires_at` to `now() - ago` (superuser pool). `purge_after` is kept.
pub async fn backdate_expires_at(
    admin: &PgPool,
    session_id: SessionId,
    ago: Duration,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE verification_sessions
            SET expires_at = now() - $2 * interval '1 millisecond'
          WHERE id = $1",
    )
    .bind(session_id.as_uuid())
    .bind(millis(ago)?)
    .execute(admin)
    .await?;
    Ok(())
}

/// Sets a session's `processing_deadline` to `now() - ago` (superuser pool).
pub async fn backdate_processing_deadline(
    admin: &PgPool,
    session_id: SessionId,
    ago: Duration,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE verification_sessions
            SET processing_deadline = now() - $2 * interval '1 millisecond'
          WHERE id = $1",
    )
    .bind(session_id.as_uuid())
    .bind(millis(ago)?)
    .execute(admin)
    .await?;
    Ok(())
}

/// Sets a session's `purge_after` to `now() - ago` (superuser pool): the aggregate becomes
/// invisible and due for the purge.
pub async fn backdate_purge_after(
    admin: &PgPool,
    session_id: SessionId,
    ago: Duration,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE verification_sessions
            SET purge_after = now() - $2 * interval '1 millisecond'
          WHERE id = $1",
    )
    .bind(session_id.as_uuid())
    .bind(millis(ago)?)
    .execute(admin)
    .await?;
    Ok(())
}

/// Sets an API key's `expires_at` to `now() - ago` (superuser pool).
pub async fn backdate_api_key_expires_at(
    admin: &PgPool,
    key_id: ApiKeyId,
    ago: Duration,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE api_keys SET expires_at = now() - $2 * interval '1 millisecond' WHERE id = $1",
    )
    .bind(key_id.as_uuid())
    .bind(millis(ago)?)
    .execute(admin)
    .await?;
    Ok(())
}

/// Sets an API key's `last_used_at` to `now() - ago` (superuser pool).
pub async fn backdate_api_key_last_used_at(
    admin: &PgPool,
    key_id: ApiKeyId,
    ago: Duration,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE api_keys SET last_used_at = now() - $2 * interval '1 millisecond' WHERE id = $1",
    )
    .bind(key_id.as_uuid())
    .bind(millis(ago)?)
    .execute(admin)
    .await?;
    Ok(())
}

/// Sets a tenant's status (superuser pool), e.g. to suspend it.
pub async fn set_tenant_status(
    admin: &PgPool,
    tenant_id: TenantId,
    status: TenantStatus,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE tenants SET status = $2, updated_at = now() WHERE id = $1")
        .bind(tenant_id.as_uuid())
        .bind(status.as_str())
        .execute(admin)
        .await?;
    Ok(())
}

/// The backend process id of the transaction's connection, to prove that several
/// transactions ran on one connection.
pub async fn backend_pid(tx: &mut TenantTx<'_>) -> Result<i32, StoreError> {
    Ok(sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(tx.conn())
        .await?)
}
