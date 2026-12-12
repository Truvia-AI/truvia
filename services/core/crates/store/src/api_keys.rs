//! API keys (docs/architecture.md §5.4). Only the HMAC lookup hash and a non-secret display
//! prefix are stored; authentication goes through [`crate::Store::resolve_api_key`].

use time::OffsetDateTime;
use truvia_domain::ids::{ApiKeyId, ProjectId, TenantId};
use truvia_domain::validation::Name;
use uuid::Uuid;

use crate::decode;
use crate::error::StoreError;
use crate::store::TenantTx;

/// An API key to create in the transaction's project.
#[derive(Clone, PartialEq, Eq)]
pub struct NewApiKey {
    /// Display name.
    pub name: Name,
    /// `CredentialHasher::hash_api_key(&key)`; the plaintext never reaches the store.
    pub key_hash: [u8; 32],
    /// `ApiKey::display_prefix()`, e.g. `tvsk_test_Ab3d`.
    pub display_prefix: String,
    /// When the key stops authenticating, if ever.
    pub expires_at: Option<OffsetDateTime>,
}

impl std::fmt::Debug for NewApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewApiKey")
            .field("name", &self.name)
            .field("display_prefix", &self.display_prefix)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A stored API key (never the secret or its hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    /// Id.
    pub id: ApiKeyId,
    /// Tenant.
    pub tenant_id: TenantId,
    /// The one project the key acts on.
    pub project_id: ProjectId,
    /// Display name.
    pub name: Name,
    /// Non-secret prefix, e.g. `tvsk_test_Ab3d`.
    pub display_prefix: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last successful authentication, recorded at most once a minute.
    pub last_used_at: Option<OffsetDateTime>,
    /// Expiry, if any.
    pub expires_at: Option<OffsetDateTime>,
    /// Revocation time, if revoked.
    pub revoked_at: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct ApiKeyRow {
    id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    name: String,
    display_prefix: String,
    created_at: OffsetDateTime,
    last_used_at: Option<OffsetDateTime>,
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

impl TryFrom<ApiKeyRow> for ApiKeyRecord {
    type Error = StoreError;

    fn try_from(row: ApiKeyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: ApiKeyId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            project_id: ProjectId::from_uuid(row.project_id),
            name: decode::name(&row.name, "api_keys.name")?,
            display_prefix: row.display_prefix,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
        })
    }
}

/// The columns [`ApiKeyRow`] reads, as a literal for `concat!` (queries are `&'static str`).
macro_rules! api_key_columns {
    () => {
        "id, tenant_id, project_id, name, display_prefix, created_at, last_used_at, \
         expires_at, revoked_at"
    };
}

/// Creates a key in the transaction's project.
///
/// Errors: [`StoreError::Conflict`] (`api_key_hash_exists`) if the hash is taken;
/// [`StoreError::NotFound`] if the project does not exist in the tenant (foreign key).
pub async fn insert(tx: &mut TenantTx<'_>, key: &NewApiKey) -> Result<ApiKeyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: ApiKeyRow = sqlx::query_as(concat!(
        "INSERT INTO api_keys
                (id, tenant_id, project_id, name, key_hash, display_prefix, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now(), $7)
         RETURNING ",
        api_key_columns!()
    ))
    .bind(ApiKeyId::new().as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(key.name.as_str())
    .bind(key.key_hash)
    .bind(key.display_prefix.as_str())
    .bind(key.expires_at)
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// Reads a key of the transaction's project.
pub async fn get(tx: &mut TenantTx<'_>, id: ApiKeyId) -> Result<ApiKeyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: ApiKeyRow = sqlx::query_as(concat!(
        "SELECT ",
        api_key_columns!(),
        " FROM api_keys WHERE id = $1 AND tenant_id = $2 AND project_id = $3"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// Records a successful authentication, at most once a minute per key: one statement that
/// sets `last_used_at = now()` only if it is null or older than a minute. Returns whether it
/// wrote. A key outside the transaction's project is simply not updated (`false`).
pub async fn touch_last_used(tx: &mut TenantTx<'_>, id: ApiKeyId) -> Result<bool, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let result = sqlx::query(
        "UPDATE api_keys
            SET last_used_at = now()
          WHERE id = $1 AND tenant_id = $2 AND project_id = $3
            AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The outcome of [`revoke`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedApiKey {
    /// The key after the call, with its (first) `revoked_at`.
    pub key: ApiKeyRecord,
    /// Whether this call revoked it; `false` when it already was.
    pub newly_revoked: bool,
}

/// Revokes a key of the transaction's project. Idempotent: the first `revoked_at` is kept,
/// and [`RevokedApiKey::newly_revoked`] tells whether this call set it (so the caller audits
/// only the first revocation). Concurrent revokes serialize on the row lock; exactly one
/// sees `newly_revoked`.
///
/// Errors: [`StoreError::NotFound`] for an unknown key or one of another project or tenant.
pub async fn revoke(tx: &mut TenantTx<'_>, id: ApiKeyId) -> Result<RevokedApiKey, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: Option<ApiKeyRow> = sqlx::query_as(concat!(
        "UPDATE api_keys
            SET revoked_at = now()
          WHERE id = $1 AND tenant_id = $2 AND project_id = $3 AND revoked_at IS NULL
         RETURNING ",
        api_key_columns!()
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    match row {
        Some(row) => Ok(RevokedApiKey {
            key: row.try_into()?,
            newly_revoked: true,
        }),
        None => Ok(RevokedApiKey {
            key: get(tx, id).await?,
            newly_revoked: false,
        }),
    }
}
