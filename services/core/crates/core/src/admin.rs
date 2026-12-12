//! Operator use cases: bootstrap, API key issuance and revocation, and the retention purge
//! (docs/architecture.md §4.1, §5.4, §6.1, §10). They have no principal: the admin CLI and truvia-server's periodic purge call them
//! directly, as [`Actor::Admin`](crate::Actor::Admin).
//!
//! Each `truvia` subcommand reads only the configuration it needs (§4.1), so both services
//! can also be built without the rest of the Core: [`AdminService::new`] needs the database
//! and the pepper (`truvia admin bootstrap`, `create-key` and `revoke-key`),
//! [`RetentionPurge::new`] only the database (`truvia admin purge`).

use std::fmt;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::info;
use truvia_domain::audit::{
    ApiKeyCreatedMetadata, ApiKeyRevokedMetadata, AuditActor, AuditMetadata, AuditTarget,
    NoMetadata,
};
use truvia_domain::credentials::{ApiKey, CredentialHasher, Pepper};
use truvia_domain::errors::{FieldError, FieldErrorCode};
use truvia_domain::ids::{ApiKeyId, ProjectId, TenantId};
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::Name;
use truvia_store::api_keys::{self, NewApiKey};
use truvia_store::projects::{self, NewProject};
use truvia_store::{Scope, Store, StoreError, TenantTx, tenants};

use crate::error::CoreError;
use crate::principal::RequestCtx;
use crate::shared::audit;

/// The API key name used when bootstrap is not given one.
pub const DEFAULT_API_KEY_NAME: &str = "default";

/// Upper bound on the batches of one [`RetentionPurge::purge_all`] call, so a pathological
/// backlog cannot keep it running forever; the next call continues.
pub const MAX_PURGE_BATCHES: u32 = 10_000;

/// `truvia admin bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapInput {
    /// The tenant's display name (1 to 200 characters).
    pub tenant_name: String,
    /// The project's display name (1 to 200 characters).
    pub project_name: String,
    /// The project's environment; the API key is issued for it.
    pub environment: Environment,
    /// The API key's display name; [`DEFAULT_API_KEY_NAME`] when `None`.
    pub key_name: Option<String>,
}

/// What bootstrap created. The plaintext key is returned exactly once; only its HMAC is
/// stored. `Debug` redacts it.
#[derive(Debug, Clone)]
pub struct BootstrapResult {
    /// The new tenant.
    pub tenant_id: TenantId,
    /// The new project.
    pub project_id: ProjectId,
    /// The project's environment.
    pub environment: Environment,
    /// The new API key's id.
    pub api_key_id: ApiKeyId,
    /// The plaintext API key (`expose_secret()`); show it once and never log it.
    pub api_key: ApiKey,
}

/// `truvia admin create-key`: a new API key for an existing project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateApiKeyInput {
    /// The project's tenant.
    pub tenant_id: TenantId,
    /// The project the key acts on.
    pub project_id: ProjectId,
    /// The key's display name; [`DEFAULT_API_KEY_NAME`] when `None`.
    pub key_name: Option<String>,
    /// When the key stops authenticating; never when `None`. Must be in the future.
    pub expires_at: Option<OffsetDateTime>,
}

/// Parses an `expires_at` given as RFC 3339 text, as the admin CLI receives it (e.g.
/// `2030-06-01T00:00:00Z`). The error names the field and never echoes the value.
///
/// Errors: a [`FieldError`] (`expires_at`, `invalid_format`).
pub fn parse_expires_at(value: &str) -> Result<OffsetDateTime, FieldError> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| {
        FieldError::new(
            "expires_at",
            FieldErrorCode::InvalidFormat,
            "must be an RFC 3339 timestamp, e.g. 2030-06-01T00:00:00Z",
        )
    })
}

/// A key created by [`AdminService::create_api_key`]. The plaintext key is returned exactly
/// once; only its HMAC is stored. `Debug` redacts it.
#[derive(Debug, Clone)]
pub struct CreatedApiKey {
    /// The project's tenant.
    pub tenant_id: TenantId,
    /// The project.
    pub project_id: ProjectId,
    /// The project's stored environment, which the key's prefix matches.
    pub environment: Environment,
    /// The new key's id.
    pub api_key_id: ApiKeyId,
    /// The plaintext API key (`expose_secret()`); show it once and never log it.
    pub api_key: ApiKey,
    /// When the key expires, if ever.
    pub expires_at: Option<OffsetDateTime>,
}

impl CreatedApiKey {
    /// [`CreatedApiKey::expires_at`] in RFC 3339 (UTC), as the admin CLI prints it.
    #[must_use]
    pub fn expires_at_rfc3339(&self) -> Option<String> {
        self.expires_at.and_then(rfc3339)
    }
}

/// The outcome of [`AdminService::revoke_api_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokedApiKey {
    /// The key.
    pub api_key_id: ApiKeyId,
    /// When it was (first) revoked.
    pub revoked_at: OffsetDateTime,
    /// Whether this call revoked it; `false` when it already was.
    pub newly_revoked: bool,
}

impl RevokedApiKey {
    /// [`RevokedApiKey::revoked_at`] in RFC 3339 (UTC), as the admin CLI prints it.
    #[must_use]
    pub fn revoked_at_rfc3339(&self) -> Option<String> {
        rfc3339(self.revoked_at)
    }
}

/// A timestamp in RFC 3339, normalized to UTC; `None` only for years RFC 3339 cannot
/// represent.
fn rfc3339(at: OffsetDateTime) -> Option<String> {
    at.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok()
}

/// Operator use cases: bootstrap, API key issuance and revocation, and the retention purge.
#[derive(Clone)]
pub struct AdminService {
    store: Store,
    hasher: CredentialHasher,
    retention: RetentionPurge,
    revoker: ApiKeyRevoker,
}

impl fmt::Debug for AdminService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminService").finish_non_exhaustive()
    }
}

/// Validates a display name, reporting errors under `field`.
fn name(value: &str, field: &str) -> Result<Name, FieldError> {
    Name::parse(value).map_err(|error| FieldError {
        field: field.to_owned(),
        ..error
    })
}

impl AdminService {
    /// The operator use cases without the rest of the Core, for `truvia admin bootstrap` and
    /// `create-key`, which read only `TRUVIA_DATABASE_URL` and `TRUVIA_SECRET_PEPPER`. [`crate::Core`]
    /// builds the same service as `core.admin`. Performs no I/O.
    #[must_use]
    pub fn new(store: Store, pepper: &Pepper) -> Self {
        Self::with_hasher(store, CredentialHasher::new(pepper))
    }

    pub(crate) fn with_hasher(store: Store, hasher: CredentialHasher) -> Self {
        Self {
            retention: RetentionPurge::new(store.clone()),
            revoker: ApiKeyRevoker::new(store.clone()),
            store,
            hasher,
        }
    }

    /// Creates a tenant, a project and an API key for it, with audit `tenant.created`,
    /// `project.created` and `api_key.created` (actor `admin`), atomically in one tenant
    /// transaction as `truvia_app` (row-level security applies). Returns the ids and the
    /// plaintext key.
    ///
    /// Errors: [`CoreError::Validation`] for invalid names (`tenant_name`, `project_name`,
    /// `key_name`).
    pub async fn bootstrap(
        &self,
        input: BootstrapInput,
        ctx: &RequestCtx,
    ) -> Result<BootstrapResult, CoreError> {
        let key_name = input.key_name.as_deref().unwrap_or(DEFAULT_API_KEY_NAME);
        let names = [
            name(&input.tenant_name, "tenant_name"),
            name(&input.project_name, "project_name"),
            name(key_name, "key_name"),
        ];
        let errors: Vec<FieldError> = names
            .iter()
            .filter_map(|result| result.as_ref().err().cloned())
            .collect();
        let [Ok(tenant_name), Ok(project_name), Ok(key_name)] = names else {
            return Err(CoreError::Validation(errors));
        };

        let tenant_id = TenantId::new();
        let project_id = ProjectId::new();
        let environment = input.environment;
        let api_key = ApiKey::generate(environment)
            .map_err(|_| CoreError::Internal("the OS random number generator failed".into()))?;

        // Tenant-level rows and their audit events first, in the tenant scope; then the
        // project-owned key, in the project scope of the same transaction.
        let mut tx = self.store.begin(Scope::tenant(tenant_id)).await?;
        tenants::insert(&mut tx, &tenant_name).await?;
        audit(
            &mut tx,
            AuditActor::Admin,
            AuditTarget::Tenant(tenant_id),
            AuditMetadata::TenantCreated(NoMetadata {}),
            ctx,
        )
        .await?;
        projects::insert(
            &mut tx,
            &NewProject {
                id: project_id,
                name: project_name,
                environment,
            },
        )
        .await?;
        audit(
            &mut tx,
            AuditActor::Admin,
            AuditTarget::Project(project_id),
            AuditMetadata::ProjectCreated(NoMetadata {}),
            ctx,
        )
        .await?;
        tx.enter_project(project_id).await?;
        let key_id = self
            .insert_key(&mut tx, &api_key, key_name, None, ctx)
            .await?;
        tx.commit().await?;
        info!(
            tenant_id = %tenant_id,
            project_id = %project_id,
            api_key_id = %key_id,
            environment = %environment,
            "tenant bootstrapped"
        );
        Ok(BootstrapResult {
            tenant_id,
            project_id,
            environment,
            api_key_id: key_id,
            api_key,
        })
    }

    /// Stores `api_key` in the transaction's project and audits `api_key.created` (actor
    /// `admin`). Returns the key id.
    async fn insert_key(
        &self,
        tx: &mut TenantTx<'_>,
        api_key: &ApiKey,
        name: Name,
        expires_at: Option<OffsetDateTime>,
        ctx: &RequestCtx,
    ) -> Result<ApiKeyId, StoreError> {
        let key = api_keys::insert(
            tx,
            &NewApiKey {
                name,
                key_hash: self.hasher.hash_api_key(api_key),
                display_prefix: api_key.display_prefix().to_owned(),
                expires_at,
            },
        )
        .await?;
        audit(
            tx,
            AuditActor::Admin,
            AuditTarget::ApiKey(key.id),
            AuditMetadata::ApiKeyCreated(ApiKeyCreatedMetadata { api_key_id: key.id }),
            ctx,
        )
        .await?;
        Ok(key.id)
    }

    /// Creates an API key for an existing project (`truvia admin create-key`): for a leaked
    /// key's replacement, an additional integration, or re-issuing keys after a pepper
    /// rotation. The key gets the project's stored environment (so its prefix matches) and
    /// audit `api_key.created` (actor `admin`), atomically in the project's scope as
    /// `truvia_app`. Returns the plaintext key once.
    ///
    /// Errors: [`CoreError::Validation`] for an invalid `key_name` or an `expires_at` that is
    /// not in the future (`out_of_range`); [`CoreError::NotFound`] when the project does not
    /// exist in the tenant.
    pub async fn create_api_key(
        &self,
        input: CreateApiKeyInput,
        ctx: &RequestCtx,
    ) -> Result<CreatedApiKey, CoreError> {
        let key_name = input.key_name.as_deref().unwrap_or(DEFAULT_API_KEY_NAME);
        let key_name = name(key_name, "key_name");
        let mut errors: Vec<FieldError> = key_name.as_ref().err().cloned().into_iter().collect();
        if input
            .expires_at
            .is_some_and(|expires_at| expires_at <= OffsetDateTime::now_utc())
        {
            errors.push(FieldError::new(
                "expires_at",
                FieldErrorCode::OutOfRange,
                "must be in the future",
            ));
        }
        let (Ok(key_name), true) = (key_name, errors.is_empty()) else {
            return Err(CoreError::Validation(errors));
        };

        let mut tx = self
            .store
            .begin(Scope::project(input.tenant_id, input.project_id))
            .await?;
        let project = projects::get(&mut tx, input.project_id).await?;
        let api_key = ApiKey::generate(project.environment)
            .map_err(|_| CoreError::Internal("the OS random number generator failed".into()))?;
        let api_key_id = self
            .insert_key(&mut tx, &api_key, key_name, input.expires_at, ctx)
            .await?;
        tx.commit().await?;
        info!(
            tenant_id = %input.tenant_id,
            project_id = %input.project_id,
            api_key_id = %api_key_id,
            environment = %project.environment,
            "api key created"
        );
        Ok(CreatedApiKey {
            tenant_id: input.tenant_id,
            project_id: input.project_id,
            environment: project.environment,
            api_key_id,
            api_key,
            expires_at: input.expires_at,
        })
    }

    /// Revokes an API key of a project: see [`ApiKeyRevoker::revoke`].
    ///
    /// Errors: as for [`ApiKeyRevoker::revoke`].
    pub async fn revoke_api_key(
        &self,
        tenant_id: TenantId,
        project_id: ProjectId,
        api_key_id: ApiKeyId,
        ctx: &RequestCtx,
    ) -> Result<RevokedApiKey, CoreError> {
        self.revoker
            .revoke(tenant_id, project_id, api_key_id, ctx)
            .await
    }

    /// The retention purge, once: see [`RetentionPurge::purge`].
    ///
    /// Errors: [`CoreError::Validation`] (`batch`) when `batch` is 0.
    pub async fn purge(&self, batch: u32, ctx: &RequestCtx) -> Result<u32, CoreError> {
        self.retention.purge(batch, ctx).await
    }

    /// The retention purge until the backlog is drained: see [`RetentionPurge::purge_all`].
    /// truvia-server calls it every `TRUVIA_PURGE_INTERVAL_SECS`.
    ///
    /// Errors: as for [`AdminService::purge`].
    pub async fn purge_all(&self, batch: u32, ctx: &RequestCtx) -> Result<u64, CoreError> {
        self.retention.purge_all(batch, ctx).await
    }
}

/// API key revocation (docs/architecture.md §5.4). It needs only the database, so
/// `truvia admin revoke-key` builds it with [`ApiKeyRevoker::new`]; [`AdminService`] embeds
/// one.
#[derive(Clone)]
pub struct ApiKeyRevoker {
    store: Store,
}

impl fmt::Debug for ApiKeyRevoker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRevoker").finish_non_exhaustive()
    }
}

impl ApiKeyRevoker {
    /// The revoker over `store`. Performs no I/O.
    #[must_use]
    pub const fn new(store: Store) -> Self {
        Self { store }
    }

    /// Revokes an API key of a project (`truvia admin revoke-key`), so it stops
    /// authenticating at once. Idempotent: revoking a revoked key keeps the first
    /// `revoked_at` and succeeds; audit `api_key.revoked` (actor `admin`) is written only by
    /// the call that revoked it.
    ///
    /// Errors: [`CoreError::NotFound`] for an unknown key, or one that is not in that
    /// tenant's project.
    pub async fn revoke(
        &self,
        tenant_id: TenantId,
        project_id: ProjectId,
        api_key_id: ApiKeyId,
        ctx: &RequestCtx,
    ) -> Result<RevokedApiKey, CoreError> {
        let mut tx = self
            .store
            .begin(Scope::project(tenant_id, project_id))
            .await?;
        let revoked = api_keys::revoke(&mut tx, api_key_id).await?;
        if revoked.newly_revoked {
            audit(
                &mut tx,
                AuditActor::Admin,
                AuditTarget::ApiKey(api_key_id),
                AuditMetadata::ApiKeyRevoked(ApiKeyRevokedMetadata { api_key_id }),
                ctx,
            )
            .await?;
        }
        tx.commit().await?;
        let revoked_at = revoked
            .key
            .revoked_at
            .ok_or_else(|| CoreError::Internal("a revoked key has no revoked_at".into()))?;
        if revoked.newly_revoked {
            info!(
                tenant_id = %tenant_id,
                project_id = %project_id,
                api_key_id = %api_key_id,
                "api key revoked"
            );
        }
        Ok(RevokedApiKey {
            api_key_id,
            revoked_at,
            newly_revoked: revoked.newly_revoked,
        })
    }
}

/// The retention purge (docs/architecture.md §10). It needs only the database, so
/// `truvia admin purge` builds it with [`RetentionPurge::new`]; [`AdminService`] embeds one.
#[derive(Clone)]
pub struct RetentionPurge {
    store: Store,
}

impl fmt::Debug for RetentionPurge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetentionPurge").finish_non_exhaustive()
    }
}

impl RetentionPurge {
    /// The purge over `store`. Performs no I/O.
    #[must_use]
    pub const fn new(store: Store) -> Self {
        Self { store }
    }

    /// Runs the retention purge once: hard-deletes up to `batch` session aggregates past
    /// `purge_after` (with one `retention.purged` audit event per affected tenant) and returns
    /// how many were purged. A `batch` above `i32::MAX` is clamped.
    ///
    /// Errors: [`CoreError::Validation`] (`batch`) when `batch` is 0;
    /// [`CoreError::Unavailable`] when the database cannot be reached.
    pub async fn purge(&self, batch: u32, _ctx: &RequestCtx) -> Result<u32, CoreError> {
        if batch == 0 {
            return Err(CoreError::field(FieldError::new(
                "batch",
                FieldErrorCode::OutOfRange,
                "must be at least 1",
            )));
        }
        let batch = i32::try_from(batch).unwrap_or(i32::MAX);
        let purged = self.store.purge_expired_sessions(batch).await?;
        Ok(u32::try_from(purged).unwrap_or(0))
    }

    /// Runs [`RetentionPurge::purge`] in batches until a batch purges fewer than `batch`
    /// sessions (the backlog is drained), at most [`MAX_PURGE_BATCHES`] times, and returns the
    /// total.
    ///
    /// Errors: as for [`RetentionPurge::purge`]; batches committed before an error stay
    /// purged.
    pub async fn purge_all(&self, batch: u32, ctx: &RequestCtx) -> Result<u64, CoreError> {
        let full_batch = batch.min(i32::MAX.unsigned_abs());
        let mut total: u64 = 0;
        let mut batches: u32 = 0;
        loop {
            let purged = self.purge(batch, ctx).await?;
            total += u64::from(purged);
            batches += 1;
            if purged < full_batch || batches >= MAX_PURGE_BATCHES {
                break;
            }
        }
        if total > 0 {
            info!(
                sessions = total,
                batches, "retention purge removed expired sessions"
            );
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_at_is_parsed_from_rfc3339_without_echoing_bad_input() {
        let at = parse_expires_at("2027-01-31T12:00:00+02:00").unwrap();
        assert_eq!(rfc3339(at).as_deref(), Some("2027-01-31T10:00:00Z"));
        for bad in ["tomorrow", "2027-01-31", "2027-13-01T00:00:00Z", ""] {
            let error = parse_expires_at(bad).unwrap_err();
            assert_eq!(error.field, "expires_at");
            assert_eq!(error.code, FieldErrorCode::InvalidFormat);
            assert!(
                bad.is_empty() || !error.message.contains(bad),
                "{}",
                error.message
            );
        }
    }
}
