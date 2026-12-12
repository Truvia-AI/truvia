//! Credential verification and rate limiting (docs/architecture.md §5.4, §9).

use std::fmt;
use std::sync::Arc;

use tracing::{debug, error, info, warn};
use truvia_domain::credentials::{ApiKey, ClientToken};
use truvia_domain::ids::ApiKeyId;
use truvia_store::{Scope, StoreError, api_keys, projects};

use crate::config::RATE_LIMIT_WINDOW;
use crate::error::CoreError;
use crate::principal::{Actor, Principal, RequestCtx};
use crate::shared::{FailOpenCause, Shared};

/// Turns presented credentials into [`Principal`]s.
///
/// Every authentication failure is the same [`CoreError::Unauthenticated`], whether the
/// credential is malformed, unknown, revoked, expired, for another environment, of the wrong
/// kind, or its tenant is suspended. Credentials are format-checked before any lookup and
/// are looked up only by their peppered HMAC; they are never logged.
///
/// After a successful authentication the principal is rate limited (per API key or per client
/// session, per minute), so a caller cannot forget to. Rate limiting fails open: without a
/// configured limiter, or when Redis is unavailable, the request proceeds.
#[derive(Clone)]
pub struct AuthService {
    shared: Arc<Shared>,
}

impl fmt::Debug for AuthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthService").finish_non_exhaustive()
    }
}

/// Logs a rejected credential (static reason and request id only) and returns the uniform
/// error.
fn rejected(ctx: &RequestCtx, reason: &'static str) -> CoreError {
    debug!(request_id = %ctx.request_id, reason, "authentication failed");
    CoreError::Unauthenticated
}

impl AuthService {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Authenticates an API key (`Authorization: Bearer tvsk_…`, the bearer value only):
    /// format check, `HMAC-SHA256(k_api, key)`, lookup of a usable key (not revoked, not
    /// expired, tenant active), and the project's environment must match the key's
    /// `tvsk_live_` / `tvsk_test_` prefix. The principal has [`Actor::ApiKey`].
    ///
    /// Then records the use (`last_used_at`, at most once a minute; a failure is logged and
    /// ignored) and applies the per-key rate limit.
    ///
    /// Errors: [`CoreError::Unauthenticated`]; [`CoreError::RateLimited`];
    /// [`CoreError::Unavailable`] when the database cannot be reached.
    pub async fn authenticate_api_key(
        &self,
        credential: &str,
        ctx: &RequestCtx,
    ) -> Result<Principal, CoreError> {
        let Ok(key) = ApiKey::parse(credential) else {
            return Err(rejected(ctx, "malformed"));
        };
        let hash = self.shared.hasher.hash_api_key(&key);
        let Some(auth) = self.shared.store.resolve_api_key(&hash).await? else {
            return Err(rejected(ctx, "unknown_or_unusable"));
        };
        if auth.environment != key.environment() {
            debug!(
                request_id = %ctx.request_id,
                api_key_id = %auth.api_key_id,
                "api key prefix does not match the project environment"
            );
            return Err(rejected(ctx, "environment_mismatch"));
        }
        let principal = Principal {
            tenant_id: auth.tenant_id,
            project_id: auth.project_id,
            environment: auth.environment,
            actor: Actor::ApiKey(auth.api_key_id),
        };
        // Rate limit first: a throttled request must not open a write transaction.
        self.enforce_rate_limit(&principal, ctx).await?;
        self.touch_last_used(&principal, auth.api_key_id, ctx).await;
        Ok(principal)
    }

    /// Authenticates a client token (`Authorization: Bearer tvcs_…`, the bearer value only):
    /// format check, `HMAC-SHA256(k_client, token)`, lookup of a usable token (session not
    /// past `expires_at` or `purge_after`, tenant active), then the project's environment is
    /// loaded so engines resolve for it. The principal has [`Actor::Client`] with the
    /// token's session. Then applies the per-session rate limit.
    ///
    /// Errors: as for [`AuthService::authenticate_api_key`].
    pub async fn authenticate_client_token(
        &self,
        credential: &str,
        ctx: &RequestCtx,
    ) -> Result<Principal, CoreError> {
        let Ok(token) = ClientToken::parse(credential) else {
            return Err(rejected(ctx, "malformed"));
        };
        let hash = self.shared.hasher.hash_client_token(&token);
        let Some(auth) = self.shared.store.resolve_client_token(&hash).await? else {
            return Err(rejected(ctx, "unknown_or_unusable"));
        };
        let mut tx = self
            .shared
            .store
            .begin(Scope::project(auth.tenant_id, auth.project_id))
            .await?;
        let project = match projects::get(&mut tx, auth.project_id).await {
            Ok(project) => project,
            Err(StoreError::NotFound) => return Err(rejected(ctx, "project_missing")),
            Err(other) => return Err(other.into()),
        };
        tx.rollback().await?;
        let principal = Principal {
            tenant_id: auth.tenant_id,
            project_id: auth.project_id,
            environment: project.environment,
            actor: Actor::Client(auth.session_id),
        };
        self.enforce_rate_limit(&principal, ctx).await?;
        Ok(principal)
    }

    /// Records the key's use in its own transaction. The store statement writes at most once
    /// a minute per key. Failures never fail the request.
    async fn touch_last_used(&self, principal: &Principal, api_key_id: ApiKeyId, ctx: &RequestCtx) {
        let touched = async {
            let mut tx = self.shared.store.begin(principal.scope()).await?;
            api_keys::touch_last_used(&mut tx, api_key_id).await?;
            tx.commit().await
        }
        .await;
        if let Err(error) = touched {
            warn!(
                request_id = %ctx.request_id,
                api_key_id = %api_key_id,
                error = %error,
                "could not record the api key's last use"
            );
        }
    }

    /// The fixed-window rate limit of §9, keyed by Truvia ids only:
    /// `k:{api_key_id}:60s` (per API key) and `s:{session_id}:60s` (per client session); the
    /// store adds its `truvia:rl:v1:` namespace. Fails open.
    async fn enforce_rate_limit(
        &self,
        principal: &Principal,
        ctx: &RequestCtx,
    ) -> Result<(), CoreError> {
        let Some((key, limit)) = rate_limit_key(principal, &self.shared) else {
            return Ok(());
        };
        let Some(limiter) = &self.shared.rate_limiter else {
            if let Some(fail_open_total) = self.shared.fail_open.record(FailOpenCause::NoLimiter) {
                warn!(
                    request_id = %ctx.request_id,
                    tenant_id = %principal.tenant_id,
                    project_id = %principal.project_id,
                    fail_open_total,
                    "no rate limiter is configured; request allowed (fail open)"
                );
            }
            return Ok(());
        };
        match limiter.hit(&key, limit, RATE_LIMIT_WINDOW).await {
            Ok(decision) if decision.allowed => Ok(()),
            Ok(decision) => {
                info!(
                    request_id = %ctx.request_id,
                    tenant_id = %principal.tenant_id,
                    project_id = %principal.project_id,
                    limit,
                    retry_after_ms = u64::try_from(decision.retry_after.as_millis()).unwrap_or(u64::MAX),
                    "rate limited"
                );
                Err(CoreError::RateLimited {
                    retry_after: decision.retry_after,
                })
            }
            Err(StoreError::Unavailable) => {
                if let Some(fail_open_total) =
                    self.shared.fail_open.record(FailOpenCause::LimiterError)
                {
                    warn!(
                        request_id = %ctx.request_id,
                        tenant_id = %principal.tenant_id,
                        project_id = %principal.project_id,
                        fail_open_total,
                        "rate limiter unavailable; request allowed (fail open)"
                    );
                }
                Ok(())
            }
            Err(other) => {
                if let Some(fail_open_total) =
                    self.shared.fail_open.record(FailOpenCause::LimiterError)
                {
                    error!(
                        request_id = %ctx.request_id,
                        tenant_id = %principal.tenant_id,
                        project_id = %principal.project_id,
                        fail_open_total,
                        error = %other,
                        "rate limiter failed; request allowed (fail open)"
                    );
                }
                Ok(())
            }
        }
    }
}

/// The rate-limit key and per-minute limit of a principal; `None` for actors that are not
/// rate limited (operators and Truvia itself).
fn rate_limit_key(principal: &Principal, shared: &Shared) -> Option<(String, u32)> {
    match principal.actor {
        Actor::ApiKey(id) => Some((format!("k:{id}:60s"), shared.settings.api_key_rate_limit)),
        Actor::Client(id) => Some((format!("s:{id}:60s"), shared.settings.client_rate_limit)),
        Actor::Admin | Actor::System => None,
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::ids::{ProjectId, SessionId, TenantId};
    use truvia_domain::tenancy::Environment;

    use super::*;
    use crate::test_support;

    fn principal(actor: Actor) -> Principal {
        Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Test,
            actor,
        }
    }

    #[tokio::test]
    async fn rate_limit_keys_use_ids_only() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let shared = &core.auth.shared;
        let key = ApiKeyId::new();
        let session = SessionId::new();
        assert_eq!(
            rate_limit_key(&principal(Actor::ApiKey(key)), shared),
            Some((format!("k:{key}:60s"), 600))
        );
        assert_eq!(
            rate_limit_key(&principal(Actor::Client(session)), shared),
            Some((format!("s:{session}:60s"), 120))
        );
        assert_eq!(rate_limit_key(&principal(Actor::Admin), shared), None);
        assert_eq!(rate_limit_key(&principal(Actor::System), shared), None);
        let (api_key, _) = rate_limit_key(&principal(Actor::ApiKey(key)), shared).unwrap();
        assert!(api_key.starts_with("k:key_") && api_key.len() <= 200);
    }

    #[tokio::test]
    async fn malformed_credentials_fail_before_any_lookup() {
        // The store points at a closed port: a lookup would fail with `Unavailable`, so
        // `Unauthenticated` proves that the format check rejected the credential first.
        let core = test_support::core(test_support::resolver(), Vec::new());
        let ctx = RequestCtx::generate();
        for credential in [
            "",
            "Bearer tvsk_test_x",
            "tvsk_test_short",
            "tvsk_prod_0123456789012345678901234567890123456789012",
            "tvcs_0123456789012345678901234567890123456789012",
        ] {
            assert_eq!(
                core.auth.authenticate_api_key(credential, &ctx).await,
                Err(CoreError::Unauthenticated),
                "{credential}"
            );
        }
        for credential in [
            "",
            "tvcs_short",
            "tvsk_test_0123456789012345678901234567890123456789012",
        ] {
            assert_eq!(
                core.auth.authenticate_client_token(credential, &ctx).await,
                Err(CoreError::Unauthenticated),
                "{credential}"
            );
        }
    }
}
