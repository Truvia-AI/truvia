//! # truvia-core
//!
//! Truvia's use cases (docs/architecture.md §3.2, §5): credential verification and rate
//! limiting, policies, verification sessions and their lifecycle (lazy expiry, two-phase
//! completion, recovery), the hosted page's session API, the engine catalog, operator
//! commands and readiness. It owns every transaction boundary and is the only crate that
//! combines persistence and engines; a future worker or gRPC front end reuses it unchanged.
//!
//! Dependency rules (docs/architecture.md §3.1): depends on `truvia-store`, `truvia-engines`
//! and `truvia-domain` only, never on a provider crate, axum or reqwest. The `testing`
//! features of the store and the engines are enabled by dev-dependencies only.
//!
//! ## Shape
//!
//! [`Core::new`] builds every service from [`CoreDeps`] and [`CoreSettings`]. Every use case
//! has the shape
//!
//! ```text
//! async fn name(&self, principal: &Principal, input: In, ctx: &RequestCtx) -> Result<Out, CoreError>
//! ```
//!
//! (`In = ()` when the request has no input). Authentication ([`AuthService`]) and operator
//! commands ([`AdminService`]) run before any principal exists and take what they need.
//! Every future is `Send`, and [`Core`] is `Send + Sync`: share it as `Arc<Core>`.
//!
//! ## Rules every use case follows
//!
//! * **Scope.** Work happens in a store transaction scoped to the principal's tenant and
//!   project (row-level security). Other scopes' resources are [`CoreError::NotFound`].
//! * **Lifecycle.** Every read or write of a session first persists lazy expiry (in its own
//!   transaction, even when the write then fails with [`CoreError::InvalidState`]) and
//!   finalizes a `processing` session past its deadline (recovery).
//! * **Privacy (§10).** `external_ref`, `return_url` and metadata are stored only on the
//!   session row and returned only to the business. They never reach logs, audit events,
//!   outbox payloads, Redis or engines. Logs carry Truvia ids, enum statuses and outcomes,
//!   error codes and durations only.

mod admin;
mod auth;
mod client;
mod config;
mod engines;
mod error;
mod health;
mod lifecycle;
mod policies;
mod principal;
mod sessions;
mod shared;
mod spec;
mod views;

use std::fmt;
use std::sync::Arc;

use tracing::warn;

pub use crate::admin::{
    AdminService, ApiKeyRevoker, BootstrapInput, BootstrapResult, CreateApiKeyInput, CreatedApiKey,
    DEFAULT_API_KEY_NAME, MAX_PURGE_BATCHES, RetentionPurge, RevokedApiKey, parse_expires_at,
};
pub use crate::auth::AuthService;
pub use crate::client::ClientSessionService;
pub use crate::config::{
    CoreConfigError, CoreDeps, CoreSettings, MAX_PROCESSING_TIMEOUT, RATE_LIMIT_WINDOW,
};
pub use crate::engines::EngineCatalog;
pub use crate::error::{CoreError, DATABASE};
pub use crate::health::{
    DEPENDENCY_TIMEOUT, DependencyCheck, DependencyStatus, HealthService, POSTGRES, PROBE_TIMEOUT,
    REDIS, Readiness, ReadinessStatus,
};
pub use crate::policies::{CreatePolicy, GetPolicyVersion, PolicyService, PublishPolicyVersion};
pub use crate::principal::{Actor, Principal, RequestCtx};
pub use crate::sessions::{CreateSession, ListSessions, SessionService};
pub use crate::views::{
    CheckErrorView, CheckView, ClientCheckView, ClientCredential, ClientSessionView,
    CreatedSession, DecisionView, EngineView, Page, PageParams, PolicyRef, PolicyView, SessionView,
};
/// Engine availability as reported by the views (`available` · `unavailable`).
pub use truvia_engines::Availability;

use crate::config::ValidSettings;
use crate::shared::{FailOpen, Shared};

/// Every use case of Truvia, grouped by service. Cheap to share: each service holds an
/// `Arc` of the same state.
#[derive(Clone)]
pub struct Core {
    /// Credential verification and rate limiting.
    pub auth: AuthService,
    /// Policies and versions (API key).
    pub policies: PolicyService,
    /// Verification sessions (API key).
    pub sessions: SessionService,
    /// The hosted page's session (client token).
    pub client: ClientSessionService,
    /// `GET /v1/engines` (API key).
    pub engines: EngineCatalog,
    /// Bootstrap and the retention purge (no principal).
    pub admin: AdminService,
    /// Readiness (`GET /health/ready`, unauthenticated). An addition to the frozen list.
    pub health: HealthService,
}

impl fmt::Debug for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Core").finish_non_exhaustive()
    }
}

impl Core {
    /// Builds the Core. Performs no I/O; call it inside the Tokio runtime that will run the
    /// use cases.
    ///
    /// Errors: [`CoreConfigError`] for an unusable verify base URL, a processing timeout that
    /// does not exceed the orchestrator's engine timeout, or a zero rate limit.
    pub fn new(deps: CoreDeps, settings: CoreSettings) -> Result<Self, CoreConfigError> {
        let CoreDeps {
            store,
            rate_limiter,
            resolver,
            orchestrator,
            probes,
            pepper,
        } = deps;
        let settings = ValidSettings::new(&settings, orchestrator.engine_timeout())?;
        if rate_limiter.is_none() {
            warn!("no rate limiter is configured: rate limiting is disabled (fail open)");
        }
        let shared = Arc::new(Shared {
            store,
            rate_limiter,
            resolver,
            orchestrator,
            probes,
            hasher: truvia_domain::credentials::CredentialHasher::new(&pepper),
            settings,
            fail_open: FailOpen::new(RATE_LIMIT_WINDOW),
        });
        Ok(Self {
            auth: AuthService::new(Arc::clone(&shared)),
            policies: PolicyService::new(Arc::clone(&shared)),
            sessions: SessionService::new(Arc::clone(&shared)),
            client: ClientSessionService::new(Arc::clone(&shared)),
            engines: EngineCatalog::new(Arc::clone(&shared)),
            admin: AdminService::with_hasher(shared.store.clone(), shared.hasher.clone()),
            health: HealthService::new(shared),
        })
    }
}

/// Builders for unit tests that need a [`Core`] but no database: the store points at a
/// closed port, so any query fails with `Unavailable` after the pool's acquire timeout.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;
    use std::time::Duration;

    use secrecy::SecretString;
    use truvia_domain::credentials::Pepper;
    use truvia_engines::testing::StaticResolver;
    use truvia_engines::{EngineResolver, Orchestrator, ProviderProbe};
    use truvia_store::Store;

    use super::{Core, CoreDeps, CoreSettings};

    /// A resolver that binds nothing.
    pub(crate) fn resolver() -> Arc<dyn EngineResolver> {
        Arc::new(StaticResolver::new())
    }

    /// A Core whose store cannot connect. Must be called inside a Tokio runtime.
    pub(crate) fn core(
        resolver: Arc<dyn EngineResolver>,
        probes: Vec<Arc<dyn ProviderProbe>>,
    ) -> Core {
        let pool = truvia_store::connect_lazy(
            &SecretString::from("postgres://truvia_app@127.0.0.1:9/truvia"),
            1,
        )
        .unwrap();
        Core::new(
            CoreDeps {
                store: Store::new(pool),
                rate_limiter: None,
                resolver,
                orchestrator: Orchestrator::new(Duration::from_secs(1)),
                probes,
                pepper: Pepper::from_bytes(vec![7; 32]).unwrap(),
            },
            CoreSettings::new("http://localhost:3001"),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use truvia_domain::ids::{ApiKeyId, PolicyId, ProjectId, SessionId, TenantId};
    use truvia_domain::tenancy::Environment;

    use super::*;

    fn assert_send_sync<T: Send + Sync + 'static>() {}
    fn assert_send<T: Send>(_: &T) {}

    #[test]
    fn core_is_shareable() {
        assert_send_sync::<Core>();
        assert_send_sync::<CoreError>();
        assert_send_sync::<Principal>();
    }

    #[tokio::test]
    async fn every_use_case_future_is_send() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let ctx = RequestCtx::generate();
        let api = Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Test,
            actor: Actor::ApiKey(ApiKeyId::new()),
        };
        let session = SessionId::new();
        let policy = PolicyId::new();
        assert_send(&core.auth.authenticate_api_key("", &ctx));
        assert_send(&core.auth.authenticate_client_token("", &ctx));
        assert_send(&core.policies.create(
            &api,
            CreatePolicy {
                name: None,
                spec: None,
            },
            &ctx,
        ));
        assert_send(&core.policies.list(&api, PageParams::first(), &ctx));
        assert_send(&core.policies.get(&api, policy, &ctx));
        assert_send(&core.policies.get_version(
            &api,
            GetPolicyVersion {
                policy_id: policy,
                version: 1,
            },
            &ctx,
        ));
        assert_send(&core.policies.publish_version(
            &api,
            PublishPolicyVersion {
                policy_id: policy,
                spec: None,
            },
            &ctx,
        ));
        assert_send(&core.sessions.create(&api, CreateSession::default(), &ctx));
        assert_send(&core.sessions.list(&api, ListSessions::default(), &ctx));
        assert_send(&core.sessions.get(&api, session, &ctx));
        assert_send(&core.sessions.cancel(&api, session, &ctx));
        assert_send(&core.sessions.redact(&api, session, &ctx));
        assert_send(&core.client.get(&api, (), &ctx));
        assert_send(&core.client.start(&api, (), &ctx));
        assert_send(&core.client.complete(&api, (), &ctx));
        assert_send(&core.engines.list(&api, (), &ctx));
        assert_send(&core.admin.bootstrap(
            BootstrapInput {
                tenant_name: "t".into(),
                project_name: "p".into(),
                environment: Environment::Test,
                key_name: None,
            },
            &ctx,
        ));
        assert_send(&core.admin.purge(1, &ctx));
        assert_send(&core.admin.purge_all(1, &ctx));
        assert_send(&core.health.readiness());
    }

    #[tokio::test]
    async fn invalid_settings_are_rejected() {
        let core = || {
            let pool = truvia_store::connect_lazy(
                &secrecy::SecretString::from("postgres://truvia_app@127.0.0.1:9/truvia"),
                1,
            )
            .unwrap();
            CoreDeps {
                store: truvia_store::Store::new(pool),
                rate_limiter: None,
                resolver: test_support::resolver(),
                orchestrator: truvia_engines::Orchestrator::new(Duration::from_secs(10)),
                probes: Vec::new(),
                pepper: truvia_domain::credentials::Pepper::from_bytes(vec![1; 32]).unwrap(),
            }
        };
        assert_eq!(
            Core::new(core(), CoreSettings::new("not a url")).err(),
            Some(CoreConfigError::InvalidVerifyBaseUrl)
        );
        let mut short = CoreSettings::new("http://localhost:3001");
        short.processing_timeout = Duration::from_secs(10);
        assert_eq!(
            Core::new(core(), short).err(),
            Some(CoreConfigError::InvalidProcessingTimeout)
        );
        assert!(Core::new(core(), CoreSettings::new("http://localhost:3001")).is_ok());
    }

    #[tokio::test]
    async fn services_reject_principals_of_the_wrong_kind() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let ctx = RequestCtx::generate();
        let client = Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Test,
            actor: Actor::Client(SessionId::new()),
        };
        let api = Principal {
            actor: Actor::ApiKey(ApiKeyId::new()),
            ..client
        };
        // Rejected before any database access (the store cannot connect).
        assert_eq!(
            core.sessions
                .get(&client, SessionId::new(), &ctx)
                .await
                .err(),
            Some(CoreError::Unauthenticated)
        );
        assert_eq!(
            core.policies
                .list(&client, PageParams::first(), &ctx)
                .await
                .err(),
            Some(CoreError::Unauthenticated)
        );
        assert_eq!(
            core.client.get(&api, (), &ctx).await.err(),
            Some(CoreError::Unauthenticated)
        );
        assert_eq!(
            core.client.complete(&api, (), &ctx).await.err(),
            Some(CoreError::Unauthenticated)
        );
        let admin = Principal {
            actor: Actor::Admin,
            ..client
        };
        assert_eq!(
            core.sessions
                .create(&admin, CreateSession::default(), &ctx)
                .await
                .err(),
            Some(CoreError::Unauthenticated)
        );
    }

    #[tokio::test]
    async fn validation_happens_before_any_database_access() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let ctx = RequestCtx::generate();
        let api = Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Live,
            actor: Actor::ApiKey(ApiKeyId::new()),
        };
        let Err(CoreError::Validation(errors)) = core
            .sessions
            .create(
                &api,
                CreateSession {
                    policy_id: Some("pol_nope".into()),
                    external_ref: Some("someone@example.com".into()),
                    return_url: Some("http://localhost/after".into()),
                    metadata: Some(serde_json::json!(["not", "an", "object"])),
                },
                &ctx,
            )
            .await
        else {
            panic!("expected validation errors");
        };
        let fields: Vec<_> = errors.iter().map(|error| error.field.as_str()).collect();
        assert_eq!(
            fields,
            ["policy_id", "external_ref", "return_url", "metadata"]
        );
        for error in &errors {
            assert!(!error.message.contains("example.com"));
            assert!(!error.message.contains("pol_nope"));
        }

        let Err(CoreError::Validation(errors)) = core
            .policies
            .create(
                &api,
                CreatePolicy {
                    name: Some(String::new()),
                    spec: Some(serde_json::json!({"checks": []})),
                },
                &ctx,
            )
            .await
        else {
            panic!("expected validation errors");
        };
        let fields: Vec<_> = errors.iter().map(|error| error.field.as_str()).collect();
        assert_eq!(fields, ["name", "spec.checks"]);

        assert!(matches!(
            core.admin.purge(0, &ctx).await,
            Err(CoreError::Validation(_))
        ));
        let Err(CoreError::Validation(errors)) = core
            .admin
            .bootstrap(
                BootstrapInput {
                    tenant_name: String::new(),
                    project_name: "Project".into(),
                    environment: Environment::Test,
                    key_name: Some("\u{7}".into()),
                },
                &ctx,
            )
            .await
        else {
            panic!("expected validation errors");
        };
        let fields: Vec<_> = errors.iter().map(|error| error.field.as_str()).collect();
        assert_eq!(fields, ["tenant_name", "key_name"]);
    }

    #[test]
    fn create_session_debug_redacts_personal_data() {
        let input = CreateSession {
            policy_id: Some("pol_x".into()),
            external_ref: Some("user-PRIVATE".into()),
            return_url: Some("https://example.com/PRIVATE".into()),
            metadata: Some(serde_json::json!({"plan": "PRIVATE"})),
        };
        let debug = format!("{input:?}");
        assert!(!debug.contains("PRIVATE"), "{debug}");
        let policy = CreatePolicy {
            name: Some("PRIVATE".into()),
            spec: Some(serde_json::json!({"x": "PRIVATE"})),
        };
        assert!(!format!("{policy:?}").contains("PRIVATE"));
    }
}
