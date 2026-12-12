//! Shared helpers for the truvia-core integration tests (docs/architecture.md §14).
//!
//! Every test gets a fresh database from `#[sqlx::test]` (`DATABASE_URL`, a superuser) with
//! the migrations applied. The Core's store uses a pool whose connections run
//! `SET ROLE truvia_app`; the superuser pool (`db.admin`) serves fixtures and assertions
//! only. Engines are `MockEngine`s behind a `StaticResolver`.

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers. Each test
// binary uses a different subset of the helpers.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod fake_redis;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::postgres::PgConnectOptions;
use truvia_core::{
    Core, CoreDeps, CoreError, CoreSettings, CreatePolicy, CreateSession, CreatedSession,
    Principal, RequestCtx, SessionView,
};
use truvia_domain::credentials::Pepper;
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::{PolicyId, SessionId};
use truvia_domain::tenancy::Environment;
use truvia_engines::testing::{MockEngine, StaticResolver};
use truvia_engines::{EngineResolver, Orchestrator, ProviderProbe, VerificationEngine};
use truvia_store::testing::{self, ApiKeyFixture, ProjectFixture, TEST_PEPPER, TestDb};
use truvia_store::{RateLimiter, Store};

/// The verify base URL used by the tests.
pub const VERIFY_BASE_URL: &str = "http://localhost:3001";

/// How the Core under test is built.
pub struct Options {
    pub resolver: Arc<dyn EngineResolver>,
    pub engine_timeout: Duration,
    pub processing_timeout: Duration,
    pub rate_limiter: Option<RateLimiter>,
    pub probes: Vec<Arc<dyn ProviderProbe>>,
    pub api_key_limit: u32,
    pub client_limit: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            resolver: Arc::new(StaticResolver::new()),
            engine_timeout: Duration::from_secs(2),
            processing_timeout: Duration::from_secs(30),
            rate_limiter: None,
            probes: Vec::new(),
            api_key_limit: CoreSettings::DEFAULT_API_KEY_RATE_LIMIT_PER_MINUTE,
            client_limit: CoreSettings::DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE,
        }
    }
}

impl Options {
    /// Default options with these engines bound in every environment.
    pub fn engines(engines: Vec<Arc<dyn VerificationEngine>>) -> Self {
        Self {
            resolver: resolver(engines),
            ..Self::default()
        }
    }
}

/// A resolver binding `engines` in every environment.
pub fn resolver(engines: Vec<Arc<dyn VerificationEngine>>) -> Arc<dyn EngineResolver> {
    Arc::new(
        engines
            .into_iter()
            .fold(StaticResolver::new(), StaticResolver::with_engine),
    )
}

/// A passing mock engine of `kind`, shared so the test can inspect its requests.
pub fn mock(kind: EngineKind) -> Arc<MockEngine> {
    Arc::new(MockEngine::new(kind))
}

/// The pepper of the store fixtures, so fixture-made credentials authenticate.
pub fn pepper() -> Pepper {
    Pepper::from_bytes(TEST_PEPPER.to_vec()).unwrap()
}

pub fn build_core(store: &Store, options: Options) -> Core {
    let mut settings = CoreSettings::new(VERIFY_BASE_URL);
    settings.processing_timeout = options.processing_timeout;
    settings.api_key_rate_limit_per_minute = options.api_key_limit;
    settings.client_rate_limit_per_minute = options.client_limit;
    Core::new(
        CoreDeps {
            store: store.clone(),
            rate_limiter: options.rate_limiter,
            resolver: options.resolver,
            orchestrator: Orchestrator::new(options.engine_timeout),
            probes: options.probes,
            pepper: pepper(),
        },
        settings,
    )
    .unwrap()
}

pub fn ctx() -> RequestCtx {
    RequestCtx::generate()
}

/// The documented example spec: one required `face_liveness` check.
pub fn liveness_spec() -> Value {
    json!({"checks": [{"engine": "face_liveness"}]})
}

/// A test database, a Core over it, and an API-key principal of a project.
pub struct World {
    pub db: TestDb,
    pub core: Core,
    pub project: ProjectFixture,
    pub key: ApiKeyFixture,
    pub principal: Principal,
}

impl World {
    /// A `test` project with the default options (no engines bound).
    pub async fn new(connect_opts: &PgConnectOptions) -> Self {
        Self::with(connect_opts, Environment::Test, Options::default()).await
    }

    pub async fn with(
        connect_opts: &PgConnectOptions,
        environment: Environment,
        options: Options,
    ) -> Self {
        let db = TestDb::new(connect_opts).await.unwrap();
        let core = build_core(&db.store, options);
        let project = testing::create_tenant_project(&db.store, environment)
            .await
            .unwrap();
        let key = testing::create_api_key(&db.store, &project, &testing::test_hasher().unwrap())
            .await
            .unwrap();
        let principal = core
            .auth
            .authenticate_api_key(key.key.expose_secret(), &ctx())
            .await
            .unwrap();
        Self {
            db,
            core,
            project,
            key,
            principal,
        }
    }

    pub async fn close(self) {
        self.db.close().await;
    }

    /// An API-key principal of another project: a new tenant, or (with `same_tenant`) a
    /// new project of this world's tenant.
    pub async fn stranger(&self, same_tenant: bool) -> Principal {
        let project = if same_tenant {
            testing::create_project(&self.db.store, self.project.tenant_id, Environment::Live)
                .await
                .unwrap()
        } else {
            testing::create_tenant_project(&self.db.store, Environment::Test)
                .await
                .unwrap()
        };
        let key =
            testing::create_api_key(&self.db.store, &project, &testing::test_hasher().unwrap())
                .await
                .unwrap();
        self.core
            .auth
            .authenticate_api_key(key.key.expose_secret(), &ctx())
            .await
            .unwrap()
    }

    pub async fn policy(&self, spec: Value) -> PolicyId {
        self.core
            .policies
            .create(
                &self.principal,
                CreatePolicy {
                    name: Some("Signup".into()),
                    spec: Some(spec),
                },
                &ctx(),
            )
            .await
            .unwrap()
            .id
    }

    pub async fn session(&self, policy_id: PolicyId) -> CreatedSession {
        self.create_session(CreateSession {
            policy_id: Some(policy_id.to_string()),
            ..CreateSession::default()
        })
        .await
        .unwrap()
    }

    pub async fn create_session(&self, input: CreateSession) -> Result<CreatedSession, CoreError> {
        self.core
            .sessions
            .create(&self.principal, input, &ctx())
            .await
    }

    /// Authenticates the session's client token.
    pub async fn client(&self, created: &CreatedSession) -> Principal {
        self.core
            .auth
            .authenticate_client_token(created.client.token().expose_secret(), &ctx())
            .await
            .unwrap()
    }

    pub async fn get(&self, session_id: SessionId) -> Result<SessionView, CoreError> {
        self.core
            .sessions
            .get(&self.principal, session_id, &ctx())
            .await
    }

    /// The session's audit events (superuser pool, so redacted sessions are included):
    /// `(action, actor_type, metadata)`, oldest first.
    pub async fn audit(&self, session_id: SessionId) -> Vec<(String, String, Value)> {
        sqlx::query_as(
            "SELECT action, actor_type, metadata FROM audit_events
              WHERE target_id = $1 ORDER BY occurred_at, id",
        )
        .bind(session_id.as_uuid())
        .fetch_all(&self.db.admin)
        .await
        .unwrap()
    }

    /// The actions of the session's audit events, oldest first.
    pub async fn audit_actions(&self, session_id: SessionId) -> Vec<String> {
        self.audit(session_id)
            .await
            .into_iter()
            .map(|(action, _, _)| action)
            .collect()
    }

    /// The session's outbox events: `(event_type, payload)`, oldest first.
    pub async fn outbox(&self, session_id: SessionId) -> Vec<(String, Value)> {
        sqlx::query_as(
            "SELECT event_type, payload FROM outbox_events
              WHERE session_id = $1 ORDER BY occurred_at, id",
        )
        .bind(session_id.as_uuid())
        .fetch_all(&self.db.admin)
        .await
        .unwrap()
    }

    /// The event types of the session's outbox events, oldest first.
    pub async fn outbox_types(&self, session_id: SessionId) -> Vec<String> {
        self.outbox(session_id)
            .await
            .into_iter()
            .map(|(event_type, _)| event_type)
            .collect()
    }

    /// How many decisions the session has.
    pub async fn decisions(&self, session_id: SessionId) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM decisions WHERE session_id = $1")
            .bind(session_id.as_uuid())
            .fetch_one(&self.db.admin)
            .await
            .unwrap()
    }

    /// The session's stored status (superuser pool, so it works after redaction too).
    pub async fn stored_status(&self, session_id: SessionId) -> String {
        sqlx::query_scalar("SELECT status FROM verification_sessions WHERE id = $1")
            .bind(session_id.as_uuid())
            .fetch_one(&self.db.admin)
            .await
            .unwrap()
    }

    /// Polls the stored status (every 20 ms, up to 5 s) until it is terminal (`completed`,
    /// `canceled` or `expired`), and returns the last status read.
    pub async fn settled_status(&self, session_id: SessionId) -> String {
        let mut status = self.stored_status(session_id).await;
        for _ in 0..250 {
            if matches!(status.as_str(), "completed" | "canceled" | "expired") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            status = self.stored_status(session_id).await;
        }
        status
    }

    /// Makes every transaction that inserts an audit event with `action` take `millis` longer
    /// to COMMIT, after all its statements ran: a deferred constraint trigger sleeps at commit
    /// time. This opens a deterministic window between a use case's statements and its
    /// commit (or between two of its transactions). Installed by the superuser; it fires for
    /// the runtime role too. `name` must be unique within the test.
    pub async fn slow_commits_of(&self, name: &str, action: &str, millis: u32) {
        let function = format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_sleep({seconds}); RETURN NULL; END $$",
            seconds = f64::from(millis) / 1000.0
        );
        let trigger = format!(
            "CREATE CONSTRAINT TRIGGER {name} AFTER INSERT ON audit_events
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             WHEN (NEW.action = '{action}') EXECUTE FUNCTION {name}()"
        );
        for statement in [function, trigger] {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(&self.db.admin)
                .await
                .unwrap();
        }
    }
}
