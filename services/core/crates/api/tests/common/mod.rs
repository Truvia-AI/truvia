//! Shared helpers for the truvia-api integration tests (docs/architecture.md §14).
//!
//! Every test gets a fresh database from `#[sqlx::test]` (`DATABASE_URL`, a superuser) with
//! the migrations applied. The Core's store uses a pool whose connections run
//! `SET ROLE truvia_app`; the superuser pool (`db.admin`) serves fixtures and assertions
//! only. Engines are `MockEngine`s behind a `StaticResolver`. Requests go through the real
//! router with `tower::ServiceExt::oneshot`, and every response is checked for the headers
//! every response must carry.

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers. Each test
// binary uses a different subset of the helpers.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

#[path = "../../../core/tests/common/fake_redis.rs"]
pub mod fake_redis;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::postgres::PgConnectOptions;
use tower::ServiceExt;
use truvia_api::HttpConfig;
use truvia_core::{Core, CoreDeps, CoreSettings};
use truvia_domain::credentials::Pepper;
use truvia_domain::tenancy::Environment;
use truvia_engines::testing::StaticResolver;
use truvia_engines::{Orchestrator, ProviderProbe, VerificationEngine};
use truvia_store::testing::{self, ApiKeyFixture, ProjectFixture, TEST_PEPPER, TestDb};
use truvia_store::{RateLimiter, Store};

/// The verify base URL of the Core under test.
pub const VERIFY_BASE_URL: &str = "http://localhost:3001";

/// A marker that must never appear in a response or a log.
pub const SECRET: &str = "SECRET-MARKER-5521";

/// How the application under test is built.
pub struct Options {
    pub environment: Environment,
    pub engines: Vec<Arc<dyn VerificationEngine>>,
    pub engine_timeout: Duration,
    pub processing_timeout: Duration,
    pub rate_limiter: Option<RateLimiter>,
    pub probes: Vec<Arc<dyn ProviderProbe>>,
    pub api_key_limit: u32,
    pub client_limit: u32,
    pub http: HttpConfig,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            environment: Environment::Test,
            engines: Vec::new(),
            engine_timeout: Duration::from_secs(2),
            processing_timeout: Duration::from_secs(30),
            rate_limiter: None,
            probes: Vec::new(),
            api_key_limit: CoreSettings::DEFAULT_API_KEY_RATE_LIMIT_PER_MINUTE,
            client_limit: CoreSettings::DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE,
            http: HttpConfig::new(Duration::from_secs(45), "0.1.0"),
        }
    }
}

/// The pepper of the store fixtures, so fixture-made credentials authenticate.
pub fn pepper() -> Pepper {
    Pepper::from_bytes(TEST_PEPPER.to_vec()).unwrap()
}

/// A Core over `store` and the router around it.
pub fn build_router(store: Store, options: Options) -> Router {
    let resolver = options
        .engines
        .into_iter()
        .fold(StaticResolver::new(), StaticResolver::with_engine);
    let mut settings = CoreSettings::new(VERIFY_BASE_URL);
    settings.processing_timeout = options.processing_timeout;
    settings.api_key_rate_limit_per_minute = options.api_key_limit;
    settings.client_rate_limit_per_minute = options.client_limit;
    let core = Core::new(
        CoreDeps {
            store,
            rate_limiter: options.rate_limiter,
            resolver: Arc::new(resolver),
            orchestrator: Orchestrator::new(options.engine_timeout),
            probes: options.probes,
            pepper: pepper(),
        },
        settings,
    )
    .unwrap();
    truvia_api::router(Arc::new(core), options.http)
}

/// A router whose database is unreachable (a closed pool): every database call fails with
/// `Unavailable` at once. Needs no `DATABASE_URL`.
pub async fn router_without_database(options: Options) -> Router {
    let pool = truvia_store::connect_lazy(
        &secrecy::SecretString::from("postgres://truvia_app@127.0.0.1:9/truvia"),
        1,
    )
    .unwrap();
    pool.close().await;
    build_router(Store::new(pool), options)
}

/// A response, with its body parsed as JSON (`Value::Null` when empty).
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub raw: Bytes,
    pub body: Value,
}

impl Reply {
    /// The response's `X-Request-Id`.
    pub fn request_id(&self) -> &str {
        self.headers["x-request-id"].to_str().unwrap()
    }

    /// Asserts a problem document with this status and code, and returns it.
    #[track_caller]
    pub fn problem(&self, status: u16, code: &str) -> &Value {
        assert_eq!(self.status.as_u16(), status, "body: {}", self.body);
        assert_eq!(
            self.headers[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let problem = &self.body;
        assert_eq!(problem["type"], format!("urn:truvia:problem:{code}"));
        assert_eq!(problem["status"], status);
        assert_eq!(problem["code"], code);
        assert!(problem["title"].as_str().is_some_and(|t| !t.is_empty()));
        assert!(problem["detail"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(problem["request_id"], self.request_id());
        let mut keys = keys(problem);
        keys.remove("errors");
        assert_eq!(
            keys,
            set(&["type", "title", "status", "code", "detail", "request_id"])
        );
        assert_eq!(problem.get("errors").is_some(), status == 422);
        assert!(
            !self.raw_text().contains(SECRET),
            "the problem echoes input: {}",
            self.body
        );
        problem
    }

    /// The `(field, code)` pairs of a 422 problem.
    #[track_caller]
    pub fn field_errors(&self) -> Vec<(String, String)> {
        let problem = self.problem(422, "validation_failed");
        problem["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|error| {
                assert_eq!(keys(error), set(&["field", "code", "message"]));
                (
                    error["field"].as_str().unwrap().to_owned(),
                    error["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    pub fn raw_text(&self) -> String {
        String::from_utf8_lossy(&self.raw).into_owned()
    }

    #[track_caller]
    pub fn ok(&self, status: u16) -> &Value {
        assert_eq!(self.status.as_u16(), status, "body: {}", self.body);
        if !self.raw.is_empty() {
            assert_eq!(self.headers[header::CONTENT_TYPE], "application/json");
        }
        &self.body
    }
}

/// The keys of a JSON object.
pub fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .cloned()
        .collect()
}

pub fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Sends a request through the router and checks what every response carries:
/// `X-Request-Id: req_<32 hex>`, `Cache-Control: no-store`, `X-Content-Type-Options:
/// nosniff`, and no CORS headers.
pub async fn send(router: &Router, request: Request<Body>) -> Reply {
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let raw = body.collect().await.unwrap().to_bytes();
    let reply = Reply {
        status: parts.status,
        headers: parts.headers,
        body: if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap_or_else(|_| panic!("not JSON: {raw:?}"))
        },
        raw,
    };
    let request_id = reply.request_id();
    assert!(
        request_id.len() == 36
            && request_id.starts_with("req_")
            && request_id[4..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{request_id}"
    );
    assert_eq!(reply.headers.get_all("x-request-id").iter().count(), 1);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        reply
            .headers
            .keys()
            .all(|name| !name.as_str().starts_with("access-control-")),
        "CORS header in {:?}",
        reply.headers
    );
    reply
}

/// A request builder with an optional bearer credential.
pub fn request(method: Method, uri: &str, bearer: Option<&str>) -> axum::http::request::Builder {
    let builder = Request::builder().method(method).uri(uri);
    match bearer {
        Some(credential) => builder.header(header::AUTHORIZATION, format!("Bearer {credential}")),
        None => builder,
    }
}

pub fn get(uri: &str, bearer: Option<&str>) -> Request<Body> {
    request(Method::GET, uri, bearer)
        .body(Body::empty())
        .unwrap()
}

pub fn post_json(uri: &str, bearer: Option<&str>, body: &Value) -> Request<Body> {
    request(Method::POST, uri, bearer)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// A bodyless POST (no `Content-Type`, `Content-Length: 0`), as scripts/smoke.sh sends.
pub fn post_empty(uri: &str, bearer: Option<&str>) -> Request<Body> {
    request(Method::POST, uri, bearer)
        .header(header::CONTENT_LENGTH, "0")
        .body(Body::empty())
        .unwrap()
}

/// The documented example spec: one required `face_liveness` check.
pub fn liveness_spec() -> Value {
    json!({"checks": [{"engine": "face_liveness"}]})
}

/// A version-publishing body with the example spec.
pub fn wrap_spec() -> Value {
    json!({"spec": liveness_spec()})
}

/// A test database, the router over it, and an API key of a project.
pub struct TestApp {
    pub db: TestDb,
    pub router: Router,
    pub project: ProjectFixture,
    pub key: ApiKeyFixture,
}

impl TestApp {
    /// A `test` project with the default options (no engines bound).
    pub async fn new(connect_opts: &PgConnectOptions) -> Self {
        Self::with(connect_opts, Options::default()).await
    }

    pub async fn with(connect_opts: &PgConnectOptions, options: Options) -> Self {
        let db = TestDb::new(connect_opts).await.unwrap();
        let project = testing::create_tenant_project(&db.store, options.environment)
            .await
            .unwrap();
        let key = testing::create_api_key(&db.store, &project, &testing::test_hasher().unwrap())
            .await
            .unwrap();
        let router = build_router(db.store.clone(), options);
        Self {
            db,
            router,
            project,
            key,
        }
    }

    pub async fn close(self) {
        self.db.close().await;
    }

    /// The plaintext API key.
    pub fn api_key(&self) -> &str {
        self.key.key.expose_secret()
    }

    pub async fn send(&self, request: Request<Body>) -> Reply {
        send(&self.router, request).await
    }

    /// `GET` with the API key.
    pub async fn get(&self, uri: &str) -> Reply {
        self.send(get(uri, Some(self.api_key()))).await
    }

    /// `POST` JSON with the API key.
    pub async fn post(&self, uri: &str, body: &Value) -> Reply {
        self.send(post_json(uri, Some(self.api_key()), body)).await
    }

    /// The API key of another project: a new tenant, or (with `same_tenant`) a new project
    /// of this tenant.
    pub async fn stranger_key(&self, same_tenant: bool, environment: Environment) -> String {
        let project = if same_tenant {
            testing::create_project(&self.db.store, self.project.tenant_id, environment)
                .await
                .unwrap()
        } else {
            testing::create_tenant_project(&self.db.store, environment)
                .await
                .unwrap()
        };
        testing::create_api_key(&self.db.store, &project, &testing::test_hasher().unwrap())
            .await
            .unwrap()
            .key
            .expose_secret()
            .to_owned()
    }

    /// Creates a policy over HTTP and returns it.
    pub async fn create_policy(&self, spec: Value) -> Value {
        self.post(
            "/v1/policies",
            &json!({"name": "Signup: liveness", "spec": spec}),
        )
        .await
        .ok(201)
        .clone()
    }

    /// Creates a session over HTTP and returns the creation response.
    pub async fn create_session(&self, body: &Value) -> Value {
        self.post("/v1/verification-sessions", body)
            .await
            .ok(201)
            .clone()
    }

    /// A policy with the example spec and a session for it: `(session, client token)`.
    pub async fn session(&self) -> (Value, String) {
        let policy = self.create_policy(liveness_spec()).await;
        let created = self
            .create_session(&json!({"policy_id": policy["id"]}))
            .await;
        let token = created["client"]["token"].as_str().unwrap().to_owned();
        (created, token)
    }
}

/// The documented key sets (docs/api/v1.md).
pub mod shapes {
    use std::collections::BTreeSet;

    use super::set;

    pub fn policy() -> BTreeSet<String> {
        set(&[
            "object",
            "id",
            "project_id",
            "name",
            "version",
            "spec",
            "created_at",
            "updated_at",
        ])
    }

    pub fn spec() -> BTreeSet<String> {
        set(&["checks", "decision", "session"])
    }

    pub fn spec_check() -> BTreeSet<String> {
        set(&["key", "engine", "required", "options"])
    }

    pub fn spec_decision() -> BTreeSet<String> {
        set(&[
            "review_threshold",
            "reject_threshold",
            "on_check_failed",
            "on_check_inconclusive",
            "on_engine_unavailable",
            "min_assurance",
        ])
    }

    pub fn spec_session() -> BTreeSet<String> {
        set(&["ttl_seconds", "data_retention_days"])
    }

    pub fn session() -> BTreeSet<String> {
        set(&[
            "object",
            "id",
            "project_id",
            "environment",
            "status",
            "policy",
            "external_ref",
            "return_url",
            "metadata",
            "checks",
            "decision",
            "created_at",
            "expires_at",
            "started_at",
            "submitted_at",
            "completed_at",
            "canceled_at",
            "expired_at",
        ])
    }

    pub fn created_session() -> BTreeSet<String> {
        let mut keys = session();
        keys.insert("client".to_owned());
        keys
    }

    pub fn check() -> BTreeSet<String> {
        set(&[
            "id", "key", "engine", "required", "status", "error", "result",
        ])
    }

    pub fn check_error() -> BTreeSet<String> {
        set(&["code", "provider"])
    }

    pub fn result() -> BTreeSet<String> {
        set(&[
            "outcome",
            "risk_score",
            "confidence",
            "assurance",
            "signals",
            "provider",
            "completed_at",
        ])
    }

    pub fn signal() -> BTreeSet<String> {
        set(&["code", "severity", "confidence"])
    }

    pub fn decision() -> BTreeSet<String> {
        set(&[
            "id",
            "outcome",
            "risk",
            "assurance",
            "reasons",
            "policy",
            "evaluator_version",
            "decided_by",
            "decided_at",
        ])
    }

    pub fn reason() -> BTreeSet<String> {
        set(&["code", "check_id", "key", "engine"])
    }

    pub fn client_session() -> BTreeSet<String> {
        set(&["object", "status", "expires_at", "return_url", "checks"])
    }

    pub fn client_check() -> BTreeSet<String> {
        set(&["id", "key", "engine", "status", "availability"])
    }

    pub fn list() -> BTreeSet<String> {
        set(&["object", "data", "has_more", "next_cursor"])
    }

    pub fn engine() -> BTreeSet<String> {
        set(&[
            "object",
            "kind",
            "availability",
            "provider",
            "max_assurance",
        ])
    }
}

/// Asserts an RFC 3339 UTC timestamp string.
#[track_caller]
pub fn assert_timestamp(value: &Value) {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"));
    assert!(text.ends_with('Z'), "{text}");
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| panic!("not RFC 3339: {text}"));
}

/// Asserts a prefixed id (`pol_` + 32 lowercase hex).
#[track_caller]
pub fn assert_id(value: &Value, prefix: &str) {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"));
    let hex = text
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("{text} lacks {prefix}"));
    assert!(
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{text}"
    );
}
