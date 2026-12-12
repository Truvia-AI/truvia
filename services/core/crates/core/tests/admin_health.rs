//! Bootstrap, the retention purge, readiness (docs/api/v1.md `GET /health/ready`) and the
//! engine catalog (`GET /v1/engines`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_core::{
    Actor, AdminService, Availability, BootstrapInput, CoreError, DependencyCheck,
    DependencyStatus, ReadinessStatus, RetentionPurge,
};
use truvia_domain::engine::{AssuranceLevel, EngineKind};
use truvia_domain::errors::FieldErrorCode;
use truvia_domain::tenancy::Environment;
use truvia_engines::testing::{MockEngine, StaticProbe, StaticResolver};
use truvia_engines::{ProbeError, ProbeReport, ProviderProbe, VerificationEngine};
use truvia_store::testing::{self, TestDb};
use truvia_store::{RateLimiter, Store};

use common::fake_redis::FakeRedis;
use common::{Options, World, build_core, ctx, liveness_spec, pepper};

fn bootstrap_input(environment: Environment) -> BootstrapInput {
    BootstrapInput {
        tenant_name: "Acme Corp".into(),
        project_name: "Signup".into(),
        environment,
        key_name: None,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_creates_a_tenant_a_project_and_a_working_key(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let core = build_core(&db.store, Options::default());
    let result = core
        .admin
        .bootstrap(bootstrap_input(Environment::Live), &ctx())
        .await
        .unwrap();
    assert_eq!(result.environment, Environment::Live);
    let key = result.api_key.expose_secret().to_owned();
    assert!(key.starts_with("tvsk_live_"));
    assert!(
        !format!("{result:?}").contains(&key),
        "Debug never shows the key"
    );

    // The key authenticates into the new project.
    let principal = core.auth.authenticate_api_key(&key, &ctx()).await.unwrap();
    assert_eq!(principal.tenant_id, result.tenant_id);
    assert_eq!(principal.project_id, result.project_id);
    assert_eq!(principal.environment, Environment::Live);
    assert_eq!(principal.actor, Actor::ApiKey(result.api_key_id));

    let (tenant, status): (String, String) =
        sqlx::query_as("SELECT name, status FROM tenants WHERE id = $1")
            .bind(result.tenant_id.as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!((tenant.as_str(), status.as_str()), ("Acme Corp", "active"));
    let (project, environment): (String, String) =
        sqlx::query_as("SELECT name, environment FROM projects WHERE id = $1")
            .bind(result.project_id.as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!((project.as_str(), environment.as_str()), ("Signup", "live"));
    let (name, hash, prefix): (String, Vec<u8>, String) =
        sqlx::query_as("SELECT name, key_hash, display_prefix FROM api_keys WHERE id = $1")
            .bind(result.api_key_id.as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!(name, "default");
    assert_eq!(hash.len(), 32, "only the HMAC is stored");
    assert!(key.starts_with(&prefix));
    assert!(prefix.len() < key.len());

    let audit: Vec<(
        String,
        String,
        Option<sqlx::types::Uuid>,
        String,
        sqlx::types::Uuid,
        Value,
    )> = sqlx::query_as(
        "SELECT action, actor_type, actor_id, target_type, target_id, metadata
               FROM audit_events WHERE tenant_id = $1 ORDER BY occurred_at, id",
    )
    .bind(result.tenant_id.as_uuid())
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert_eq!(
        audit,
        vec![
            (
                "tenant.created".to_owned(),
                "admin".to_owned(),
                None,
                "tenant".to_owned(),
                result.tenant_id.as_uuid(),
                json!({})
            ),
            (
                "project.created".to_owned(),
                "admin".to_owned(),
                None,
                "project".to_owned(),
                result.project_id.as_uuid(),
                json!({})
            ),
            (
                "api_key.created".to_owned(),
                "admin".to_owned(),
                None,
                "api_key".to_owned(),
                result.api_key_id.as_uuid(),
                json!({"api_key_id": result.api_key_id.to_string()})
            ),
        ]
    );

    // Tenant-level events carry no project; the key's event carries its project (§6.1).
    let projects: Vec<(String, Option<sqlx::types::Uuid>)> = sqlx::query_as(
        "SELECT action, project_id FROM audit_events WHERE tenant_id = $1
          ORDER BY occurred_at, id",
    )
    .bind(result.tenant_id.as_uuid())
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert_eq!(
        projects,
        vec![
            ("tenant.created".to_owned(), None),
            ("project.created".to_owned(), None),
            (
                "api_key.created".to_owned(),
                Some(result.project_id.as_uuid())
            ),
        ]
    );

    // The new project is usable end to end.
    let policy = core
        .policies
        .create(
            &principal,
            truvia_core::CreatePolicy {
                name: Some("Signup".into()),
                spec: Some(liveness_spec()),
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(policy.project_id, result.project_id);

    // A second bootstrap, through the standalone service of `truvia admin bootstrap`
    // (database and pepper only), creates an independent tenant with its own key name.
    let standalone = AdminService::new(db.store.clone(), &pepper());
    let second = standalone
        .bootstrap(
            BootstrapInput {
                key_name: Some("ci".into()),
                ..bootstrap_input(Environment::Test)
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_ne!(second.tenant_id, result.tenant_id);
    assert!(second.api_key.expose_secret().starts_with("tvsk_test_"));
    let name: String = sqlx::query_scalar("SELECT name FROM api_keys WHERE id = $1")
        .bind(second.api_key_id.as_uuid())
        .fetch_one(&db.admin)
        .await
        .unwrap();
    assert_eq!(name, "ci");
    // Its key authenticates with the Core built from the same pepper.
    let principal = core
        .auth
        .authenticate_api_key(second.api_key.expose_secret(), &ctx())
        .await
        .unwrap();
    assert_eq!(principal.project_id, second.project_id);
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_rejects_invalid_names_and_creates_nothing(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let core = build_core(&db.store, Options::default());
    let error = core
        .admin
        .bootstrap(
            BootstrapInput {
                tenant_name: String::new(),
                project_name: "x".repeat(201),
                environment: Environment::Test,
                key_name: Some(" ".into()),
            },
            &ctx(),
        )
        .await
        .unwrap_err();
    let CoreError::Validation(errors) = error else {
        panic!("expected a validation error, got {error:?}");
    };
    let fields: Vec<_> = errors.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(fields, ["tenant_name", "project_name", "key_name"]);
    assert!(errors.iter().all(|e| !e.message.contains("xxxx")));
    let tenants: i64 = sqlx::query_scalar("SELECT count(*) FROM tenants")
        .fetch_one(&db.admin)
        .await
        .unwrap();
    assert_eq!(tenants, 0);
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn bootstrap_is_atomic_and_never_reports_database_text(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    // The last write (the API key) fails, after the tenant, the project and their audit rows.
    for statement in [
        "CREATE FUNCTION fail_api_key_insert() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected failure, value=hunter2'; END $$",
        "CREATE TRIGGER fail_api_key_insert BEFORE INSERT ON api_keys
         FOR EACH ROW EXECUTE FUNCTION fail_api_key_insert()",
    ] {
        sqlx::query(statement).execute(&db.admin).await.unwrap();
    }
    let core = build_core(&db.store, Options::default());
    let error = core
        .admin
        .bootstrap(bootstrap_input(Environment::Test), &ctx())
        .await
        .unwrap_err();
    let CoreError::Internal(text) = &error else {
        panic!("expected an internal error, got {error:?}");
    };
    assert!(
        !text.contains("hunter2") && !text.contains("injected"),
        "{text}"
    );
    for table in ["tenants", "projects", "api_keys", "audit_events"] {
        let rows: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&db.admin)
                .await
                .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn purge_deletes_sessions_past_purge_after(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let mut due = Vec::new();
    for _ in 0..3 {
        let created = world.session(policy).await;
        testing::backdate_purge_after(&world.db.admin, created.session.id, Duration::from_secs(1))
            .await
            .unwrap();
        due.push(created.session.id);
    }
    let redacted = world.session(policy).await;
    world
        .core
        .sessions
        .redact(&world.principal, redacted.session.id, &ctx())
        .await
        .unwrap();
    let kept = world.session(policy).await;

    let admin = &world.core.admin;
    assert_eq!(
        admin.purge(0, &ctx()).await.map_err(|e| e.code()),
        Err("validation_failed")
    );
    let CoreError::Validation(errors) = admin.purge(0, &ctx()).await.unwrap_err() else {
        panic!("expected a validation error");
    };
    assert_eq!(errors[0].field, "batch");
    assert_eq!(errors[0].code, FieldErrorCode::OutOfRange);

    assert_eq!(admin.purge(1, &ctx()).await.unwrap(), 1);
    // The standalone purge of `truvia admin purge` (database only).
    let retention = RetentionPurge::new(world.db.store.clone());
    assert_eq!(retention.purge(1, &ctx()).await.unwrap(), 1);
    // 2 remaining: a batch of 2 purges 2, the next 0 (< 2) and stops.
    assert_eq!(admin.purge_all(2, &ctx()).await.unwrap(), 2);
    assert_eq!(admin.purge_all(2, &ctx()).await.unwrap(), 0);
    assert_eq!(retention.purge_all(10, &ctx()).await.unwrap(), 0);

    let remaining: Vec<sqlx::types::Uuid> =
        sqlx::query_scalar("SELECT id FROM verification_sessions")
            .fetch_all(&world.db.admin)
            .await
            .unwrap();
    assert_eq!(remaining, [kept.session.id.as_uuid()]);
    for id in due.iter().chain([&redacted.session.id]) {
        assert!(
            world.audit(*id).await.is_empty(),
            "session audit purged too"
        );
    }
    let purged: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata FROM audit_events
          WHERE action = 'retention.purged' AND tenant_id = $1 ORDER BY occurred_at, id",
    )
    .bind(world.project.tenant_id.as_uuid())
    .fetch_all(&world.db.admin)
    .await
    .unwrap();
    let total: i64 = purged
        .iter()
        .map(|metadata| metadata["sessions"].as_i64().unwrap())
        .sum();
    assert_eq!(total, 4);
    assert_eq!(
        world.get(kept.session.id).await.unwrap().id,
        kept.session.id
    );
    world.close().await;
}

fn find<'a>(checks: &'a [DependencyCheck], name: &str) -> &'a DependencyCheck {
    checks.iter().find(|check| check.name == name).unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn readiness_without_a_limiter_or_probes_is_degraded(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let readiness = world.core.health.readiness().await;
    assert_eq!(readiness.status, ReadinessStatus::Degraded);
    assert!(readiness.status.is_ready());
    let names: Vec<_> = readiness.checks.iter().map(|check| check.name).collect();
    assert_eq!(names, ["postgres", "redis"]);
    let postgres = find(&readiness.checks, "postgres");
    assert_eq!(postgres.status, DependencyStatus::Ok);
    assert!(postgres.critical);
    assert!(postgres.latency_ms.is_some());
    assert_eq!(postgres.error, None);
    let redis = find(&readiness.checks, "redis");
    assert_eq!(redis.status, DependencyStatus::Unavailable);
    assert!(!redis.critical);
    assert_eq!(redis.error, Some("not_configured"));
    assert_eq!(redis.latency_ms, None);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn readiness_reports_each_probe(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let inference = Arc::new(StaticProbe::new(
        "inference",
        ProbeReport::ok(4, Some(Duration::from_millis(7))),
    ));
    let other = Arc::new(StaticProbe::new(
        "other",
        ProbeReport::failed(ProbeError::Unauthenticated, Some(Duration::from_millis(3))),
    ));
    let options = Options {
        probes: vec![
            Arc::clone(&inference) as Arc<dyn ProviderProbe>,
            other as Arc<dyn ProviderProbe>,
        ],
        // An unreachable Redis is reported, never fatal.
        rate_limiter: Some(RateLimiter::new(&SecretString::from("redis://127.0.0.1:9/")).unwrap()),
        ..Options::default()
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let readiness = world.core.health.readiness().await;
    assert_eq!(readiness.status, ReadinessStatus::Degraded);
    let names: Vec<_> = readiness.checks.iter().map(|check| check.name).collect();
    assert_eq!(names, ["postgres", "redis", "inference", "other"]);
    let redis = find(&readiness.checks, "redis");
    assert_eq!(redis.status, DependencyStatus::Unavailable);
    assert!(
        matches!(redis.error, Some("unreachable" | "timeout")),
        "{redis:?}"
    );
    let ok = find(&readiness.checks, "inference");
    assert_eq!(ok.status, DependencyStatus::Ok);
    assert_eq!(ok.detectors, Some(4));
    assert_eq!(ok.latency_ms, Some(7));
    assert_eq!(ok.error, None);
    assert!(!ok.critical);
    let failed = find(&readiness.checks, "other");
    assert_eq!(failed.status, DependencyStatus::Unavailable);
    assert_eq!(failed.error, Some("unauthenticated"));
    assert_eq!(failed.detectors, None);

    // Probe results are live.
    inference.set_report(ProbeReport::failed(ProbeError::Timeout, None));
    let readiness = world.core.health.readiness().await;
    assert_eq!(find(&readiness.checks, "inference").error, Some("timeout"));
    assert_eq!(readiness.status, ReadinessStatus::Degraded);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn readiness_with_a_reachable_redis_is_ok(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let redis = FakeRedis::start().await;
    let options = Options {
        rate_limiter: Some(RateLimiter::new(redis.url()).unwrap()),
        probes: vec![Arc::new(StaticProbe::new(
            "inference",
            ProbeReport::ok(2, Some(Duration::from_millis(5))),
        )) as Arc<dyn ProviderProbe>],
        ..Options::default()
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let readiness = world.core.health.readiness().await;
    assert_eq!(readiness.status, ReadinessStatus::Ok);
    for check in &readiness.checks {
        assert_eq!(check.status, DependencyStatus::Ok, "{check:?}");
        assert_eq!(check.error, None);
        assert!(check.latency_ms.is_some());
    }
    assert!(find(&readiness.checks, "postgres").critical);
    assert!(!find(&readiness.checks, "redis").critical);
    world.close().await;
}

#[tokio::test]
async fn readiness_without_postgres_is_unavailable() {
    // Nothing listens on port 9.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect_lazy_with(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(9)
                .username("postgres"),
        );
    let core = build_core(&Store::new(pool), Options::default());
    let started = std::time::Instant::now();
    let readiness = core.health.readiness().await;
    assert!(started.elapsed() < Duration::from_secs(3), "bounded");
    assert_eq!(readiness.status, ReadinessStatus::Unavailable);
    assert!(!readiness.status.is_ready());
    let postgres = find(&readiness.checks, "postgres");
    assert_eq!(postgres.status, DependencyStatus::Unavailable);
    assert!(postgres.critical);
    assert_eq!(postgres.latency_ms, None);
    assert!(
        matches!(postgres.error, Some("unreachable" | "timeout")),
        "{postgres:?}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn readiness_with_redis_is_ok(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let Ok(url) = std::env::var("TRUVIA_REDIS_URL") else {
        println!("skipped: TRUVIA_REDIS_URL not set");
        return;
    };
    let options = Options {
        rate_limiter: Some(RateLimiter::new(&SecretString::from(url)).unwrap()),
        ..Options::default()
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let readiness = world.core.health.readiness().await;
    assert_eq!(readiness.status, ReadinessStatus::Ok);
    assert_eq!(
        find(&readiness.checks, "redis").status,
        DependencyStatus::Ok
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_engine_catalog_lists_every_kind_for_the_environment(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let liveness: Arc<dyn VerificationEngine> = Arc::new(MockEngine::new(EngineKind::FaceLiveness));
    let voice_down: Arc<dyn VerificationEngine> =
        Arc::new(MockEngine::new(EngineKind::Voice).with_availability(Availability::Unavailable));
    let live_document: Arc<dyn VerificationEngine> =
        Arc::new(MockEngine::new(EngineKind::Document));
    let resolver = StaticResolver::new()
        .with_engine(liveness)
        .with_engine(voice_down)
        .with_engine_for(Environment::Live, live_document);
    let options = Options {
        resolver: Arc::new(resolver),
        ..Options::default()
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;

    let engines = world
        .core
        .engines
        .list(&world.principal, (), &ctx())
        .await
        .unwrap();
    let rows: Vec<_> = engines
        .iter()
        .map(|engine| {
            (
                engine.kind,
                engine.availability,
                engine.provider.as_ref().map(|id| id.as_str().to_owned()),
                engine.max_assurance,
            )
        })
        .collect();
    let row = |kind: EngineKind, availability, provider: Option<&str>| {
        (
            kind,
            availability,
            provider.map(str::to_owned),
            kind.max_assurance(),
        )
    };
    assert_eq!(
        rows,
        [
            row(
                EngineKind::FaceLiveness,
                Availability::Available,
                Some("mock:face_liveness")
            ),
            row(EngineKind::Document, Availability::Unavailable, None),
            row(
                EngineKind::Voice,
                Availability::Unavailable,
                Some("mock:voice")
            ),
            row(EngineKind::Media, Availability::Unavailable, None),
            row(EngineKind::BotDevice, Availability::Unavailable, None),
            row(EngineKind::Challenge, Availability::Unavailable, None),
        ]
    );
    assert_eq!(engines[0].max_assurance, AssuranceLevel::Substantial);
    assert_eq!(engines[5].max_assurance, AssuranceLevel::Low);

    // A live project of the same tenant sees the live-only binding.
    let live = world.stranger(true).await;
    assert_eq!(live.environment, Environment::Live);
    let engines = world.core.engines.list(&live, (), &ctx()).await.unwrap();
    assert_eq!(
        engines[1].provider.as_ref().map(|id| id.as_str()),
        Some("mock:document")
    );
    assert_eq!(engines[1].availability, Availability::Available);
    world.close().await;
}
