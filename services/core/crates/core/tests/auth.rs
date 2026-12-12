//! Authentication, `last_used_at` and rate limiting (docs/architecture.md §5.4, §9).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;
use truvia_core::{Actor, CoreError};
use truvia_domain::credentials::{ApiKey, ClientToken};
use truvia_domain::ids::ApiKeyId;
use truvia_domain::tenancy::{Environment, TenantStatus};
use truvia_domain::validation::Name;
use truvia_store::RateLimiter;
use truvia_store::api_keys::{self, NewApiKey};
use truvia_store::testing;

use common::fake_redis::FakeRedis;
use common::{Options, World, ctx, liveness_spec};

/// Captures the JSON log lines of the current thread (the tests' current-thread runtime).
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn start(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_max_level(tracing::Level::INFO)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    /// The captured per-request fail-open events.
    fn fail_open_events(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| {
                event["message"]
                    .as_str()
                    .is_some_and(|message| message.ends_with("request allowed (fail open)"))
            })
            .collect()
    }
}

/// Asserts the fail-open warning was logged once, carrying the cumulative count.
fn assert_one_counted_warning(capture: &Capture) {
    let events = capture.fail_open_events();
    assert_eq!(events.len(), 1, "throttled to one per minute: {events:?}");
    assert_eq!(events[0]["level"], "WARN");
    assert_eq!(events[0]["fail_open_total"], 1, "{:?}", events[0]);
}

async fn last_used_at(world: &World, id: ApiKeyId) -> Option<OffsetDateTime> {
    sqlx::query_scalar("SELECT last_used_at FROM api_keys WHERE id = $1")
        .bind(id.as_uuid())
        .fetch_one(&world.db.admin)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn api_keys_authenticate_into_their_project(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let principal = world.principal;
    assert_eq!(principal.tenant_id, world.project.tenant_id);
    assert_eq!(principal.project_id, world.project.project_id);
    assert_eq!(principal.environment, Environment::Test);
    assert_eq!(principal.actor, Actor::ApiKey(world.key.id()));
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn last_used_at_is_written_at_most_once_a_minute(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    // World::new authenticated once already.
    let world = World::new(&connect_opts).await;
    let id = world.key.id();
    let first = last_used_at(&world, id)
        .await
        .expect("set by authentication");

    let secret = world.key.key.expose_secret().to_owned();
    world
        .core
        .auth
        .authenticate_api_key(&secret, &ctx())
        .await
        .unwrap();
    assert_eq!(last_used_at(&world, id).await, Some(first), "throttled");

    testing::backdate_api_key_last_used_at(&world.db.admin, id, Duration::from_secs(120))
        .await
        .unwrap();
    let backdated = last_used_at(&world, id).await.unwrap();
    world
        .core
        .auth
        .authenticate_api_key(&secret, &ctx())
        .await
        .unwrap();
    let touched = last_used_at(&world, id).await.unwrap();
    assert!(
        touched > backdated + time::Duration::seconds(60),
        "written again"
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_unusable_api_key_is_unauthenticated(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let auth = &world.core.auth;
    let ctx = ctx();

    // Malformed, wrong kind, unknown.
    let session = world.session(world.policy(liveness_spec()).await).await;
    let unknown = ApiKey::generate(Environment::Test).unwrap();
    for credential in [
        "",
        "not-a-key",
        &world.key.key.expose_secret()[..20],
        session.client.token().expose_secret(),
        unknown.expose_secret(),
    ] {
        assert_eq!(
            auth.authenticate_api_key(credential, &ctx).await,
            Err(CoreError::Unauthenticated)
        );
    }

    // Revoked.
    let revoked = testing::create_api_key(&world.db.store, &world.project, &hasher)
        .await
        .unwrap();
    let mut tx = world.db.store.begin(world.project.scope()).await.unwrap();
    api_keys::revoke(&mut tx, revoked.id()).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        auth.authenticate_api_key(revoked.key.expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );

    // Expired.
    let expired = testing::create_api_key(&world.db.store, &world.project, &hasher)
        .await
        .unwrap();
    assert!(
        auth.authenticate_api_key(expired.key.expose_secret(), &ctx)
            .await
            .is_ok()
    );
    testing::backdate_api_key_expires_at(&world.db.admin, expired.id(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        auth.authenticate_api_key(expired.key.expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );

    // A live key stored for a test project: the prefix does not match the environment.
    let live = ApiKey::generate(Environment::Live).unwrap();
    let mut tx = world.db.store.begin(world.project.scope()).await.unwrap();
    api_keys::insert(
        &mut tx,
        &NewApiKey {
            name: Name::parse("Mismatched").unwrap(),
            key_hash: hasher.hash_api_key(&live),
            display_prefix: live.display_prefix().to_owned(),
            expires_at: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        auth.authenticate_api_key(live.expose_secret(), &ctx).await,
        Err(CoreError::Unauthenticated)
    );

    // Suspended tenant: even the world's own key stops working.
    testing::set_tenant_status(
        &world.db.admin,
        world.project.tenant_id,
        TenantStatus::Suspended,
    )
    .await
    .unwrap();
    assert_eq!(
        auth.authenticate_api_key(world.key.key.expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn client_tokens_authenticate_into_their_session(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::with(&connect_opts, Environment::Live, Options::default()).await;
    let session = world.session(world.policy(liveness_spec()).await).await;
    let principal = world.client(&session).await;
    assert_eq!(principal.tenant_id, world.project.tenant_id);
    assert_eq!(principal.project_id, world.project.project_id);
    assert_eq!(
        principal.environment,
        Environment::Live,
        "loaded from the project"
    );
    assert_eq!(principal.actor, Actor::Client(session.session.id));
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_unusable_client_token_is_unauthenticated(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let auth = &world.core.auth;
    let ctx = ctx();
    let policy = world.policy(liveness_spec()).await;

    // Malformed, wrong kind (an API key), unknown.
    let unknown = truvia_domain::credentials::ClientToken::generate().unwrap();
    for credential in [
        "",
        "tvcs_short",
        world.key.key.expose_secret(),
        unknown.expose_secret(),
    ] {
        assert_eq!(
            auth.authenticate_client_token(credential, &ctx).await,
            Err(CoreError::Unauthenticated)
        );
    }

    // Past expires_at, whatever the status.
    let expired = world.session(policy).await;
    testing::backdate_expires_at(&world.db.admin, expired.session.id, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        auth.authenticate_client_token(expired.client.token().expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );

    // Redacted (the "revoked" case of a client token).
    let redacted = world.session(policy).await;
    world.client(&redacted).await;
    world
        .core
        .sessions
        .redact(&world.principal, redacted.session.id, &ctx)
        .await
        .unwrap();
    assert_eq!(
        auth.authenticate_client_token(redacted.client.token().expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );

    // Suspended tenant.
    let suspended = world.session(policy).await;
    testing::set_tenant_status(
        &world.db.admin,
        world.project.tenant_id,
        TenantStatus::Suspended,
    )
    .await
    .unwrap();
    assert_eq!(
        auth.authenticate_client_token(suspended.client.token().expose_secret(), &ctx)
            .await,
        Err(CoreError::Unauthenticated)
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rate_limiting_fails_open_without_a_limiter(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let options = Options {
        api_key_limit: 1,
        client_limit: 1,
        ..Options::default()
    };
    // From the start: building the world already authenticates (and fails open).
    let capture = Capture::default();
    let guard = capture.start();
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let session = world.session(world.policy(liveness_spec()).await).await;
    for _ in 0..5 {
        world
            .core
            .auth
            .authenticate_api_key(world.key.key.expose_secret(), &ctx())
            .await
            .unwrap();
        world.client(&session).await;
    }
    drop(guard);
    assert_one_counted_warning(&capture);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rate_limiting_fails_open_when_redis_is_unreachable(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    // Nothing listens on port 9: every hit fails within the limiter's 100 ms budget.
    let limiter = RateLimiter::new(&SecretString::from("redis://127.0.0.1:9/")).unwrap();
    let options = Options {
        rate_limiter: Some(limiter),
        api_key_limit: 1,
        client_limit: 1,
        ..Options::default()
    };
    // From the start: building the world already authenticates (and fails open).
    let capture = Capture::default();
    let guard = capture.start();
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let session = world.session(world.policy(liveness_spec()).await).await;
    for _ in 0..3 {
        world
            .core
            .auth
            .authenticate_api_key(world.key.key.expose_secret(), &ctx())
            .await
            .unwrap();
        world.client(&session).await;
    }
    drop(guard);
    assert_one_counted_warning(&capture);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rate_limits_count_authenticated_principals_by_id(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    // No Redis runs here: an in-memory RESP server stands in for it, so the whole path
    // (Core, store limiter, wire protocol) runs.
    let redis = FakeRedis::start().await;
    let limiter = RateLimiter::new(redis.url()).unwrap();
    limiter.ping().await.unwrap();
    let options = Options {
        rate_limiter: Some(limiter),
        api_key_limit: 3,
        client_limit: 2,
        ..Options::default()
    };
    // World::with authenticates the key once: hit 1 of 3.
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let Actor::ApiKey(key_id) = world.principal.actor else {
        panic!("the world's principal is an API key");
    };
    let key_bucket = format!("truvia:rl:v1:k:{key_id}:60s");
    assert_eq!(redis.hits(), [key_bucket.as_str()]);
    let auth = &world.core.auth;
    let session = world.session(world.policy(liveness_spec()).await).await;
    let token = session.client.token().expose_secret().to_owned();

    // Failed authentications are never counted: rate limiting runs after authentication and
    // is keyed by ids, never by a credential.
    let unknown_key = ApiKey::generate(Environment::Test).unwrap();
    for credential in ["", "not-a-key", unknown_key.expose_secret(), &token] {
        assert_eq!(
            auth.authenticate_api_key(credential, &ctx()).await,
            Err(CoreError::Unauthenticated)
        );
    }
    let unknown_token = ClientToken::generate().unwrap();
    let secret = world.key.key.expose_secret().to_owned();
    for credential in ["", "tvcs_short", unknown_token.expose_secret(), &secret] {
        assert_eq!(
            auth.authenticate_client_token(credential, &ctx()).await,
            Err(CoreError::Unauthenticated)
        );
    }
    assert_eq!(redis.hits().len(), 1, "only the successful authentication");

    // The key's limit comes from the settings: hits 2 and 3 pass, hit 4 is limited, with the
    // window's remaining time.
    auth.authenticate_api_key(&secret, &ctx()).await.unwrap();
    auth.authenticate_api_key(&secret, &ctx()).await.unwrap();
    let Err(CoreError::RateLimited { retry_after }) =
        auth.authenticate_api_key(&secret, &ctx()).await
    else {
        panic!("the fourth request in a minute must be rate limited");
    };
    assert!(
        retry_after > Duration::from_secs(50) && retry_after <= Duration::from_secs(60),
        "{retry_after:?}"
    );
    assert_eq!(redis.hits(), vec![key_bucket.clone(); 4]);

    // Another key of the same project has its own window.
    let other = testing::create_api_key(
        &world.db.store,
        &world.project,
        &testing::test_hasher().unwrap(),
    )
    .await
    .unwrap();
    let principal = auth
        .authenticate_api_key(other.key.expose_secret(), &ctx())
        .await
        .unwrap();
    assert_eq!(principal.actor, Actor::ApiKey(other.id()));

    // Client tokens are limited per session, with the client limit.
    let session_bucket = format!("truvia:rl:v1:s:{}:60s", session.session.id);
    auth.authenticate_client_token(&token, &ctx())
        .await
        .unwrap();
    auth.authenticate_client_token(&token, &ctx())
        .await
        .unwrap();
    assert!(matches!(
        auth.authenticate_client_token(&token, &ctx()).await,
        Err(CoreError::RateLimited { retry_after }) if retry_after > Duration::from_secs(50)
    ));
    let hits = redis.hits();
    assert_eq!(hits[4], format!("truvia:rl:v1:k:{}:60s", other.id()));
    assert_eq!(&hits[5..], vec![session_bucket; 3]);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rate_limits_are_enforced_per_key_and_per_session(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let Ok(url) = std::env::var("TRUVIA_REDIS_URL") else {
        println!("skipped: TRUVIA_REDIS_URL not set");
        return;
    };
    let limiter = RateLimiter::new(&SecretString::from(url)).unwrap();
    limiter.ping().await.unwrap();
    let options = Options {
        rate_limiter: Some(limiter),
        api_key_limit: 3,
        client_limit: 2,
        ..Options::default()
    };
    // World::new authenticates the key once (hit 1 of 3).
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let secret = world.key.key.expose_secret().to_owned();
    let auth = &world.core.auth;
    auth.authenticate_api_key(&secret, &ctx()).await.unwrap();
    auth.authenticate_api_key(&secret, &ctx()).await.unwrap();
    let Err(CoreError::RateLimited { retry_after }) =
        auth.authenticate_api_key(&secret, &ctx()).await
    else {
        panic!("the fourth request in a minute must be rate limited");
    };
    assert!(retry_after > Duration::ZERO && retry_after <= Duration::from_secs(60));

    // Another key of the same project has its own window.
    let other = testing::create_api_key(
        &world.db.store,
        &world.project,
        &testing::test_hasher().unwrap(),
    )
    .await
    .unwrap();
    auth.authenticate_api_key(other.key.expose_secret(), &ctx())
        .await
        .unwrap();

    // Client sessions are limited per session. Sessions are created with the other key.
    let creator = auth
        .authenticate_api_key(other.key.expose_secret(), &ctx())
        .await
        .unwrap();
    let policy = world
        .core
        .policies
        .create(
            &creator,
            truvia_core::CreatePolicy {
                name: Some("Signup".into()),
                spec: Some(liveness_spec()),
            },
            &ctx(),
        )
        .await
        .unwrap();
    let session = world
        .core
        .sessions
        .create(
            &creator,
            truvia_core::CreateSession {
                policy_id: Some(policy.id.to_string()),
                ..Default::default()
            },
            &ctx(),
        )
        .await
        .unwrap();
    let token = session.client.token().expose_secret().to_owned();
    auth.authenticate_client_token(&token, &ctx())
        .await
        .unwrap();
    auth.authenticate_client_token(&token, &ctx())
        .await
        .unwrap();
    assert!(matches!(
        auth.authenticate_client_token(&token, &ctx()).await,
        Err(CoreError::RateLimited { .. })
    ));
    world.close().await;
}
