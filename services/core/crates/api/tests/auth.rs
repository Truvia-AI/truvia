//! Authentication, rate limiting and tenant/project isolation over HTTP (docs/api/v1.md
//! "Authentication", "Rate limits"; docs/architecture.md §9).

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, header};
use common::fake_redis::FakeRedis;
use common::{Options, Reply, TestApp, get, post_empty, post_json, request};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::credentials::ApiKey;
use truvia_domain::tenancy::{Environment, TenantStatus};
use truvia_store::RateLimiter;
use truvia_store::testing;

/// The body of a 401 without its request id: identical for every failure.
fn unauthenticated(reply: &Reply) -> Value {
    reply.problem(401, "unauthenticated");
    assert_eq!(reply.headers[header::WWW_AUTHENTICATE], "Bearer");
    let mut body = reply.body.clone();
    body.as_object_mut().unwrap().remove("request_id");
    body
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_credential_failure_is_the_same_401(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let (_, token) = app.session().await;
    let well_formed_unknown_key = ApiKey::generate(Environment::Test).unwrap();
    let live_key_for_test_project = {
        // A key whose prefix says live, stored for this test project.
        let key = testing::create_api_key(
            &app.db.store,
            &app.project,
            &testing::test_hasher().unwrap(),
        )
        .await
        .unwrap();
        key.key.expose_secret().replace("tvsk_test_", "tvsk_live_")
    };
    let mut bodies = Vec::new();

    // Business routes.
    let business_headers: Vec<Option<String>> = vec![
        None,
        Some(String::new()),
        Some("Bearer".into()),
        Some("Bearer ".into()),
        Some(format!("Basic {}", app.api_key())),
        Some(format!("Token {}", app.api_key())),
        Some(app.api_key().to_owned()),
        Some(format!("Bearer {} extra", app.api_key())),
        Some("Bearer tvsk_test_short".into()),
        Some(format!(
            "Bearer {}",
            well_formed_unknown_key.expose_secret()
        )),
        Some(format!("Bearer {live_key_for_test_project}")),
        // A client token on the business surface.
        Some(format!("Bearer {token}")),
    ];
    for value in &business_headers {
        let mut builder = request(Method::GET, "/v1/policies", None);
        if let Some(value) = value {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        let reply = app.send(builder.body(Body::empty()).unwrap()).await;
        bodies.push(unauthenticated(&reply));
    }
    // Two Authorization headers.
    let reply = app
        .send(
            request(Method::GET, "/v1/policies", Some(app.api_key()))
                .header(header::AUTHORIZATION, format!("Bearer {}", app.api_key()))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    bodies.push(unauthenticated(&reply));

    // Hosted-page routes: nothing, garbage, an API key (the other kind).
    for credential in [None, Some("tvcs_garbage"), Some(app.api_key())] {
        let reply = app.send(get("/v1/client/session", credential)).await;
        bodies.push(unauthenticated(&reply));
        let reply = app
            .send(post_empty("/v1/client/session/start", credential))
            .await;
        bodies.push(unauthenticated(&reply));
    }

    // Unauthenticated requests never reach validation: a malformed body or path is still
    // 401, not 400/415/422.
    let reply = app
        .send(post_json("/v1/policies", None, &json!({"name": 5})))
        .await;
    bodies.push(unauthenticated(&reply));
    let reply = app
        .send(get("/v1/verification-sessions/not-an-id", None))
        .await;
    bodies.push(unauthenticated(&reply));
    let reply = app
        .send(
            request(Method::POST, "/v1/policies", None)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from("x"))
                .unwrap(),
        )
        .await;
    bodies.push(unauthenticated(&reply));

    assert!(
        bodies.windows(2).all(|pair| pair[0] == pair[1]),
        "{bodies:#?}"
    );
    // The real credentials work.
    app.get("/v1/policies").await.ok(200);
    app.send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn revoked_expired_and_suspended_credentials_are_401(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let (_, token) = app.session().await;

    let expired = testing::create_api_key(&app.db.store, &app.project, &hasher)
        .await
        .unwrap();
    app.get("/v1/engines").await.ok(200);
    testing::backdate_api_key_expires_at(&app.db.admin, expired.id(), Duration::from_secs(1))
        .await
        .unwrap();
    let reply = app
        .send(get("/v1/engines", Some(expired.key.expose_secret())))
        .await;
    unauthenticated(&reply);

    let revoked = testing::create_api_key(&app.db.store, &app.project, &hasher)
        .await
        .unwrap();
    let mut tx = app.db.store.begin(app.project.scope()).await.unwrap();
    truvia_store::api_keys::revoke(&mut tx, revoked.id())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let reply = app
        .send(get("/v1/engines", Some(revoked.key.expose_secret())))
        .await;
    unauthenticated(&reply);

    testing::set_tenant_status(
        &app.db.admin,
        app.project.tenant_id,
        TenantStatus::Suspended,
    )
    .await
    .unwrap();
    unauthenticated(&app.get("/v1/engines").await);
    unauthenticated(&app.send(get("/v1/client/session", Some(&token))).await);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn client_tokens_stop_working_at_expiry_and_after_redaction(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let (created, token) = app.session().await;
    let (other, other_token) = app.session().await;
    app.send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200);

    let id: truvia_domain::ids::SessionId = created["id"].as_str().unwrap().parse().unwrap();
    testing::backdate_expires_at(&app.db.admin, id, Duration::from_secs(1))
        .await
        .unwrap();
    unauthenticated(&app.send(get("/v1/client/session", Some(&token))).await);

    let other_id = other["id"].as_str().unwrap();
    app.send(post_empty(
        &format!("/v1/verification-sessions/{other_id}/redact"),
        Some(app.api_key()),
    ))
    .await
    .ok(204);
    unauthenticated(
        &app.send(get("/v1/client/session", Some(&other_token)))
            .await,
    );
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn over_the_limit_is_429_with_retry_after(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let redis = FakeRedis::start().await;
    let limiter = RateLimiter::new(redis.url()).unwrap();
    limiter.ping().await.unwrap();
    let app = TestApp::with(
        &connect_opts,
        Options {
            rate_limiter: Some(limiter),
            api_key_limit: 4,
            client_limit: 2,
            ..Options::default()
        },
    )
    .await;
    // Hits 1 and 2 of 4 (policy, session); 3 and 4 below.
    let (_, token) = app.session().await;
    app.get("/v1/engines").await.ok(200);
    app.get("/v1/engines").await.ok(200);
    let reply = app.get("/v1/engines").await;
    reply.problem(429, "rate_limited");
    let retry_after: u64 = reply.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry_after), "{retry_after}");

    // The client token has its own budget, keyed by session.
    app.send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200);
    app.send(post_empty("/v1/client/session/start", Some(&token)))
        .await
        .ok(200);
    let reply = app.send(get("/v1/client/session", Some(&token))).await;
    reply.problem(429, "rate_limited");
    assert!(reply.headers.contains_key(header::RETRY_AFTER));

    // Only authenticated requests are counted, by key and session id, never by credential.
    let hits = redis.hits();
    assert!(hits.iter().all(
        |key| key.starts_with("truvia:rl:v1:k:key_") || key.starts_with("truvia:rl:v1:s:ses_")
    ));
    assert!(
        !hits
            .iter()
            .any(|key| key.contains("tvsk_") || key.contains("tvcs_"))
    );
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn other_tenants_and_projects_see_404(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let (created, _) = app.session().await;
    let session_id = created["id"].as_str().unwrap().to_owned();
    let policy_id = created["policy"]["id"].as_str().unwrap().to_owned();

    for same_tenant in [false, true] {
        let stranger = app.stranger_key(same_tenant, Environment::Test).await;
        let stranger = Some(stranger.as_str());
        let reads = [
            format!("/v1/policies/{policy_id}"),
            format!("/v1/policies/{policy_id}/versions/1"),
            format!("/v1/verification-sessions/{session_id}"),
        ];
        for uri in &reads {
            app.send(get(uri, stranger)).await.problem(404, "not_found");
        }
        app.send(post_json(
            &format!("/v1/policies/{policy_id}/versions"),
            stranger,
            &common::wrap_spec(),
        ))
        .await
        .problem(404, "not_found");
        for action in ["cancel", "redact"] {
            app.send(post_empty(
                &format!("/v1/verification-sessions/{session_id}/{action}"),
                stranger,
            ))
            .await
            .problem(404, "not_found");
        }
        // A session for another project's policy is a validation error on policy_id.
        let fields = app
            .send(post_json(
                "/v1/verification-sessions",
                stranger,
                &json!({"policy_id": policy_id}),
            ))
            .await
            .field_errors();
        assert_eq!(
            fields,
            [("policy_id".to_owned(), "invalid_value".to_owned())]
        );
        // Lists are scoped to the key's project.
        for uri in ["/v1/policies", "/v1/verification-sessions"] {
            let body = app.send(get(uri, stranger)).await.ok(200).clone();
            assert_eq!(body["data"], json!([]));
        }
    }
    // Still there for the owner.
    app.get(&format!("/v1/verification-sessions/{session_id}"))
        .await
        .ok(200);
    app.close().await;
}
