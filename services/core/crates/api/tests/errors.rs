//! Error normalization (docs/architecture.md §9, §11): every error is problem+json with the
//! request id, including the ones no handler produces, and none echoes input or internals.

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, header};
use common::{
    Options, SECRET, TestApp, get, liveness_spec, post_empty, post_json, request,
    router_without_database, send,
};
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_api::HttpConfig;
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::{PolicyId, SessionId};
use truvia_engines::testing::MockEngine;

#[sqlx::test(migrations = "../../migrations")]
async fn unknown_routes_are_404(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    for uri in [
        "/",
        "/v1",
        "/v1/nope",
        "/v2/policies",
        "/v1/policies/",
        "/health",
        "/v1/client/session/extra",
        &format!("/v1/verification-sessions/{}/{SECRET}", SessionId::new()),
    ] {
        // With or without a credential: unknown paths are 404, never 401.
        app.send(get(uri, None)).await.problem(404, "not_found");
        app.get(uri).await.problem(404, "not_found");
    }
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn wrong_methods_are_405_with_allow(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let id = SessionId::new();
    let cases = [
        (Method::DELETE, "/v1/policies".to_owned(), "GET,HEAD,POST"),
        (
            Method::PUT,
            format!("/v1/policies/{}", PolicyId::new()),
            "GET,HEAD",
        ),
        (
            Method::GET,
            format!("/v1/verification-sessions/{id}/cancel"),
            "POST",
        ),
        (
            Method::GET,
            "/v1/client/session/complete".to_owned(),
            "POST",
        ),
        (Method::PATCH, "/v1/client/session".to_owned(), "GET,HEAD"),
    ];
    for (method, uri, allow) in cases {
        // 405 comes before authentication: the route exists whoever asks.
        for bearer in [None, Some(app.api_key())] {
            let reply = app
                .send(
                    request(method.clone(), &uri, bearer)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            reply.problem(405, "method_not_allowed");
            // The order of the methods is not significant.
            let mut methods: Vec<&str> = reply.headers[header::ALLOW]
                .to_str()
                .unwrap()
                .split(',')
                .collect();
            methods.sort_unstable();
            let mut expected: Vec<&str> = allow.split(',').collect();
            expected.sort_unstable();
            assert_eq!(methods, expected, "{method} {uri}");
        }
    }
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn malformed_parameters_are_400(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let policy = app.create_policy(liveness_spec()).await;
    let policy_id = policy["id"].as_str().unwrap();
    let session_id = SessionId::new();
    let cases = [
        format!("/v1/policies/{SECRET}"),
        format!("/v1/policies/{session_id}"),
        format!(
            "/v1/policies/{}",
            PolicyId::new().to_string().to_uppercase()
        ),
        format!("/v1/policies/{policy_id}/versions/one"),
        format!("/v1/policies/{policy_id}/versions/-1"),
        format!("/v1/policies/{policy_id}/versions/1.0"),
        format!("/v1/verification-sessions/{policy_id}"),
        format!("/v1/verification-sessions/ses_{SECRET}"),
        "/v1/policies?limit=0".to_owned(),
        "/v1/policies?limit=101".to_owned(),
        format!("/v1/policies?limit={SECRET}"),
        "/v1/policies?limit=1&limit=2".to_owned(),
        format!("/v1/policies?cursor={SECRET}"),
        format!("/v1/policies?cursor={session_id}"),
        "/v1/policies?external_ref=user_1".to_owned(),
        format!("/v1/policies?{SECRET}=1"),
        "/v1/verification-sessions?limit=".to_owned(),
        format!("/v1/verification-sessions?cursor={policy_id}"),
        "/v1/verification-sessions?external_ref=someone%40example.com".to_owned(),
        "/v1/verification-sessions?external_ref=".to_owned(),
        format!("/v1/verification-sessions?external_ref={}", "x".repeat(129)),
        "/v1/verification-sessions?external_ref=a&external_ref=b".to_owned(),
    ];
    for uri in &cases {
        let reply = app.get(uri).await;
        reply.problem(400, "invalid_request");
        assert!(!reply.raw_text().contains("example.com"), "{uri}");
    }
    let id = SessionId::new();
    for uri in [
        "/v1/verification-sessions/nope/cancel".to_owned(),
        format!(
            "/v1/verification-sessions/{}/redact",
            id.to_string().replace("ses_", "pol_")
        ),
    ] {
        app.send(post_empty(&uri, Some(app.api_key())))
            .await
            .problem(400, "invalid_request");
    }
    // Versions beyond any possible version are simply not found.
    for version in ["0", "2", "4294967295", "4294967296", "99999999999999999999"] {
        app.get(&format!("/v1/policies/{policy_id}/versions/{version}"))
            .await
            .problem(404, "not_found");
    }
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn malformed_bodies_are_400_and_non_json_bodies_415(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let key = Some(app.api_key());
    let raw = |content_type: Option<&str>, body: &str| {
        let mut builder = request(Method::POST, "/v1/policies", key);
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        builder.body(Body::from(body.to_owned())).unwrap()
    };
    for body in [
        "",
        "{",
        &format!("{{\"name\": \"{SECRET}\""),
        "{\"name\": \"x\"} trailing",
        &format!("{{\"name\": \"a\", \"name\": \"{SECRET}\"}}"),
        "{\"name\": \"x\", \"spec\": {\"checks\": [], \"checks\": []}}",
    ] {
        app.send(raw(Some("application/json"), body))
            .await
            .problem(400, "invalid_request");
    }
    for content_type in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        app.send(raw(content_type, "{\"name\": \"x\"}"))
            .await
            .problem(415, "unsupported_media_type");
    }
    // A charset parameter is fine.
    let reply = app
        .send(raw(
            Some("application/json; charset=utf-8"),
            &json!({"name": "Signup", "spec": liveness_spec()}).to_string(),
        ))
        .await;
    reply.ok(201);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn shape_and_rule_violations_are_422_without_echo(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let cases = [
        // Shape errors from the body parser.
        (
            json!({"name": 5, "spec": liveness_spec()}),
            vec![("name", "invalid_type")],
        ),
        (
            json!({"name": "x", "spec": liveness_spec(), "surprise": SECRET}),
            vec![("surprise", "unknown_field")],
        ),
        (json!([SECRET]), vec![("", "invalid_type")]),
        (json!(SECRET), vec![("", "invalid_type")]),
        // Rule violations from the Core, all reported at once.
        (
            json!({"name": "", "spec": {"checks": []}}),
            vec![("name", "too_short"), ("spec.checks", "too_few")],
        ),
        (json!({}), vec![("name", "required"), ("spec", "required")]),
        (
            json!({"name": "x", "spec": {"checks": [{"engine": "face_liveness", "options": {"mode": SECRET}}]}}),
            vec![("spec.checks[0].options.mode", "unknown_field")],
        ),
    ];
    for (body, expected) in cases {
        let fields = app.post("/v1/policies", &body).await.field_errors();
        let expected: Vec<(String, String)> = expected
            .into_iter()
            .map(|(field, code)| (field.to_owned(), code.to_owned()))
            .collect();
        assert_eq!(fields, expected, "{body}");
    }
    let fields = app
        .post(
            "/v1/verification-sessions",
            &json!({"external_ref": format!("{SECRET}@example.com"), "metadata": [SECRET]}),
        )
        .await
        .field_errors();
    let names: Vec<&str> = fields.iter().map(|(field, _)| field.as_str()).collect();
    assert_eq!(names, ["policy_id", "external_ref", "metadata"]);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn bodies_over_64_kib_are_413(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let big =
        json!({"name": "x", "spec": {"checks": [], "padding": "x".repeat(70 * 1024)}}).to_string();
    // With Content-Length: rejected by the body-limit layer before the handler.
    let reply = app
        .send(
            request(Method::POST, "/v1/policies", Some(app.api_key()))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, big.len())
                .body(Body::from(big.clone()))
                .unwrap(),
        )
        .await;
    reply.problem(413, "payload_too_large");
    // Without Content-Length (as a chunked body arrives): cut off while reading.
    let reply = app
        .send(
            request(Method::POST, "/v1/policies", Some(app.api_key()))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(big.clone()))
                .unwrap(),
        )
        .await;
    reply.problem(413, "payload_too_large");
    // Also on the bodyless endpoints.
    let (_, token) = app.session().await;
    let reply = app
        .send(
            request(Method::POST, "/v1/client/session/start", Some(&token))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(big))
                .unwrap(),
        )
        .await;
    reply.problem(413, "payload_too_large");
    // Exactly 64 KiB is accepted by the limit (and then judged on its content).
    let exact = format!("{{\"name\": \"{}\"}}", "x".repeat(64 * 1024 - 12));
    assert_eq!(exact.len(), 64 * 1024);
    let reply = app.send(post_json_raw(&exact, app.api_key())).await;
    assert_eq!(reply.status, 422);
    app.close().await;
}

fn post_json_raw(body: &str, key: &str) -> axum::http::Request<Body> {
    request(Method::POST, "/v1/policies", Some(key))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn lifecycle_conflicts_are_409(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let (created, token) = app.session().await;
    let id = created["id"].as_str().unwrap();
    app.send(post_empty(
        &format!("/v1/verification-sessions/{id}/cancel"),
        Some(app.api_key()),
    ))
    .await
    .ok(200);
    let reply = app
        .send(post_empty("/v1/client/session/start", Some(&token)))
        .await;
    let problem = reply.problem(409, "invalid_state");
    assert!(problem["detail"].as_str().unwrap().contains("canceled"));
    app.send(post_empty("/v1/client/session/complete", Some(&token)))
        .await
        .problem(409, "invalid_state");
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn requests_over_the_timeout_are_408_and_completion_still_finishes(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = Arc::new(
        MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_millis(1_500)),
    );
    let app = TestApp::with(
        &connect_opts,
        Options {
            engines: vec![engine],
            engine_timeout: Duration::from_secs(5),
            processing_timeout: Duration::from_secs(10),
            http: HttpConfig::new(Duration::from_millis(300), "0.1.0"),
            ..Options::default()
        },
    )
    .await;
    let (_, token) = app.session().await;
    app.send(post_empty("/v1/client/session/start", Some(&token)))
        .await
        .ok(200);
    let reply = app
        .send(post_empty("/v1/client/session/complete", Some(&token)))
        .await;
    reply.problem(408, "request_timeout");
    // The completion runs on in the background (docs/architecture.md §5.6).
    let mut status = String::new();
    for _ in 0..100 {
        let reply = app.send(get("/v1/client/session", Some(&token))).await;
        status = reply.ok(200)["status"].as_str().unwrap().to_owned();
        if status == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status, "completed");
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn database_errors_are_500_without_internals(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    sqlx::query("ALTER TABLE policies RENAME TO policies_renamed")
        .execute(&app.db.admin)
        .await
        .unwrap();
    let reply = app.get("/v1/policies").await;
    let problem = reply.problem(500, "internal_error");
    let text = problem.to_string();
    assert!(
        !text.contains("42P01") && !text.contains("policies"),
        "{text}"
    );
    sqlx::query("ALTER TABLE policies_renamed RENAME TO policies")
        .execute(&app.db.admin)
        .await
        .unwrap();
    app.close().await;
}

#[tokio::test]
async fn an_unreachable_database_is_503() {
    let router = router_without_database(Options::default()).await;
    let key =
        truvia_domain::credentials::ApiKey::generate(truvia_domain::tenancy::Environment::Test)
            .unwrap();
    let reply = send(&router, get("/v1/engines", Some(key.expose_secret()))).await;
    let problem = reply.problem(503, "service_unavailable");
    assert!(!problem.to_string().contains("database"));
    // A malformed credential is rejected before any database access.
    send(&router, get("/v1/engines", Some("tvsk_test_nope")))
        .await
        .problem(401, "unauthenticated");
}

#[sqlx::test(migrations = "../../migrations")]
async fn client_request_ids_never_replace_the_server_id(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    for client_id in ["client-id-123", "has space", &"x".repeat(200), SECRET] {
        let reply = app
            .send(
                request(Method::GET, "/v1/nope", None)
                    .header("x-request-id", client_id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        reply.problem(404, "not_found");
        assert_ne!(reply.request_id(), client_id);
        assert!(!reply.raw_text().contains(client_id));
    }
    let first = app.get("/v1/engines").await;
    let second = app.get("/v1/engines").await;
    assert_ne!(first.request_id(), second.request_id());
    // 204 responses carry the headers too.
    let (created, _) = app.session().await;
    let id = created["id"].as_str().unwrap();
    let reply = app
        .send(post_empty(
            &format!("/v1/verification-sessions/{id}/redact"),
            Some(app.api_key()),
        ))
        .await;
    assert_eq!(reply.status, 204);
    assert!(reply.raw.is_empty());
    assert!(!reply.headers.contains_key(header::CONTENT_TYPE));
    let _ = post_json;
    app.close().await;
}
