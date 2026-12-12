//! `/v1/client/session` (docs/api/v1.md "Hosted-page (client) API").

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Method, header};
use common::{
    TestApp, assert_id, assert_timestamp, get, keys, liveness_spec, post_empty, request, shapes,
};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

/// The keys the client session must never carry.
const FORBIDDEN: [&str; 10] = [
    "decision",
    "outcome",
    "risk",
    "risk_score",
    "result",
    "signals",
    "reasons",
    "metadata",
    "external_ref",
    "policy",
];

#[track_caller]
fn assert_client_session(body: &Value) {
    assert_eq!(keys(body), shapes::client_session());
    assert_eq!(body["object"], "client_session");
    assert_timestamp(&body["expires_at"]);
    for check in body["checks"].as_array().unwrap() {
        assert_eq!(keys(check), shapes::client_check());
        assert_id(&check["id"], "chk_");
    }
    let text = body.to_string();
    for key in FORBIDDEN {
        assert!(!text.contains(&format!("\"{key}\"")), "{key} in {text}");
    }
}

/// The three accepted forms of "no input": no body, an empty body, and `{}` as JSON (what
/// the verify app sends).
fn no_input_requests(uri: &str, token: &str) -> Vec<axum::http::Request<Body>> {
    vec![
        post_empty(uri, Some(token)),
        request(Method::POST, uri, Some(token))
            .body(Body::empty())
            .unwrap(),
        request(Method::POST, uri, Some(token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
        request(Method::POST, uri, Some(token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(" \r\n"))
            .unwrap(),
    ]
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_client_session_hides_business_data(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let policy = app
        .create_policy(json!({"checks": [
            {"engine": "face_liveness"},
            {"engine": "bot_device", "required": false}
        ]}))
        .await;
    let created = app
        .create_session(&json!({
            "policy_id": policy["id"],
            "external_ref": "user_8812",
            "return_url": "https://app.example.com/after-verification",
            "metadata": {"plan": "PRIVATE-77"}
        }))
        .await;
    let token = created["client"]["token"].as_str().unwrap();
    let body = app
        .send(get("/v1/client/session", Some(token)))
        .await
        .ok(200)
        .clone();
    assert_client_session(&body);
    assert_eq!(body["status"], "created");
    assert_eq!(body["expires_at"], created["expires_at"]);
    assert_eq!(
        body["return_url"],
        "https://app.example.com/after-verification"
    );
    // The passive bot_device check is omitted.
    assert_eq!(
        body["checks"],
        json!([{
            "id": created["checks"][0]["id"],
            "key": "face_liveness",
            "engine": "face_liveness",
            "status": "pending",
            "availability": "unavailable"
        }])
    );
    assert!(!body.to_string().contains("user_8812") && !body.to_string().contains("PRIVATE-77"));

    // return_url is null, not absent, when unset.
    let (_, other) = app.session().await;
    let body = app
        .send(get("/v1/client/session", Some(&other)))
        .await
        .ok(200)
        .clone();
    assert_eq!(body["return_url"], Value::Null);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn start_and_complete_accept_every_form_of_no_body(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    for index in 0..4 {
        let (_, token) = app.session().await;
        let start = no_input_requests("/v1/client/session/start", &token).remove(index);
        let body = app.send(start).await.ok(200).clone();
        assert_client_session(&body);
        assert_eq!(body["status"], "in_progress");
        // Starting again is a no-op.
        let again = no_input_requests("/v1/client/session/start", &token).remove(index);
        assert_eq!(app.send(again).await.ok(200)["status"], "in_progress");

        let complete = no_input_requests("/v1/client/session/complete", &token).remove(index);
        let body = app.send(complete).await.ok(200).clone();
        assert_client_session(&body);
        assert_eq!(body["status"], "completed");
        assert_eq!(body["checks"][0]["status"], "errored");
        // Completing again returns the current state.
        let again = no_input_requests("/v1/client/session/complete", &token).remove(index);
        assert_eq!(app.send(again).await.ok(200)["status"], "completed");
        // The token keeps working on the terminal session until expires_at.
        let body = app
            .send(get("/v1/client/session", Some(&token)))
            .await
            .ok(200)
            .clone();
        assert_eq!(body["status"], "completed");
    }
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn other_bodies_are_rejected(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let (_, token) = app.session().await;
    let send = |content_type: Option<&'static str>, body: &'static str| {
        let mut builder = request(Method::POST, "/v1/client/session/start", Some(&token));
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        builder.body(Body::from(body)).unwrap()
    };
    app.send(send(Some("text/plain"), "hello"))
        .await
        .problem(415, "unsupported_media_type");
    app.send(send(None, "{}"))
        .await
        .problem(415, "unsupported_media_type");
    app.send(send(Some("application/json"), "{"))
        .await
        .problem(400, "invalid_request");
    let fields = app
        .send(send(Some("application/json"), r#"{"evidence": []}"#))
        .await
        .field_errors();
    assert_eq!(
        fields,
        [("evidence".to_owned(), "unknown_field".to_owned())]
    );
    let fields = app
        .send(send(Some("application/json"), "[]"))
        .await
        .field_errors();
    assert_eq!(fields, [(String::new(), "invalid_type".to_owned())]);
    // Nothing was started.
    let body = app
        .send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200)
        .clone();
    assert_eq!(body["status"], "created");
    let _ = liveness_spec;
    app.close().await;
}
