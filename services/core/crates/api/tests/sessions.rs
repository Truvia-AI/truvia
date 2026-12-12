//! `/v1/verification-sessions` (docs/api/v1.md "Verification sessions").

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Method, header};
use common::{
    TestApp, assert_id, assert_timestamp, keys, liveness_spec, post_empty, request, shapes,
};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::ids::{PolicyId, SessionId};

/// Asserts the documented session object of a new session.
#[track_caller]
fn assert_new_session(session: &Value) {
    assert_eq!(session["object"], "verification_session");
    assert_id(&session["id"], "ses_");
    assert_id(&session["project_id"], "prj_");
    assert_eq!(session["environment"], "test");
    assert_eq!(session["status"], "created");
    assert_eq!(keys(&session["policy"]), common::set(&["id", "version"]));
    assert_id(&session["policy"]["id"], "pol_");
    assert_eq!(session["decision"], Value::Null);
    assert_timestamp(&session["created_at"]);
    assert_timestamp(&session["expires_at"]);
    for field in [
        "started_at",
        "submitted_at",
        "completed_at",
        "canceled_at",
        "expired_at",
    ] {
        assert_eq!(session[field], Value::Null, "{field}");
    }
    for check in session["checks"].as_array().unwrap() {
        assert_eq!(keys(check), shapes::check());
        assert_id(&check["id"], "chk_");
        assert_eq!(check["status"], "pending");
        assert_eq!(check["error"], Value::Null);
        assert_eq!(check["result"], Value::Null);
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_returns_the_session_and_the_one_time_client_credential(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let policy = app.create_policy(liveness_spec()).await;
    let created = app
        .create_session(&json!({
            "policy_id": policy["id"],
            "external_ref": "user_8812",
            "return_url": "https://app.example.com/after-verification",
            "metadata": { "plan": "pro" }
        }))
        .await;
    assert_eq!(keys(&created), shapes::created_session());
    assert_new_session(&created);
    assert_eq!(created["policy"], json!({"id": policy["id"], "version": 1}));
    assert_eq!(created["external_ref"], "user_8812");
    assert_eq!(
        created["return_url"],
        "https://app.example.com/after-verification"
    );
    assert_eq!(created["metadata"], json!({"plan": "pro"}));
    assert_eq!(created["checks"][0]["key"], "face_liveness", "{created}");
    assert_eq!(created["checks"][0]["required"], true);
    assert_eq!(keys(&created["client"]), common::set(&["token", "url"]));
    let token = created["client"]["token"].as_str().unwrap();
    assert!(token.starts_with("tvcs_"));
    assert_eq!(
        created["client"]["url"],
        format!("http://localhost:3001/s/{token}")
    );

    // GET returns the same session without the client credential.
    let id = created["id"].as_str().unwrap();
    let fetched = app
        .get(&format!("/v1/verification-sessions/{id}"))
        .await
        .ok(200)
        .clone();
    assert_eq!(keys(&fetched), shapes::session());
    let mut expected = created.clone();
    expected.as_object_mut().unwrap().remove("client");
    assert_eq!(fetched, expected);
    assert!(!fetched.to_string().contains(token));

    // Optional fields: null when absent, metadata always an object.
    let minimal = app
        .create_session(&json!({"policy_id": policy["id"]}))
        .await;
    assert_eq!(minimal["external_ref"], Value::Null);
    assert_eq!(minimal["return_url"], Value::Null);
    assert_eq!(minimal["metadata"], json!({}));
    let explicit_nulls = app
        .create_session(&json!({"policy_id": policy["id"], "external_ref": null, "return_url": null, "metadata": null}))
        .await;
    assert_eq!(explicit_nulls["metadata"], json!({}));

    // A policy that does not exist, or a malformed id, is a field error.
    for policy_id in [
        json!(PolicyId::new().to_string()),
        json!("pol_nope"),
        json!(null),
    ] {
        let fields = app
            .post(
                "/v1/verification-sessions",
                &json!({"policy_id": policy_id}),
            )
            .await
            .field_errors();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].0, "policy_id");
    }
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn list_filters_by_external_ref_and_paginates(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let policy = app.create_policy(liveness_spec()).await;
    let mut ids = Vec::new();
    for external_ref in ["user_1", "user_2", "user_1"] {
        let created = app
            .create_session(&json!({"policy_id": policy["id"], "external_ref": external_ref}))
            .await;
        ids.push(created["id"].clone());
    }
    let page = app
        .get("/v1/verification-sessions?external_ref=user_1")
        .await
        .ok(200)
        .clone();
    assert_eq!(keys(&page), shapes::list());
    let data = page["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["id"], ids[2]);
    assert_eq!(data[1]["id"], ids[0]);
    for session in data {
        assert_eq!(keys(session), shapes::session());
        assert!(session.get("client").is_none());
    }

    let first = app
        .get("/v1/verification-sessions?limit=1")
        .await
        .ok(200)
        .clone();
    assert_eq!(first["has_more"], true);
    assert_eq!(first["data"][0]["id"], ids[2]);
    let cursor = first["next_cursor"].as_str().unwrap();
    assert_eq!(cursor, ids[2]);
    let second = app
        .get(&format!(
            "/v1/verification-sessions?limit=2&cursor={cursor}"
        ))
        .await
        .ok(200)
        .clone();
    assert_eq!(second["has_more"], false);
    assert_eq!(second["next_cursor"], Value::Null);
    let rest: Vec<&Value> = second["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|session| &session["id"])
        .collect();
    assert_eq!(rest, [&ids[1], &ids[0]]);

    let none = app
        .get("/v1/verification-sessions?external_ref=user_9")
        .await
        .ok(200)
        .clone();
    assert_eq!(none["data"], json!([]));
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn cancel_is_idempotent_and_redact_makes_the_session_disappear(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let (created, _) = app.session().await;
    let id = created["id"].as_str().unwrap();
    let key = Some(app.api_key());

    // No body, an empty JSON object, and an empty body with a JSON content type all work.
    let canceled = app
        .send(post_empty(
            &format!("/v1/verification-sessions/{id}/cancel"),
            key,
        ))
        .await
        .ok(200)
        .clone();
    assert_eq!(canceled["status"], "canceled");
    assert_timestamp(&canceled["canceled_at"]);
    let again = app
        .post(
            &format!("/v1/verification-sessions/{id}/cancel"),
            &json!({}),
        )
        .await
        .ok(200)
        .clone();
    assert_eq!(again["status"], "canceled");
    assert_eq!(again["canceled_at"], canceled["canceled_at"]);
    let reply = app
        .send(
            request(
                Method::POST,
                &format!("/v1/verification-sessions/{id}/cancel"),
                key,
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    reply.ok(200);
    // Unknown fields are rejected even on bodyless endpoints.
    let fields = app
        .post(
            &format!("/v1/verification-sessions/{id}/cancel"),
            &json!({"reason": "x"}),
        )
        .await
        .field_errors();
    assert_eq!(fields, [("reason".to_owned(), "unknown_field".to_owned())]);

    let reply = app
        .send(post_empty(
            &format!("/v1/verification-sessions/{id}/redact"),
            key,
        ))
        .await;
    assert_eq!(reply.status, 204);
    assert!(reply.raw.is_empty());
    for uri in [format!("/v1/verification-sessions/{id}")] {
        app.get(&uri).await.problem(404, "not_found");
    }
    app.send(post_empty(
        &format!("/v1/verification-sessions/{id}/redact"),
        key,
    ))
    .await
    .problem(404, "not_found");
    app.send(post_empty(
        &format!("/v1/verification-sessions/{id}/cancel"),
        key,
    ))
    .await
    .problem(404, "not_found");
    let list = app.get("/v1/verification-sessions").await.ok(200).clone();
    assert_eq!(list["data"], json!([]));
    let unknown = SessionId::new();
    app.get(&format!("/v1/verification-sessions/{unknown}"))
        .await
        .problem(404, "not_found");
    app.close().await;
}
