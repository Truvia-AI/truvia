//! The whole integration flow over HTTP (docs/api/v1.md, docs/architecture.md "Integration
//! flow"): create a policy and a session with the API key, start and complete it with the
//! client token, then read the decision with the API key. Shapes are checked against the
//! documented examples.

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::{Options, TestApp, assert_id, assert_timestamp, get, keys, post_empty, set, shapes};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::check::CheckOutcome;
use truvia_domain::engine::{AssuranceLevel, EngineKind};
use truvia_domain::signal::Severity;
use truvia_engines::testing::MockEngine;
use truvia_engines::{EngineAssessment, EngineSignal, ImplementationRef};

/// Runs the hosted-page part and returns the business view of the completed session.
async fn complete(app: &TestApp, created: &Value) -> Value {
    let token = created["client"]["token"].as_str().unwrap();
    let started = app
        .send(post_empty("/v1/client/session/start", Some(token)))
        .await
        .ok(200)
        .clone();
    assert_eq!(started["status"], "in_progress");
    let completed = app
        .send(post_empty("/v1/client/session/complete", Some(token)))
        .await
        .ok(200)
        .clone();
    assert_eq!(completed["status"], "completed");
    assert_eq!(keys(&completed), shapes::client_session());
    let id = created["id"].as_str().unwrap();
    app.get(&format!("/v1/verification-sessions/{id}"))
        .await
        .ok(200)
        .clone()
}

#[track_caller]
fn assert_completed_session(session: &Value, created: &Value) {
    assert_eq!(keys(session), shapes::session());
    assert_eq!(session["status"], "completed");
    for field in [
        "created_at",
        "expires_at",
        "started_at",
        "submitted_at",
        "completed_at",
    ] {
        assert_timestamp(&session[field]);
    }
    assert_eq!(session["canceled_at"], Value::Null);
    assert_eq!(session["expired_at"], Value::Null);
    assert_eq!(session["created_at"], created["created_at"]);
    let decision = &session["decision"];
    assert_eq!(keys(decision), shapes::decision());
    assert_id(&decision["id"], "dec_");
    assert_eq!(decision["policy"], created["policy"]);
    assert_eq!(decision["evaluator_version"], "1");
    assert_eq!(decision["decided_by"], "system");
    assert_timestamp(&decision["decided_at"]);
    for reason in decision["reasons"].as_array().unwrap() {
        assert_eq!(keys(reason), shapes::reason());
    }
    for check in session["checks"].as_array().unwrap() {
        assert_eq!(keys(check), shapes::check());
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn no_engine_bound_gives_unable_to_verify(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let (created, _) = app.session().await;
    let session = complete(&app, &created).await;
    assert_completed_session(&session, &created);
    let check_id = created["checks"][0]["id"].clone();
    assert_eq!(
        session["checks"],
        json!([{
            "id": check_id,
            "key": "face_liveness",
            "engine": "face_liveness",
            "required": true,
            "status": "errored",
            "error": { "code": "engine_unavailable", "provider": null },
            "result": null
        }])
    );
    let decision = &session["decision"];
    assert_eq!(decision["outcome"], "unable_to_verify");
    assert_eq!(decision["risk"], Value::Null);
    assert_eq!(decision["assurance"], "none");
    assert_eq!(
        decision["reasons"],
        json!([{ "code": "engine_unavailable", "check_id": check_id, "key": "face_liveness", "engine": "face_liveness" }])
    );
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_passing_engine_gives_verified(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let engine = Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_assessment(
        EngineAssessment {
            outcome: CheckOutcome::Pass,
            risk_score: Some(0.08),
            confidence: Some(0.93),
            assurance: AssuranceLevel::Substantial,
            signals: vec![EngineSignal {
                code: "face.single_face_present".into(),
                severity: Severity::Info,
                confidence: Some(0.99),
            }],
            implementation: ImplementationRef::new("mock:face_liveness", "0.0.0-example"),
        },
    ));
    let app = TestApp::with(
        &connect_opts,
        Options {
            engines: vec![engine.clone()],
            ..Options::default()
        },
    )
    .await;

    // The bound engine shows up in the catalog.
    let engines = app.get("/v1/engines").await.ok(200).clone();
    assert_eq!(
        engines["data"][0],
        json!({"object": "engine", "kind": "face_liveness", "availability": "available", "provider": {"id": "mock:face_liveness"}, "max_assurance": "substantial"})
    );

    let policy = app.create_policy(common::liveness_spec()).await;
    let created = app
        .create_session(&json!({
            "policy_id": policy["id"],
            "external_ref": "user_8812",
            "return_url": "https://app.example.com/after-verification",
            "metadata": { "plan": "pro" }
        }))
        .await;
    let token = created["client"]["token"].as_str().unwrap().to_owned();
    let client = app
        .send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200)
        .clone();
    assert_eq!(client["checks"][0]["availability"], "available");

    let session = complete(&app, &created).await;
    assert_completed_session(&session, &created);
    assert_eq!(engine.request_count(), 1);
    assert_eq!(session["external_ref"], "user_8812");
    assert_eq!(session["metadata"], json!({"plan": "pro"}));

    let check = &session["checks"][0];
    assert_eq!(check["status"], "completed");
    assert_eq!(check["error"], Value::Null);
    let result = &check["result"];
    assert_eq!(keys(result), shapes::result());
    assert_eq!(result["outcome"], "pass");
    assert_eq!(result["risk_score"], 0.08);
    assert_eq!(result["confidence"], 0.93);
    assert_eq!(result["assurance"], "substantial");
    assert_eq!(
        result["signals"],
        json!([{ "code": "face.single_face_present", "severity": "info", "confidence": 0.99 }])
    );
    assert_eq!(keys(&result["signals"][0]), shapes::signal());
    assert_eq!(
        result["provider"],
        json!({ "id": "mock:face_liveness", "version": "0.0.0-example" })
    );
    assert_timestamp(&result["completed_at"]);

    let decision = &session["decision"];
    assert_eq!(decision["outcome"], "verified");
    assert_eq!(decision["risk"], json!({"score": 0.08, "level": "low"}));
    assert_eq!(keys(&decision["risk"]), set(&["score", "level"]));
    assert_eq!(decision["assurance"], "substantial");
    assert_eq!(decision["reasons"][0]["code"], "required_checks_passed");

    // The hosted page learns only that the session is completed.
    let client = app
        .send(get("/v1/client/session", Some(&token)))
        .await
        .ok(200)
        .clone();
    assert_eq!(client["status"], "completed");
    assert_eq!(client["checks"][0]["status"], "completed");
    let text = client.to_string();
    for leaked in [
        "verified",
        "0.08",
        "face.single_face_present",
        "user_8812",
        "pro\"",
    ] {
        assert!(!text.contains(leaked), "{leaked} in {text}");
    }

    // Listing shows the same decision.
    let list = app
        .get("/v1/verification-sessions?external_ref=user_8812")
        .await
        .ok(200)
        .clone();
    assert_eq!(list["data"][0], session);
    app.close().await;
}
