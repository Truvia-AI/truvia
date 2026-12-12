//! `/v1/policies` (docs/api/v1.md "Policies").

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{TestApp, assert_id, assert_timestamp, keys, liveness_spec, shapes, wrap_spec};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::ids::PolicyId;

/// Asserts the documented policy object, fully expanded.
#[track_caller]
fn assert_policy(policy: &Value) {
    assert_eq!(keys(policy), shapes::policy());
    assert_eq!(policy["object"], "policy");
    assert_id(&policy["id"], "pol_");
    assert_id(&policy["project_id"], "prj_");
    assert!(policy["version"].is_u64());
    assert_timestamp(&policy["created_at"]);
    assert_timestamp(&policy["updated_at"]);
    let spec = &policy["spec"];
    assert_eq!(keys(spec), shapes::spec());
    assert_eq!(keys(&spec["decision"]), shapes::spec_decision());
    assert_eq!(keys(&spec["session"]), shapes::spec_session());
    for check in spec["checks"].as_array().unwrap() {
        assert_eq!(keys(check), shapes::spec_check());
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_documented_example_creates_an_expanded_policy(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::new(&connect_opts).await;
    let reply = app
        .post(
            "/v1/policies",
            &json!({"name": "Signup: liveness", "spec": {"checks": [{"engine": "face_liveness"}]}}),
        )
        .await;
    let policy = reply.ok(201).clone();
    assert_policy(&policy);
    assert_eq!(policy["project_id"], app.project.project_id.to_string());
    assert_eq!(policy["name"], "Signup: liveness");
    assert_eq!(policy["version"], 1);
    assert_eq!(
        policy["spec"],
        json!({
            "checks": [
                { "key": "face_liveness", "engine": "face_liveness", "required": true, "options": {} }
            ],
            "decision": {
                "review_threshold": 0.5,
                "reject_threshold": null,
                "on_check_failed": "reject",
                "on_check_inconclusive": "review",
                "on_engine_unavailable": "unable_to_verify",
                "min_assurance": "low"
            },
            "session": { "ttl_seconds": 1800, "data_retention_days": 30 }
        })
    );
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn get_list_and_versions(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let first = app.create_policy(liveness_spec()).await;
    let id = first["id"].as_str().unwrap();

    let fetched = app.get(&format!("/v1/policies/{id}")).await.ok(200).clone();
    assert_eq!(fetched, first);

    // Publish version 2 with other settings.
    let reply = app
        .post(
            &format!("/v1/policies/{id}/versions"),
            &json!({"spec": {
                "checks": [{"engine": "face_liveness"}, {"engine": "bot_device", "key": "device", "required": false}],
                "decision": {"review_threshold": 0.4, "reject_threshold": 0.9},
                "session": {"ttl_seconds": 600}
            }}),
        )
        .await;
    let second = reply.ok(201).clone();
    assert_policy(&second);
    assert_eq!(second["id"], first["id"]);
    assert_eq!(second["version"], 2);
    assert_eq!(second["spec"]["checks"][1]["key"], "device");
    assert_eq!(second["spec"]["checks"][1]["required"], false);
    assert_eq!(second["spec"]["decision"]["reject_threshold"], 0.9);
    assert_eq!(second["spec"]["session"]["ttl_seconds"], 600);

    // The current version is 2; version 1 is unchanged.
    let current = app.get(&format!("/v1/policies/{id}")).await.ok(200).clone();
    assert_eq!(current["version"], 2);
    let v1 = app
        .get(&format!("/v1/policies/{id}/versions/1"))
        .await
        .ok(200)
        .clone();
    assert_policy(&v1);
    assert_eq!(v1["version"], 1);
    assert_eq!(v1["spec"], first["spec"]);
    let v2 = app
        .get(&format!("/v1/policies/{id}/versions/2"))
        .await
        .ok(200)
        .clone();
    assert_eq!(v2["spec"], second["spec"]);
    app.get(&format!("/v1/policies/{id}/versions/3"))
        .await
        .problem(404, "not_found");

    // Publishing validates before looking the policy up.
    let fields = app
        .post(
            &format!("/v1/policies/{id}/versions"),
            &json!({"spec": {"checks": []}}),
        )
        .await
        .field_errors();
    assert_eq!(fields, [("spec.checks".to_owned(), "too_few".to_owned())]);
    let unknown = PolicyId::new();
    app.post(&format!("/v1/policies/{unknown}/versions"), &wrap_spec())
        .await
        .problem(404, "not_found");
    app.get(&format!("/v1/policies/{unknown}"))
        .await
        .problem(404, "not_found");
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn lists_are_paginated_newest_first(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(app.create_policy(liveness_spec()).await["id"].clone());
    }
    ids.reverse();

    let page = app.get("/v1/policies?limit=2").await.ok(200).clone();
    assert_eq!(keys(&page), shapes::list());
    assert_eq!(page["object"], "list");
    assert_eq!(page["has_more"], true);
    let data = page["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    data.iter().for_each(assert_policy);
    assert_eq!(data[0]["id"], ids[0]);
    assert_eq!(data[1]["id"], ids[1]);
    assert_eq!(page["next_cursor"], ids[1]);

    let cursor = page["next_cursor"].as_str().unwrap();
    let rest = app
        .get(&format!("/v1/policies?limit=2&cursor={cursor}"))
        .await
        .ok(200)
        .clone();
    assert_eq!(rest["has_more"], false);
    assert_eq!(rest["next_cursor"], Value::Null);
    assert_eq!(rest["data"].as_array().unwrap().len(), 1);
    assert_eq!(rest["data"][0]["id"], ids[2]);

    // The default page holds all three.
    let all = app.get("/v1/policies").await.ok(200).clone();
    assert_eq!(all["data"].as_array().unwrap().len(), 3);
    assert_eq!(all["has_more"], false);
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn engines_lists_every_kind(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let app = TestApp::new(&connect_opts).await;
    let body = app.get("/v1/engines").await.ok(200).clone();
    assert_eq!(
        body,
        json!({
            "object": "list",
            "data": [
                { "object": "engine", "kind": "face_liveness", "availability": "unavailable", "provider": null, "max_assurance": "substantial" },
                { "object": "engine", "kind": "document",      "availability": "unavailable", "provider": null, "max_assurance": "substantial" },
                { "object": "engine", "kind": "voice",         "availability": "unavailable", "provider": null, "max_assurance": "substantial" },
                { "object": "engine", "kind": "media",         "availability": "unavailable", "provider": null, "max_assurance": "none" },
                { "object": "engine", "kind": "bot_device",    "availability": "unavailable", "provider": null, "max_assurance": "none" },
                { "object": "engine", "kind": "challenge",     "availability": "unavailable", "provider": null, "max_assurance": "low" }
            ],
            "has_more": false,
            "next_cursor": null
        })
    );
    for engine in body["data"].as_array().unwrap() {
        assert_eq!(keys(engine), shapes::engine());
    }
    app.close().await;
}
