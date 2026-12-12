//! Request logging (docs/architecture.md §10, §11): one `http_request` span per request with
//! the request id, the method, the route TEMPLATE, the status, the latency and the
//! principal's ids, and nothing else: no credentials, headers, bodies, query strings or raw
//! paths.
//!
//! Log capture lives in its own test binary with a single test: tracing caches callsite
//! interest per process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, header};
use common::{TestApp, get, post_empty, request};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

const EXTERNAL_REF: &str = "subject-PII-7781";
const RETURN_URL_MARKER: &str = "PII-RETURN-5531";
const METADATA_VALUE: &str = "PII-META-9921";
const BODY_MARKER: &str = "BODY-MARKER-3317";
const CLIENT_REQUEST_ID: &str = "client-trace-42";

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

/// The `http_request` span of every request event.
fn request_spans(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| {
            matches!(
                event["message"].as_str(),
                Some("request completed" | "request failed")
            )
        })
        .map(|event| event["span"].clone())
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn requests_are_logged_with_ids_and_route_templates_only(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let app = TestApp::new(&connect_opts).await;
    let policy = app.create_policy(common::liveness_spec()).await;
    let created = app
        .create_session(&json!({
            "policy_id": policy["id"],
            "external_ref": EXTERNAL_REF,
            "return_url": format!("http://localhost:3000/{RETURN_URL_MARKER}?next=x"),
            "metadata": {"plan": METADATA_VALUE}
        }))
        .await;
    let session_id = created["id"].as_str().unwrap().to_owned();
    let token = created["client"]["token"].as_str().unwrap().to_owned();
    app.get(&format!("/v1/verification-sessions/{session_id}"))
        .await
        .ok(200);
    app.get(&format!(
        "/v1/verification-sessions?external_ref={EXTERNAL_REF}&limit=5"
    ))
    .await
    .ok(200);
    app.send(
        request(Method::POST, "/v1/policies", Some(app.api_key()))
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-request-id", CLIENT_REQUEST_ID)
            .body(Body::from(
                json!({"name": BODY_MARKER, "spec": 5}).to_string(),
            ))
            .unwrap(),
    )
    .await
    .problem(422, "validation_failed");
    app.send(post_empty("/v1/client/session/start", Some(&token)))
        .await
        .ok(200);
    app.send(get("/v1/client/session", Some("tvcs_not-a-real-token")))
        .await
        .problem(401, "unauthenticated");
    app.send(get(
        &format!("/v1/unknown/{BODY_MARKER}?q={BODY_MARKER}"),
        None,
    ))
    .await
    .problem(404, "not_found");

    // Container health probes run every few seconds: logged at debug, not info.
    app.send(get("/health/live", None)).await.ok(200);
    app.send(get("/health/ready", None)).await.ok(200);

    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let spans = request_spans(&text);
    assert_eq!(spans.len(), 10, "{text}");
    let levels: Vec<(String, String)> = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|event| event["message"] == "request completed")
        .map(|event| {
            (
                event["span"]["route"].as_str().unwrap().to_owned(),
                event["level"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for (route, level) in &levels {
        let expected = if route.starts_with("/health/") {
            "DEBUG"
        } else {
            "INFO"
        };
        assert_eq!(level, expected, "{route}");
    }
    assert_eq!(
        levels
            .iter()
            .filter(|(route, _)| route.starts_with("/health/"))
            .count(),
        2
    );
    for span in &spans {
        assert_eq!(span["name"], "http_request");
        let request_id = span["request_id"].as_str().unwrap();
        assert!(request_id.starts_with("req_") && request_id.len() == 36);
        assert!(span["method"].is_string());
        assert!(span["status"].is_u64());
        assert!(span["latency_ms"].is_u64());
        let route = span["route"].as_str().unwrap();
        assert!(
            route == "<unmatched>" || route.starts_with("/v1/") || route.starts_with("/health"),
            "{route}"
        );
        assert!(!route.contains("ses_") && !route.contains('?'), "{route}");
    }
    let by_route = |route: &str, method: &str| -> Vec<&Value> {
        spans
            .iter()
            .filter(|span| span["route"] == route && span["method"] == method)
            .collect()
    };

    // Business requests carry the key's ids.
    let get_session = by_route("/v1/verification-sessions/{session_id}", "GET");
    assert_eq!(get_session.len(), 1);
    let span = get_session[0];
    assert_eq!(span["status"], 200);
    assert_eq!(span["tenant_id"], app.project.tenant_id.to_string());
    assert_eq!(span["project_id"], app.project.project_id.to_string());
    assert_eq!(span["api_key_id"], app.key.id().to_string());
    assert_eq!(span["environment"], "test");
    assert!(span.get("session_id").is_none());

    // The validation failure keeps its code and the client's id, in its own field.
    let failed = by_route("/v1/policies", "POST")
        .into_iter()
        .find(|span| span["status"] == 422)
        .unwrap();
    assert_eq!(failed["error_code"], "validation_failed");
    assert_eq!(failed["client_request_id"], CLIENT_REQUEST_ID);
    assert_ne!(failed["request_id"], CLIENT_REQUEST_ID);

    // Hosted-page requests carry the session id.
    let start = by_route("/v1/client/session/start", "POST");
    assert_eq!(start[0]["session_id"], session_id);
    assert!(start[0].get("api_key_id").is_none());
    let rejected = by_route("/v1/client/session", "GET");
    assert_eq!(rejected[0]["status"], 401);
    assert_eq!(rejected[0]["error_code"], "unauthenticated");
    assert!(rejected[0].get("tenant_id").is_none());

    // Unknown routes log no path.
    let unmatched = by_route("<unmatched>", "GET");
    assert_eq!(unmatched[0]["status"], 404);

    // Nothing secret or personal anywhere in the log.
    for secret in [
        app.api_key(),
        token.as_str(),
        "tvcs_not-a-real-token",
        created["client"]["url"].as_str().unwrap(),
        EXTERNAL_REF,
        RETURN_URL_MARKER,
        METADATA_VALUE,
        BODY_MARKER,
        "limit=5",
        "Bearer",
    ] {
        assert!(!text.contains(secret), "the log contains {secret}:\n{text}");
    }
    app.close().await;
}
