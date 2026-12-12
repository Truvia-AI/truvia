//! `GET /health/live` and `GET /health/ready` (docs/api/v1.md "Health").

// Helpers outside #[test] functions unwrap too (clippy.toml covers only the tests).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, header};
use common::fake_redis::FakeRedis;
use common::{Options, TestApp, get, keys, request, router_without_database, send, set};
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_engines::testing::StaticProbe;
use truvia_engines::{ProbeError, ProbeReport, ProviderProbe};
use truvia_store::RateLimiter;

fn probe(report: ProbeReport) -> Vec<Arc<dyn ProviderProbe>> {
    vec![Arc::new(StaticProbe::new("inference", report))]
}

#[tokio::test]
async fn live_reports_the_service_and_version_even_without_a_database() {
    let router = router_without_database(Options::default()).await;
    let reply = send(&router, get("/health/live", None)).await;
    assert_eq!(
        reply.ok(200),
        &json!({"status": "ok", "service": "core-api", "version": "0.1.0"})
    );
    // HEAD is answered like GET, without a body.
    let reply = send(
        &router,
        request(Method::HEAD, "/health/live", None)
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(reply.status, 200);
    assert!(reply.raw.is_empty());
}

#[tokio::test]
async fn ready_is_503_with_the_readiness_document_when_postgres_is_down() {
    let router = router_without_database(Options {
        probes: probe(ProbeReport::failed(ProbeError::Unreachable, None)),
        ..Options::default()
    })
    .await;
    let reply = send(&router, get("/health/ready", None)).await;
    assert_eq!(reply.status, 503);
    // Not a problem: the dashboard reads the readiness document on 503 too.
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        reply.body,
        json!({
            "status": "unavailable",
            "service": "core-api",
            "version": "0.1.0",
            "checks": {
                "postgres": {"status": "unavailable", "critical": true, "latency_ms": null, "error": "unreachable"},
                "redis": {"status": "unavailable", "critical": false, "latency_ms": null, "error": "not_configured"},
                "inference": {"status": "unavailable", "critical": false, "latency_ms": null, "error": "unreachable"}
            }
        })
    );
    // The checks are listed in the documented order.
    let text = reply.raw_text();
    let position = |name: &str| text.find(&format!("\"{name}\"")).unwrap();
    assert!(position("postgres") < position("redis") && position("redis") < position("inference"));
}

#[sqlx::test(migrations = "../../migrations")]
async fn ready_is_degraded_but_200_when_only_non_critical_checks_fail(
    _: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let app = TestApp::with(
        &connect_opts,
        Options {
            probes: probe(ProbeReport::failed(ProbeError::Unauthenticated, None)),
            ..Options::default()
        },
    )
    .await;
    let reply = app.send(get("/health/ready", None)).await;
    let body = reply.ok(200);
    assert_eq!(body["status"], "degraded");
    assert_eq!(keys(body), set(&["status", "service", "version", "checks"]));
    assert_eq!(
        keys(&body["checks"]),
        set(&["postgres", "redis", "inference"])
    );
    let postgres = &body["checks"]["postgres"];
    assert_eq!(keys(postgres), set(&["status", "critical", "latency_ms"]));
    assert_eq!(postgres["status"], "ok");
    assert_eq!(postgres["critical"], true);
    assert!(postgres["latency_ms"].is_u64());
    assert_eq!(
        body["checks"]["redis"],
        json!({"status": "unavailable", "critical": false, "latency_ms": null, "error": "not_configured"})
    );
    assert_eq!(
        body["checks"]["inference"],
        json!({"status": "unavailable", "critical": false, "latency_ms": null, "error": "unauthenticated"})
    );
    app.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn ready_is_ok_when_every_dependency_is_up(_: PgPoolOptions, connect_opts: PgConnectOptions) {
    let redis = FakeRedis::start().await;
    let limiter = RateLimiter::new(redis.url()).unwrap();
    let app = TestApp::with(
        &connect_opts,
        Options {
            rate_limiter: Some(limiter),
            probes: probe(ProbeReport::ok(3, Some(Duration::from_millis(4)))),
            ..Options::default()
        },
    )
    .await;
    let reply = app.send(get("/health/ready", None)).await;
    let body = reply.ok(200);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["checks"]["redis"]["status"], "ok");
    assert!(body["checks"]["redis"]["latency_ms"].is_u64());
    assert_eq!(
        body["checks"]["inference"],
        json!({"status": "ok", "critical": false, "latency_ms": 4, "detectors": 3})
    );
    app.close().await;
}

#[tokio::test]
async fn health_routes_reject_other_methods_with_405() {
    let router = router_without_database(Options::default()).await;
    for path in ["/health/live", "/health/ready"] {
        let reply = send(
            &router,
            request(Method::POST, path, None)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        reply.problem(405, "method_not_allowed");
        assert_eq!(reply.headers[header::ALLOW], "GET,HEAD");
    }
}
