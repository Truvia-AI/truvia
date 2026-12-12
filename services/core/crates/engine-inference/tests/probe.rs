//! The inference readiness probe: an authenticated, uncached `GET /v1/detectors` under a 1.5 s
//! deadline (docs/api/v1.md, `GET /health/ready`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::json;
use truvia_domain::ids::RequestId;
use truvia_engine_inference::{ClientOptions, InferenceClient, MAX_RESPONSE_BYTES};
use truvia_engines::{ProbeError, ProbeOutcome, ProbeReport, ProviderProbe};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use support::{TOKEN, client, client_with, face_engine, fixture, options, unused_port};

/// Probes a client of a server that answers `GET /v1/detectors` with `response`.
async fn probe_with(response: ResponseTemplate) -> ProbeReport {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(response)
        .expect(1)
        .mount(&server)
        .await;
    let probe: Arc<dyn ProviderProbe> = client(&server.uri());
    probe.probe().await
}

#[test]
fn the_probe_is_named_inference_and_has_a_one_and_a_half_second_deadline() {
    let client = client("http://127.0.0.1:9");
    assert_eq!(client.name(), "inference");
    assert_eq!(InferenceClient::PROBE_NAME, "inference");
    // The probe shares the detectors timeout with availability refreshes, which must stay
    // below the Core's 2 s availability deadline (tests/availability.rs).
    assert_eq!(
        ClientOptions::default().detectors_timeout,
        Duration::from_millis(1_500)
    );
}

#[tokio::test]
async fn a_healthy_service_reports_its_detector_count_and_latency() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("detector-list.json"))
                .set_delay(Duration::from_millis(50)),
        )
        .expect(2)
        .mount(&server)
        .await;
    let probe: Arc<dyn ProviderProbe> = client(&server.uri());

    // Uncached: every probe asks the service.
    for _ in 0..2 {
        let report = probe.probe().await;
        assert_eq!(report.outcome, ProbeOutcome::Ok { detectors: 1 });
        assert!(report.is_ok());
        let latency = report.latency.unwrap();
        assert!(latency >= Duration::from_millis(50), "{latency:?}");
    }
    for request in server.received_requests().await.unwrap() {
        let request_id = request.headers.get("x-request-id").unwrap();
        assert!(request_id.to_str().unwrap().parse::<RequestId>().is_ok());
    }
}

#[tokio::test]
async fn a_service_without_detectors_is_still_ok() {
    let report =
        probe_with(ResponseTemplate::new(200).set_body_json(fixture("detector-list-empty.json")))
            .await;
    assert_eq!(report.outcome, ProbeOutcome::Ok { detectors: 0 });
    assert!(report.latency.is_some());
}

#[tokio::test]
async fn a_rejected_token_is_unauthenticated() {
    let report = probe_with(
        ResponseTemplate::new(401)
            .insert_header("www-authenticate", "Bearer")
            .set_body_json(support::problem(401, "unauthenticated")),
    )
    .await;
    assert_eq!(
        report.outcome,
        ProbeOutcome::Failed(ProbeError::Unauthenticated)
    );
    assert!(report.latency.is_some());
}

#[tokio::test]
async fn a_slow_service_times_out() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("detector-list.json"))
                .set_delay(Duration::from_secs(3)),
        )
        .mount(&server)
        .await;
    let client = client_with(
        &server.uri(),
        ClientOptions {
            detectors_timeout: Duration::from_millis(200),
            ..options(Duration::from_secs(30))
        },
    );
    let started = std::time::Instant::now();
    let report = client.probe().await;
    assert_eq!(report.outcome, ProbeOutcome::Failed(ProbeError::Timeout));
    assert_eq!(report.latency, None);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let client = client(&format!("http://127.0.0.1:{}", unused_port()));
    let report = client.probe().await;
    assert_eq!(
        report.outcome,
        ProbeOutcome::Failed(ProbeError::Unreachable)
    );
    assert_eq!(report.latency, None);
}

#[tokio::test]
async fn anything_else_is_a_bad_response() {
    let mut unknown_status = fixture("detector-list.json");
    unknown_status["detectors"][0]["status"] = json!("warming_up");
    let cases = [
        ("500", ResponseTemplate::new(500)),
        (
            "503 problem",
            ResponseTemplate::new(503).set_body_json(support::problem(503, "service_unavailable")),
        ),
        ("403", ResponseTemplate::new(403)),
        ("204", ResponseTemplate::new(204)),
        (
            "redirect",
            ResponseTemplate::new(302).insert_header("location", "http://127.0.0.1:9/"),
        ),
        ("not json", ResponseTemplate::new(200).set_body_string("ok")),
        (
            "wrong shape",
            ResponseTemplate::new(200).set_body_json(json!({ "items": [] })),
        ),
        (
            "unknown status",
            ResponseTemplate::new(200).set_body_json(unknown_status),
        ),
        (
            "oversized",
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_RESPONSE_BYTES + 1]),
        ),
    ];
    for (name, response) in cases {
        let report = probe_with(response).await;
        assert_eq!(
            report.outcome,
            ProbeOutcome::Failed(ProbeError::BadResponse),
            "{name}"
        );
        assert!(report.latency.is_some(), "{name}");
    }
}

#[tokio::test]
async fn the_probe_does_not_feed_the_availability_cache() {
    use truvia_engines::{Availability, VerificationEngine};

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("detector-list.json")))
        .expect(3)
        .mount(&server)
        .await;
    let client = client(&server.uri());
    let engine = face_engine(client.clone());
    assert!(client.probe().await.is_ok());
    // The first availability check still fetches; the second uses the cache.
    assert_eq!(engine.availability().await, Availability::Available);
    assert_eq!(engine.availability().await, Availability::Available);
    assert!(client.probe().await.is_ok());
}

#[test]
fn debug_output_never_contains_the_token() {
    let client = client("http://127.0.0.1:9");
    let engine = face_engine(client.clone());
    for debug in [
        format!("{client:?}"),
        format!("{client:#?}"),
        format!("{engine:?}"),
        format!("{:?}", client.options()),
    ] {
        assert!(!debug.contains(TOKEN), "{debug}");
        assert!(!debug.contains("wiremock-token"), "{debug}");
    }
    assert!(format!("{client:?}").contains("REDACTED"));

    // Rejected tokens are not echoed either.
    let short = InferenceClient::new(
        "http://127.0.0.1:9",
        SecretString::from("wiremock-token-short"),
    )
    .unwrap_err();
    assert!(!format!("{short} {short:?}").contains("wiremock-token"));
}
