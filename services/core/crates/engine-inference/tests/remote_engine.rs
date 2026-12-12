//! `RemoteEngine::evaluate` against a mock inference service: the request on the wire, the
//! response mapping, and every row of the contract's error table (docs/architecture.md §8).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use truvia_domain::check::{CheckErrorKind, CheckKey, CheckOutcome};
use truvia_domain::engine::{AssuranceLevel, EngineKind, ProviderId, RiskScore};
use truvia_domain::evidence::EvidenceRef;
use truvia_domain::ids::RequestId;
use truvia_domain::policy::CheckOptions;
use truvia_engine_inference::{ClientOptions, MAX_RESPONSE_BYTES, RemoteEngine};
use truvia_engines::{
    EngineAssessment, EngineError, EngineRequest, Orchestrator, PlannedCheck, RunOutcome,
    VerificationEngine,
};
use wiremock::matchers::{body_json, body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use support::{
    FIXTURE_CHECK_ID, TOKEN, client, client_with, face_engine, fixture, fixture_assessment,
    fixture_evidence, fixture_request, options, problem, unused_port,
};

const PROBLEM_JSON: &str = "application/problem+json";

fn problem_response(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_raw(
        serde_json::to_vec(&problem(status, code)).unwrap(),
        PROBLEM_JSON,
    )
}

fn response_with(mutate: impl FnOnce(&mut Value)) -> ResponseTemplate {
    let mut body = fixture("analyze-response.json");
    mutate(&mut body);
    ResponseTemplate::new(200).set_body_json(body)
}

/// Evaluates the golden request against a server that answers the analyze call with
/// `response`, and checks that exactly one call was made.
async fn evaluate_against(response: ResponseTemplate) -> Result<EngineAssessment, EngineError> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(response)
        .expect(1)
        .mount(&server)
        .await;
    face_engine(client(&server.uri()))
        .evaluate(fixture_request(RequestId::new()))
        .await
}

fn planned(engine: Arc<dyn VerificationEngine>) -> PlannedCheck {
    PlannedCheck {
        check_id: FIXTURE_CHECK_ID.parse().unwrap(),
        key: CheckKey::default_for(EngineKind::FaceLiveness),
        kind: EngineKind::FaceLiveness,
        engine: Some(engine),
        evidence: vec![fixture_evidence()],
        options: CheckOptions::default_for(EngineKind::FaceLiveness),
    }
}

#[tokio::test]
async fn evaluate_sends_the_golden_request_with_credentials_and_maps_the_response() {
    let server = MockServer::start().await;
    let request_id = RequestId::new();
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .and(header("x-request-id", request_id.to_string()))
        .and(header("content-type", "application/json"))
        .and(body_json(fixture("analyze-request.json")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("analyze-response.json")))
        .expect(1)
        .mount(&server)
        .await;
    let engine = face_engine(client(&server.uri()));
    let assessment = engine.evaluate(fixture_request(request_id)).await.unwrap();
    assert_eq!(assessment, fixture_assessment());
}

#[tokio::test]
async fn a_base_path_is_kept() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/inference/v1/analyze"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("analyze-response.json")))
        .expect(1)
        .mount(&server)
        .await;
    let engine = face_engine(client(&format!("{}/inference", server.uri())));
    let assessment = engine
        .evaluate(fixture_request(RequestId::new()))
        .await
        .unwrap();
    assert_eq!(assessment, fixture_assessment());
}

#[tokio::test]
async fn problems_follow_the_contract_error_table() {
    let cases = [
        (404, "detector_not_found", EngineError::Unavailable),
        (503, "detector_unavailable", EngineError::Unavailable),
        (422, "unsupported_options", EngineError::Unavailable),
        (422, "unsupported_input", EngineError::InvalidEvidence),
        (
            401,
            "unauthenticated",
            EngineError::Internal("unauthenticated"),
        ),
        (
            400,
            "invalid_request",
            EngineError::Internal("client_error"),
        ),
        (
            422,
            "validation_failed",
            EngineError::Internal("client_error"),
        ),
        (404, "not_found", EngineError::Internal("client_error")),
        (
            413,
            "payload_too_large",
            EngineError::Internal("client_error"),
        ),
        (
            415,
            "unsupported_media_type",
            EngineError::Internal("client_error"),
        ),
        (500, "internal_error", EngineError::Internal("server_error")),
        (
            503,
            "service_unavailable",
            EngineError::Internal("server_error"),
        ),
    ];
    for (status, code, expected) in cases {
        let result = evaluate_against(problem_response(status, code)).await;
        assert_eq!(result, Err(expected), "{status} {code}");
    }
}

#[tokio::test]
async fn failures_without_a_matching_problem_are_internal() {
    let not_found_mislabelled = ResponseTemplate::new(404).set_body_raw(
        serde_json::to_vec(&problem(503, "detector_not_found")).unwrap(),
        PROBLEM_JSON,
    );
    let cases = [
        (not_found_mislabelled, "client_error"),
        (
            ResponseTemplate::new(404).set_body_json(json!({ "detail": "Not Found" })),
            "client_error",
        ),
        (
            ResponseTemplate::new(503).set_body_string("<html>unavailable</html>"),
            "server_error",
        ),
        (
            ResponseTemplate::new(502).set_body_string("<html>bad gateway</html>"),
            "server_error",
        ),
        (ResponseTemplate::new(500), "server_error"),
        (
            ResponseTemplate::new(201).set_body_json(fixture("analyze-response.json")),
            "unexpected_status",
        ),
        (ResponseTemplate::new(204), "unexpected_status"),
    ];
    for (response, category) in cases {
        let result = evaluate_against(response).await;
        assert_eq!(result, Err(EngineError::Internal(category)), "{category}");
    }
}

#[tokio::test]
async fn malformed_success_bodies_are_internal() {
    let cases = [
        ("not json", ResponseTemplate::new(200).set_body_string("ok")),
        ("empty", ResponseTemplate::new(200)),
        ("array", ResponseTemplate::new(200).set_body_json(json!([]))),
        (
            "unknown outcome",
            response_with(|v| v["outcome"] = json!("maybe")),
        ),
        (
            "unknown assurance",
            response_with(|v| v["assurance"] = json!("ultra")),
        ),
        (
            "unknown severity",
            response_with(|v| v["signals"][0]["severity"] = json!("critical")),
        ),
        (
            "risk above 1",
            response_with(|v| v["risk_score"] = json!(1.5)),
        ),
        (
            "negative confidence",
            response_with(|v| v["confidence"] = json!(-0.2)),
        ),
        (
            "missing detector",
            response_with(|v| {
                v.as_object_mut().unwrap().remove("detector");
            }),
        ),
    ];
    for (name, response) in cases {
        let result = evaluate_against(response).await;
        assert_eq!(
            result,
            Err(EngineError::Internal("malformed_response")),
            "{name}"
        );
    }
}

#[tokio::test]
async fn unknown_response_fields_are_accepted() {
    let response = response_with(|v| {
        v["model_family"] = json!("v2");
        v["detector"]["build"] = json!("abc");
    });
    assert_eq!(evaluate_against(response).await, Ok(fixture_assessment()));
}

#[tokio::test]
async fn an_echo_of_another_check_or_detector_is_internal() {
    let other_check = response_with(|v| {
        v["correlation_id"] = json!("chk_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6f");
    });
    assert_eq!(
        evaluate_against(other_check).await,
        Err(EngineError::Internal("correlation_mismatch"))
    );
    let other_detector = response_with(|v| v["detector"]["name"] = json!("face-liveness-v2"));
    assert_eq!(
        evaluate_against(other_detector).await,
        Err(EngineError::Internal("detector_mismatch"))
    );
}

#[tokio::test]
async fn a_slow_response_times_out_under_the_safety_net() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("analyze-response.json"))
                .set_delay(Duration::from_secs(3)),
        )
        .mount(&server)
        .await;
    let client = client_with(
        &server.uri(),
        ClientOptions {
            analyze_timeout: Some(Duration::from_millis(150)),
            ..options(Duration::from_secs(30))
        },
    );
    let started = Instant::now();
    let result = face_engine(client)
        .evaluate(fixture_request(RequestId::new()))
        .await;
    assert_eq!(result, Err(EngineError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn connection_refused_is_unavailable() {
    let engine = face_engine(client(&format!("http://127.0.0.1:{}", unused_port())));
    let result = engine.evaluate(fixture_request(RequestId::new())).await;
    assert_eq!(result, Err(EngineError::Unavailable));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/elsewhere", server.uri()).as_str()),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/elsewhere"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("analyze-response.json")))
        .expect(0)
        .mount(&server)
        .await;
    let result = face_engine(client(&server.uri()))
        .evaluate(fixture_request(RequestId::new()))
        .await;
    assert_eq!(result, Err(EngineError::Internal("unexpected_status")));
}

#[tokio::test]
async fn oversized_bodies_are_internal() {
    let oversized = ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_RESPONSE_BYTES + 1]);
    assert_eq!(
        evaluate_against(oversized).await,
        Err(EngineError::Internal("response_too_large"))
    );
    // A large but acceptable body (whitespace around the golden response) still parses.
    let mut padded = vec![b' '; MAX_RESPONSE_BYTES - 4096];
    padded.extend_from_slice(support::fixture_text("analyze-response.json").as_bytes());
    let padded = ResponseTemplate::new(200).set_body_bytes(padded);
    assert_eq!(evaluate_against(padded).await, Ok(fixture_assessment()));
}

#[tokio::test]
async fn requests_the_contract_forbids_are_refused_without_a_call() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let engine = face_engine(client(&server.uri()));
    let check_id = FIXTURE_CHECK_ID.parse().unwrap();

    let no_evidence = EngineRequest::new(
        check_id,
        Vec::new(),
        CheckOptions::default_for(EngineKind::FaceLiveness),
        RequestId::new(),
    )
    .unwrap();
    assert_eq!(
        engine.evaluate(no_evidence).await,
        Err(EngineError::InvalidEvidence)
    );

    let voice_options = EngineRequest::new(
        check_id,
        vec![fixture_evidence()],
        CheckOptions::default_for(EngineKind::Voice),
        RequestId::new(),
    )
    .unwrap();
    assert_eq!(
        engine.evaluate(voice_options).await,
        Err(EngineError::Internal("options_kind_mismatch"))
    );
}

#[tokio::test]
async fn the_orchestrator_completes_a_check_with_the_reported_implementation() {
    let server = MockServer::start().await;
    let mut response = fixture("analyze-response.json");
    response["detector"]["version"] = json!("1.4.2+build.9");
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .and(body_json(fixture("analyze-request.json")))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(&server)
        .await;
    let engine: Arc<dyn VerificationEngine> = Arc::new(face_engine(client(&server.uri())));

    let runs = Orchestrator::new(Duration::from_secs(5))
        .run(vec![planned(engine)], RequestId::new())
        .await;

    assert_eq!(runs.len(), 1);
    let RunOutcome::Completed(result) = &runs[0].outcome else {
        panic!("not completed: {:?}", runs[0].outcome);
    };
    assert_eq!(result.outcome, CheckOutcome::Pass);
    assert_eq!(result.assurance, AssuranceLevel::Substantial);
    assert_eq!(result.risk_score, Some(RiskScore::new(0.08).unwrap()));
    assert_eq!(result.signals.len(), 2);
    assert_eq!(result.provider.id().as_str(), "inference:face-liveness");
    assert_eq!(result.provider.version(), "1.4.2+build.9");
    assert_eq!(result.completed_at, runs[0].completed_at);
}

#[tokio::test]
async fn the_orchestrator_maps_provider_failures_to_check_errors() {
    let uncatalogued = response_with(|v| v["signals"][0]["code"] = json!("face.made_up_signal"));
    let above_ceiling = response_with(|v| v["assurance"] = json!("high"));
    let cases = [
        (
            problem_response(404, "detector_not_found"),
            CheckErrorKind::EngineUnavailable,
        ),
        (
            problem_response(422, "unsupported_input"),
            CheckErrorKind::InvalidEvidence,
        ),
        (
            problem_response(401, "unauthenticated"),
            CheckErrorKind::EngineError,
        ),
        (uncatalogued, CheckErrorKind::EngineError),
        (above_ceiling, CheckErrorKind::EngineError),
    ];
    for (response, expected) in cases {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/analyze"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let engine: Arc<dyn VerificationEngine> = Arc::new(face_engine(client(&server.uri())));
        let runs = Orchestrator::new(Duration::from_secs(5))
            .run(vec![planned(engine)], RequestId::new())
            .await;
        assert_eq!(runs.len(), 1);
        assert_eq!(
            runs[0].outcome,
            RunOutcome::Errored {
                error: expected,
                provider: Some(ProviderId::parse("inference:face-liveness").unwrap()),
            },
            "{expected}"
        );
    }
}

#[tokio::test]
async fn the_orchestrator_deadline_applies_without_a_client_timeout() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("analyze-response.json"))
                .set_delay(Duration::from_secs(3)),
        )
        .mount(&server)
        .await;
    // The default options: no analyze timeout at all.
    let client = client_with(&server.uri(), ClientOptions::default());
    assert_eq!(client.options().analyze_timeout, None);
    let engine: Arc<dyn VerificationEngine> = Arc::new(face_engine(client));

    let started = Instant::now();
    let runs = Orchestrator::new(Duration::from_millis(200))
        .run(vec![planned(engine)], RequestId::new())
        .await;

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        runs[0].outcome,
        RunOutcome::Errored {
            error: CheckErrorKind::Timeout,
            provider: Some(ProviderId::parse("inference:face-liveness").unwrap()),
        }
    );
}

/// A document check whose binding names the face-liveness detector by mistake
/// (`TRUVIA_ENGINES=document=inference:face-liveness`), with image evidence the face detector
/// would accept.
fn misbound_document_engine(uri: &str) -> RemoteEngine {
    RemoteEngine::new(EngineKind::Document, "face-liveness", client(uri)).unwrap()
}

fn document_evidence() -> EvidenceRef {
    let mut input = fixture("analyze-request.json")["inputs"][0].clone();
    input["role"] = json!("document.front");
    serde_json::from_value(input).unwrap()
}

fn planned_document(engine: Arc<dyn VerificationEngine>) -> PlannedCheck {
    PlannedCheck {
        check_id: FIXTURE_CHECK_ID.parse().unwrap(),
        key: CheckKey::default_for(EngineKind::Document),
        kind: EngineKind::Document,
        engine: Some(engine),
        evidence: vec![document_evidence()],
        options: CheckOptions::default_for(EngineKind::Document),
    }
}

fn document_request() -> EngineRequest {
    EngineRequest::new(
        FIXTURE_CHECK_ID.parse().unwrap(),
        vec![document_evidence()],
        CheckOptions::default_for(EngineKind::Document),
        RequestId::new(),
    )
    .unwrap()
}

#[tokio::test]
async fn the_request_names_the_engine_kind_of_the_check() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .and(body_partial_json(
            json!({ "detector": "face-liveness", "engine_kind": "document" }),
        ))
        .respond_with(problem_response(404, "detector_not_found"))
        .expect(1)
        .mount(&server)
        .await;
    let result = misbound_document_engine(&server.uri())
        .evaluate(document_request())
        .await;
    assert_eq!(result, Err(EngineError::Unavailable));
}

#[tokio::test]
async fn a_detector_of_another_kind_records_no_result() {
    // The service refuses the kind with 404 detector_not_found: engine_unavailable, and no
    // result from the face detector is recorded for the document check.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .and(body_partial_json(json!({ "engine_kind": "document" })))
        .respond_with(problem_response(404, "detector_not_found"))
        .expect(1)
        .mount(&server)
        .await;
    let engine: Arc<dyn VerificationEngine> = Arc::new(misbound_document_engine(&server.uri()));

    let runs = Orchestrator::new(Duration::from_secs(5))
        .run(vec![planned_document(engine)], RequestId::new())
        .await;

    assert_eq!(runs.len(), 1);
    assert_eq!(
        runs[0].outcome,
        RunOutcome::Errored {
            error: CheckErrorKind::EngineUnavailable,
            provider: Some(ProviderId::parse("inference:face-liveness").unwrap()),
        }
    );
}

#[tokio::test]
async fn an_echo_of_another_engine_kind_is_internal() {
    // A service that ignores the requested kind and answers as the face detector: the
    // golden response echoes engine_kind face_liveness.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("analyze-response.json")))
        .expect(1)
        .mount(&server)
        .await;
    let result = misbound_document_engine(&server.uri())
        .evaluate(document_request())
        .await;
    assert_eq!(result, Err(EngineError::Internal("engine_kind_mismatch")));

    // The same for the face engine when the echo names another kind.
    let other_kind = response_with(|v| v["detector"]["engine_kind"] = json!("voice"));
    assert_eq!(
        evaluate_against(other_kind).await,
        Err(EngineError::Internal("engine_kind_mismatch"))
    );
}

#[tokio::test]
async fn the_orchestrator_errors_a_check_answered_by_another_kind() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/analyze"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("analyze-response.json")))
        .expect(1)
        .mount(&server)
        .await;
    let engine: Arc<dyn VerificationEngine> = Arc::new(misbound_document_engine(&server.uri()));

    let runs = Orchestrator::new(Duration::from_secs(5))
        .run(vec![planned_document(engine)], RequestId::new())
        .await;

    assert_eq!(
        runs[0].outcome,
        RunOutcome::Errored {
            error: CheckErrorKind::EngineError,
            provider: Some(ProviderId::parse("inference:face-liveness").unwrap()),
        }
    );
}
