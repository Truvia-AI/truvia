//! Helpers shared by the integration tests: golden fixtures, clients and canned responses.

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers. Not every test
// binary uses every helper.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use serde_json::{Value, json};
use truvia_domain::check::CheckOutcome;
use truvia_domain::engine::{AssuranceLevel, EngineKind};
use truvia_domain::evidence::EvidenceRef;
use truvia_domain::ids::{CheckId, RequestId};
use truvia_domain::policy::CheckOptions;
use truvia_domain::signal::Severity;
use truvia_engine_inference::{ClientOptions, InferenceClient, RemoteEngine};
use truvia_engines::{EngineAssessment, EngineRequest, EngineSignal, ImplementationRef};

/// The service token the mock servers expect (at least 32 bytes).
pub const TOKEN: &str = "wiremock-token-0123456789abcdef0123456789";

/// The golden fixtures directory.
pub const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../../contracts/inference/v1/examples"
);

/// The check id used by the golden fixtures.
pub const FIXTURE_CHECK_ID: &str = "chk_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c";

/// A fixture's raw text.
pub fn fixture_text(name: &str) -> String {
    let path = format!("{FIXTURES}/{name}");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

/// A fixture, parsed as JSON.
pub fn fixture(name: &str) -> Value {
    serde_json::from_str(&fixture_text(name)).unwrap()
}

/// A client for `uri` with short test timeouts.
pub fn client_with(uri: &str, options: ClientOptions) -> Arc<InferenceClient> {
    Arc::new(InferenceClient::with_options(uri, SecretString::from(TOKEN), options).unwrap())
}

/// Test options: short connect and detectors timeouts, the given availability TTL.
pub fn options(availability_ttl: Duration) -> ClientOptions {
    ClientOptions {
        connect_timeout: Duration::from_millis(500),
        analyze_timeout: None,
        detectors_timeout: Duration::from_millis(500),
        availability_ttl,
    }
}

/// A client for `uri` with test options.
pub fn client(uri: &str) -> Arc<InferenceClient> {
    client_with(uri, options(Duration::from_secs(30)))
}

/// The face-liveness engine of the golden fixtures.
pub fn face_engine(client: Arc<InferenceClient>) -> RemoteEngine {
    RemoteEngine::new(EngineKind::FaceLiveness, "face-liveness", client).unwrap()
}

/// The golden request's evidence reference.
pub fn fixture_evidence() -> EvidenceRef {
    serde_json::from_value(fixture("analyze-request.json")["inputs"][0].clone()).unwrap()
}

/// The engine request that corresponds to the golden analyze request.
pub fn fixture_request(request_id: RequestId) -> EngineRequest {
    EngineRequest::new(
        FIXTURE_CHECK_ID.parse::<CheckId>().unwrap(),
        vec![fixture_evidence()],
        CheckOptions::default_for(EngineKind::FaceLiveness),
        request_id,
    )
    .unwrap()
}

/// The assessment the golden response maps to.
pub fn fixture_assessment() -> EngineAssessment {
    EngineAssessment {
        outcome: CheckOutcome::Pass,
        risk_score: Some(0.08),
        confidence: Some(0.93),
        assurance: AssuranceLevel::Substantial,
        signals: vec![
            EngineSignal {
                code: "face.single_face_present".to_owned(),
                severity: Severity::Info,
                confidence: Some(0.99),
            },
            EngineSignal {
                code: "media.recompression_detected".to_owned(),
                severity: Severity::Low,
                confidence: None,
            },
        ],
        implementation: ImplementationRef::new("inference:face-liveness", "0.0.0-example"),
    }
}

/// A problem-details body.
pub fn problem(status: u16, code: &str) -> Value {
    json!({
        "type": format!("urn:truvia:problem:{code}"),
        "title": "Problem",
        "status": status,
        "code": code,
        "detail": "Something about the request.",
        "request_id": "req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6e"
    })
}

/// A local port nothing listens on (bound, then released).
pub fn unused_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}
