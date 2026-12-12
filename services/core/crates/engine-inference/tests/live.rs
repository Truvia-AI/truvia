//! Contract check against a running inference service. Ignored by default; run it with
//!
//! ```text
//! TRUVIA_INFERENCE_URL=http://127.0.0.1:8000 TRUVIA_INFERENCE_TOKEN=<token> \
//!   cargo test -p truvia-engine-inference --test live -- --ignored
//! ```
//!
//! It holds whatever detectors the service registers: the probe must succeed, every listed
//! detector must parse, and an unknown detector must be unavailable.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;

use secrecy::SecretString;
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::RequestId;
use truvia_engine_inference::{InferenceClient, RemoteEngine};
use truvia_engines::{
    Availability, EngineError, ProbeError, ProbeOutcome, ProviderProbe, VerificationEngine,
};

fn live_client(token: SecretString) -> Arc<InferenceClient> {
    let url = std::env::var("TRUVIA_INFERENCE_URL").expect("set TRUVIA_INFERENCE_URL");
    Arc::new(InferenceClient::new(&url, token).unwrap())
}

fn live_token() -> SecretString {
    SecretString::from(std::env::var("TRUVIA_INFERENCE_TOKEN").expect("set TRUVIA_INFERENCE_TOKEN"))
}

#[tokio::test]
#[ignore = "needs a running inference service (TRUVIA_INFERENCE_URL, TRUVIA_INFERENCE_TOKEN)"]
async fn the_live_service_honours_the_contract() {
    let client = live_client(live_token());

    let report = client.probe().await;
    let ProbeOutcome::Ok { detectors } = report.outcome else {
        panic!("probe failed: {report:?}");
    };
    assert!(report.latency.is_some());
    let list = client.detectors(RequestId::new()).await.unwrap();
    assert_eq!(list.detectors.len(), detectors);

    // A detector the service does not register: 404 detector_not_found.
    let missing = RemoteEngine::new(
        EngineKind::FaceLiveness,
        "truvia-live-check-missing",
        client.clone(),
    )
    .unwrap();
    assert_eq!(missing.availability().await, Availability::Unavailable);
    assert_eq!(
        missing
            .evaluate(support::fixture_request(RequestId::new()))
            .await,
        Err(EngineError::Unavailable)
    );

    // Every registered detector maps to its engine's availability.
    for detector in &list.detectors {
        let engine =
            RemoteEngine::new(detector.engine_kind, &detector.name, client.clone()).unwrap();
        let expected = if detector.status.as_str() == "available" {
            Availability::Available
        } else {
            Availability::Unavailable
        };
        assert_eq!(engine.availability().await, expected, "{}", detector.name);
    }
}

#[tokio::test]
#[ignore = "needs a running inference service (TRUVIA_INFERENCE_URL, TRUVIA_INFERENCE_TOKEN)"]
async fn the_live_service_rejects_a_wrong_token() {
    let wrong = SecretString::from("x".repeat(48));
    let report = live_client(wrong).probe().await;
    assert_eq!(
        report.outcome,
        ProbeOutcome::Failed(ProbeError::Unauthenticated)
    );
}
