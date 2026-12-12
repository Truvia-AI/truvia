//! The orchestrator writes one log event per planned check, holding only the check id, kind,
//! provider id, status, error (with a static cause) and duration (docs/architecture.md §10).
//!
//! Log capture lives in its own test binary: tracing caches callsite interest per process, so
//! sharing a binary with other tests can hide events (see the Rust implementation notes).

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use truvia_domain::check::{CheckKey, CheckOutcome};
use truvia_domain::engine::{AssuranceLevel, EngineKind, ProviderId};
use truvia_domain::evidence::{EvidenceKind, EvidenceRef, EvidenceUri, Sha256Digest};
use truvia_domain::ids::{EvidenceId, RequestId};
use truvia_domain::policy::CheckOptions;
use truvia_domain::signal::Severity;
use truvia_engines::{
    EngineAssessment, EngineDescriptor, EngineError, EngineRequest, EngineSignal,
    ImplementationRef, Orchestrator, PlannedCheck, VerificationEngine, async_trait,
    evidence_formats,
};

const SECRET_VERSION: &str = "build-7f3a9c";
const SIGNAL: &str = "face.presentation_attack_suspected";

/// Answers with a fixed result.
struct FixedEngine {
    descriptor: EngineDescriptor,
    result: Result<EngineAssessment, EngineError>,
}

#[async_trait]
impl VerificationEngine for FixedEngine {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    async fn evaluate(&self, _: EngineRequest) -> Result<EngineAssessment, EngineError> {
        self.result.clone()
    }
}

fn engine(
    kind: EngineKind,
    provider: &str,
    requires_evidence: bool,
    result: Result<EngineAssessment, EngineError>,
) -> Arc<dyn VerificationEngine> {
    Arc::new(FixedEngine {
        descriptor: EngineDescriptor {
            kind,
            provider_id: ProviderId::parse(provider).unwrap(),
            requires_evidence,
            accepted_evidence: evidence_formats(kind).to_vec(),
        },
        result,
    })
}

fn assessment(signal_code: &str) -> EngineAssessment {
    EngineAssessment {
        outcome: CheckOutcome::Fail,
        risk_score: Some(0.123_456_789),
        confidence: Some(0.987_654_321),
        assurance: AssuranceLevel::None,
        signals: vec![EngineSignal {
            code: signal_code.to_owned(),
            severity: Severity::High,
            confidence: Some(0.66),
        }],
        implementation: ImplementationRef::new("inference:face-liveness", SECRET_VERSION),
    }
}

fn planned(
    kind: EngineKind,
    engine: Option<Arc<dyn VerificationEngine>>,
    uri: EvidenceUri,
) -> PlannedCheck {
    let evidence = EvidenceRef::new(
        EvidenceKind::Image,
        "selfie",
        uri,
        "image/jpeg",
        Sha256Digest::from_bytes([9; 32]),
        4_096,
    )
    .unwrap();
    PlannedCheck {
        check_id: truvia_domain::ids::CheckId::new(),
        key: CheckKey::default_for(kind),
        kind,
        engine,
        evidence: vec![evidence],
        options: CheckOptions::default_for(kind),
    }
}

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

#[tokio::test]
async fn one_event_per_check_with_only_the_allowed_fields() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let uri = EvidenceUri::new(EvidenceId::new());
    let completed = planned(
        EngineKind::FaceLiveness,
        Some(engine(
            EngineKind::FaceLiveness,
            "inference:face-liveness",
            true,
            Ok(assessment(SIGNAL)),
        )),
        uri,
    );
    let violation = planned(
        EngineKind::Document,
        Some(engine(
            EngineKind::Document,
            "inference:doc",
            false,
            Ok(assessment("document.never_catalogued")),
        )),
        uri,
    );
    let failing = planned(
        EngineKind::Voice,
        Some(engine(
            EngineKind::Voice,
            "inference:voice",
            false,
            Err(EngineError::Internal("malformed_response")),
        )),
        uri,
    );
    let unbound = planned(EngineKind::Challenge, None, uri);
    let mut skipped = planned(
        EngineKind::Media,
        Some(engine(
            EngineKind::Media,
            "inference:media",
            true,
            Ok(assessment(SIGNAL)),
        )),
        uri,
    );
    skipped.evidence.clear();
    let ids = [
        completed.check_id,
        violation.check_id,
        failing.check_id,
        unbound.check_id,
        skipped.check_id,
    ];

    let runs = Orchestrator::new(Duration::from_secs(5))
        .run(
            vec![completed, violation, failing, unbound, skipped],
            RequestId::new(),
        )
        .await;
    assert_eq!(runs.len(), 4);

    let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    let events: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &Value| event["target"] == "truvia_engines::orchestrator")
        .collect();
    assert_eq!(events.len(), ids.len(), "{output}");

    let allowed: BTreeSet<&str> = [
        "timestamp",
        "level",
        "target",
        "message",
        "check_id",
        "kind",
        "provider",
        "status",
        "error",
        "cause",
        "duration_ms",
    ]
    .into();
    for event in &events {
        let keys: BTreeSet<&str> = event
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert!(keys.is_subset(&allowed), "unexpected fields in {event}");
    }

    let by_check = |id: &truvia_domain::ids::CheckId| {
        events
            .iter()
            .find(|event| event["check_id"] == id.to_string())
            .unwrap_or_else(|| panic!("no event for {id}"))
    };
    let completed = by_check(&ids[0]);
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["kind"], "face_liveness");
    assert_eq!(completed["provider"], "inference:face-liveness");
    assert_eq!(completed["level"], "INFO");
    assert!(completed["duration_ms"].is_u64());

    let violation = by_check(&ids[1]);
    assert_eq!(violation["status"], "errored");
    assert_eq!(violation["error"], "engine_error");
    assert_eq!(violation["cause"], "uncatalogued_signal");
    assert_eq!(violation["provider"], "inference:doc");
    assert_eq!(violation["level"], "WARN");

    let failing = by_check(&ids[2]);
    assert_eq!(failing["error"], "engine_error");
    assert_eq!(failing["cause"], "malformed_response");

    let unbound = by_check(&ids[3]);
    assert_eq!(unbound["error"], "engine_unavailable");
    assert_eq!(unbound["cause"], "unbound");
    assert!(unbound.get("provider").is_none(), "{unbound}");
    assert_eq!(unbound["level"], "INFO");

    let skipped = by_check(&ids[4]);
    assert_eq!(skipped["status"], "not_dispatched");
    assert_eq!(skipped["provider"], "inference:media");

    // No evidence, results, signals or implementation details reach the logs.
    for forbidden in [
        uri.to_string().as_str(),
        "evidence://",
        SIGNAL,
        "document.never_catalogued",
        SECRET_VERSION,
        "0.123456789",
        "0.987654321",
        "fail",
    ] {
        assert!(
            !output.contains(forbidden),
            "{forbidden:?} leaked into {output}"
        );
    }
}
