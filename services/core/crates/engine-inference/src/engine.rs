//! [`RemoteEngine`]: the engine contract implemented by calling the inference service
//! (docs/architecture.md §7, §8).

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use truvia_domain::engine::{Confidence, EngineKind, ProviderId, RiskScore};
use truvia_engines::{
    Availability, EngineAssessment, EngineBinding, EngineDescriptor, EngineError, EngineRequest,
    EngineSignal, ImplementationRef, VerificationEngine, evidence_formats,
};

use crate::client::InferenceClient;
use crate::contract::{
    AnalyzeRequest, AnalyzeResponse, DetectorStatus, EvidenceInput, is_valid_detector_name,
};

/// The provider name in `TRUVIA_ENGINES` (`kind=inference:<detector>`) and the prefix of
/// every provider id this crate reports.
pub const PROVIDER: &str = "inference";

/// A [`RemoteEngine`] could not be built. Messages never contain the detector name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoteEngineError {
    /// The detector name does not match `^[a-z0-9][a-z0-9._-]{0,63}$`, or `inference:` plus
    /// the name is longer than a provider id may be (64 characters).
    #[error(
        "the detector name must match ^[a-z0-9][a-z0-9._-]{{0,63}}$ and fit a 64-character provider id after `inference:`"
    )]
    InvalidDetectorName,
    /// The binding names a provider other than `inference`.
    #[error("the binding's provider is not `inference`")]
    WrongProvider,
}

/// An engine backed by one detector of the inference service.
///
/// * Descriptor: provider id `inference:<detector>`, evidence required, accepted evidence
///   from [`evidence_formats`] of the kind.
/// * [`evaluate`](VerificationEngine::evaluate): `POST /v1/analyze` with the engine's kind
///   as `engine_kind`, the check id as `correlation_id`, the bound evidence as `inputs` and
///   the serialized check options. The service refuses a detector of another kind with
///   `404 detector_not_found` ([`EngineError::Unavailable`]). The assessment's implementation
///   is `{ id: "inference:" + detector.name, version }` from each response; an echoed
///   `correlation_id`, `detector.name` or `detector.engine_kind` that differs from the
///   request is [`EngineError::Internal`]. Errors follow [`InferenceClient::analyze`].
/// * [`availability`](VerificationEngine::availability): from the client's cached detector
///   list. Available only when the list was fetched, offers the detector with status
///   `available`, and the detector implements this engine's kind.
pub struct RemoteEngine {
    detector: String,
    client: Arc<InferenceClient>,
    descriptor: EngineDescriptor,
}

impl RemoteEngine {
    /// An engine of `kind` calling `detector` through `client`. No request is made.
    pub fn new(
        kind: EngineKind,
        detector: &str,
        client: Arc<InferenceClient>,
    ) -> Result<Self, RemoteEngineError> {
        if !is_valid_detector_name(detector) {
            return Err(RemoteEngineError::InvalidDetectorName);
        }
        let provider_id = ProviderId::parse(&format!("{PROVIDER}:{detector}"))
            .map_err(|_| RemoteEngineError::InvalidDetectorName)?;
        Ok(Self {
            detector: detector.to_owned(),
            client,
            descriptor: EngineDescriptor {
                kind,
                provider_id,
                requires_evidence: true,
                accepted_evidence: evidence_formats(kind).to_vec(),
            },
        })
    }

    /// The engine for a `TRUVIA_ENGINES` binding whose provider is `inference`: its kind, and
    /// its implementation as the detector name. The descriptor's provider id then equals the
    /// binding's, as `ConfiguredResolver::from_bindings` requires.
    pub fn from_binding(
        binding: &EngineBinding,
        client: Arc<InferenceClient>,
    ) -> Result<Self, RemoteEngineError> {
        if binding.provider() != PROVIDER {
            return Err(RemoteEngineError::WrongProvider);
        }
        Self::new(binding.kind(), binding.implementation(), client)
    }

    /// The engine kind.
    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        self.descriptor.kind
    }

    /// The detector name.
    #[must_use]
    pub fn detector(&self) -> &str {
        &self.detector
    }

    /// The client.
    #[must_use]
    pub const fn client(&self) -> &Arc<InferenceClient> {
        &self.client
    }

    /// The `POST /v1/analyze` body for `request`.
    ///
    /// Fails with [`EngineError::InvalidEvidence`] when no evidence is bound (the contract
    /// requires 1 to 16 inputs; the orchestrator never dispatches such a check), and with
    /// [`EngineError::Internal`] when the options belong to another kind.
    pub fn analyze_request(&self, request: &EngineRequest) -> Result<AnalyzeRequest, EngineError> {
        if request.evidence().is_empty() {
            return Err(EngineError::InvalidEvidence);
        }
        if request.options().kind() != self.descriptor.kind {
            return Err(EngineError::Internal("options_kind_mismatch"));
        }
        let Ok(Value::Object(options)) = serde_json::to_value(request.options()) else {
            return Err(EngineError::Internal("options_not_an_object"));
        };
        Ok(AnalyzeRequest {
            detector: self.detector.clone(),
            engine_kind: self.descriptor.kind,
            correlation_id: request.check_id().to_string(),
            inputs: request.evidence().iter().map(EvidenceInput::from).collect(),
            options,
        })
    }
}

#[async_trait]
impl VerificationEngine for RemoteEngine {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    async fn availability(&self) -> Availability {
        let Ok(list) = self.client.cached_detectors().await else {
            return Availability::Unavailable;
        };
        match list.find(&self.detector) {
            Some(detector)
                if detector.status == DetectorStatus::Available
                    && detector.engine_kind == self.descriptor.kind =>
            {
                Availability::Available
            }
            _ => Availability::Unavailable,
        }
    }

    async fn evaluate(&self, request: EngineRequest) -> Result<EngineAssessment, EngineError> {
        let body = self.analyze_request(&request)?;
        let response = self.client.analyze(&body, request.request_id()).await?;
        if response.correlation_id != body.correlation_id {
            return Err(EngineError::Internal("correlation_mismatch"));
        }
        if response.detector.name != self.detector {
            return Err(EngineError::Internal("detector_mismatch"));
        }
        // A result from a detector of another kind must never complete this check.
        if response.detector.engine_kind != body.engine_kind {
            return Err(EngineError::Internal("engine_kind_mismatch"));
        }
        Ok(assessment_from(response))
    }
}

impl fmt::Debug for RemoteEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteEngine")
            .field("kind", &self.descriptor.kind)
            .field("detector", &self.detector)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

/// The raw assessment of a response. The orchestrator validates it (catalogued signals,
/// assurance ceiling, implementation id).
#[must_use]
pub fn assessment_from(response: AnalyzeResponse) -> EngineAssessment {
    EngineAssessment {
        outcome: response.outcome,
        risk_score: response.risk_score.map(RiskScore::get),
        confidence: response.confidence.map(Confidence::get),
        assurance: response.assurance,
        signals: response
            .signals
            .into_iter()
            .map(|signal| EngineSignal {
                code: signal.code,
                severity: signal.severity,
                confidence: signal.confidence.map(Confidence::get),
            })
            .collect(),
        implementation: ImplementationRef::new(
            format!("{PROVIDER}:{}", response.detector.name),
            response.detector.version,
        ),
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use truvia_engines::EngineBindings;

    use super::*;

    fn client() -> Arc<InferenceClient> {
        Arc::new(
            InferenceClient::new(
                "http://127.0.0.1:9",
                SecretString::from("test-token-0123456789abcdef0123456789"),
            )
            .unwrap(),
        )
    }

    #[test]
    fn descriptors_follow_the_binding() {
        let engine =
            RemoteEngine::new(EngineKind::FaceLiveness, "face-liveness", client()).unwrap();
        let descriptor = engine.descriptor();
        assert_eq!(descriptor.kind, EngineKind::FaceLiveness);
        assert_eq!(descriptor.provider_id.as_str(), "inference:face-liveness");
        assert!(descriptor.requires_evidence);
        assert_eq!(
            descriptor.accepted_evidence,
            evidence_formats(EngineKind::FaceLiveness)
        );
        assert_eq!(engine.detector(), "face-liveness");
        assert_eq!(engine.kind(), EngineKind::FaceLiveness);
    }

    #[test]
    fn detector_names_are_validated() {
        let longest = "d".repeat(54);
        assert!(RemoteEngine::new(EngineKind::Voice, &longest, client()).is_ok());
        for invalid in ["", "Face", "a:b", "-x", &"d".repeat(55), &"d".repeat(65)] {
            assert_eq!(
                RemoteEngine::new(EngineKind::Voice, invalid, client()).unwrap_err(),
                RemoteEngineError::InvalidDetectorName,
                "{invalid}"
            );
        }
    }

    #[test]
    fn engines_build_from_inference_bindings_only() {
        let bindings =
            EngineBindings::parse("document@live=inference:doc-v1,voice=acme:voice").unwrap();
        let document = RemoteEngine::from_binding(&bindings.as_slice()[0], client()).unwrap();
        assert_eq!(document.kind(), EngineKind::Document);
        assert_eq!(document.detector(), "doc-v1");
        assert_eq!(
            &document.descriptor().provider_id,
            bindings.as_slice()[0].provider_id()
        );
        assert_eq!(
            RemoteEngine::from_binding(&bindings.as_slice()[1], client()).unwrap_err(),
            RemoteEngineError::WrongProvider
        );
        let colon = EngineBindings::parse("voice=inference:a:b").unwrap();
        assert_eq!(
            RemoteEngine::from_binding(&colon.as_slice()[0], client()).unwrap_err(),
            RemoteEngineError::InvalidDetectorName
        );
    }

    #[test]
    fn debug_never_prints_the_token() {
        let engine =
            RemoteEngine::new(EngineKind::FaceLiveness, "face-liveness", client()).unwrap();
        let debug = format!("{engine:?}");
        assert!(!debug.contains("test-token"), "{debug}");
        assert!(debug.contains("face-liveness"), "{debug}");
    }
}
