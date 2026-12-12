//! The engine contract (docs/architecture.md §7): the [`VerificationEngine`] trait and the
//! data it exchanges with the orchestrator.
//!
//! Engines are plugins. What they return is *raw*: [`EngineAssessment`] carries plain numbers
//! and strings, and [`EngineAssessment::validate`] (called by the orchestrator for every
//! assessment) turns it into a domain [`CheckResult`] or rejects it. Any violation becomes
//! `engine_error`: the orchestrator fails closed, whatever the provider.

use std::fmt;

use async_trait::async_trait;
use time::OffsetDateTime;
use truvia_domain::check::{CheckErrorKind, CheckOutcome, CheckResult, CheckResultError};
use truvia_domain::engine::{
    AssuranceLevel, Confidence, EngineKind, ProviderId, ProviderRef, RiskScore,
};
use truvia_domain::evidence::{EvidenceKind, EvidenceRef, MAX_EVIDENCE_PER_CHECK};
use truvia_domain::ids::{CheckId, RequestId};
use truvia_domain::policy::CheckOptions;
use truvia_domain::signal::{Severity, Signal, SignalCode};

/// A pluggable assessor for one engine kind, implemented by a provider (the inference service
/// today, vendor adapters later).
///
/// Engines are tenant-blind: a request carries the check id, the evidence bound to the check,
/// the check's typed options and the request id, and nothing about the tenant, the policy or
/// the business. Engines must not retain evidence.
///
/// The trait uses `#[async_trait]` because native `async fn` in traits is not dyn-compatible,
/// and engines are held as `Arc<dyn VerificationEngine>`.
#[async_trait]
pub trait VerificationEngine: Send + Sync {
    /// What this engine assesses and which provider implements it. Constant for the engine's
    /// lifetime.
    fn descriptor(&self) -> &EngineDescriptor;

    /// Whether the engine can currently run. Informational: the hosted page and
    /// `GET /v1/engines` report it, but the orchestrator does not consult it. The default is
    /// [`Availability::Available`].
    async fn availability(&self) -> Availability {
        Availability::Available
    }

    /// Assesses the evidence bound to one check.
    ///
    /// The orchestrator imposes `TRUVIA_ENGINE_TIMEOUT_MS` by dropping this future, so
    /// implementations must be cancellation-safe. The returned assessment is validated by the
    /// orchestrator before it becomes a check result.
    async fn evaluate(&self, request: EngineRequest) -> Result<EngineAssessment, EngineError>;
}

impl fmt::Debug for dyn VerificationEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let descriptor = self.descriptor();
        f.debug_struct("VerificationEngine")
            .field("kind", &descriptor.kind)
            .field("provider_id", &descriptor.provider_id)
            .finish_non_exhaustive()
    }
}

/// What an engine assesses and which provider implements it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineDescriptor {
    /// The engine kind this engine assesses.
    pub kind: EngineKind,
    /// The bound provider implementation, e.g. `inference:face-liveness`. Reported as the
    /// provider of errored checks. Completed checks record the implementation the assessment
    /// names instead ([`EngineAssessment::implementation`]).
    pub provider_id: ProviderId,
    /// Whether the engine needs evidence. A check whose engine requires evidence and has none
    /// bound is not dispatched (see [`crate::PlannedCheck::dispatch`]).
    pub requires_evidence: bool,
    /// The evidence formats the engine works on.
    pub accepted_evidence: Vec<EvidenceKind>,
}

/// The evidence formats an engine of `kind` works on.
///
/// `truvia-domain` has no helper for this, so the table is kept here. It follows the domain's
/// role vocabulary ([`EvidenceKind::roles`]), where each engine kind owns a role namespace:
///
/// | Engine kind | Roles | Evidence formats |
/// |---|---|---|
/// | `face_liveness` | `selfie`, `selfie.frame` | image, video |
/// | `document` | `document.front`, `document.back`, `document.page`, `document.file` | image, document |
/// | `voice` | `voice.sample` | audio |
/// | `media` | `media.subject` | image, video, audio |
/// | `bot_device` | `device.telemetry` | device_telemetry |
/// | `challenge` | `challenge.response` | challenge_response |
///
/// A unit test keeps the table consistent with the domain vocabulary.
#[must_use]
pub const fn evidence_formats(kind: EngineKind) -> &'static [EvidenceKind] {
    match kind {
        EngineKind::FaceLiveness => &[EvidenceKind::Image, EvidenceKind::Video],
        EngineKind::Document => &[EvidenceKind::Image, EvidenceKind::Document],
        EngineKind::Voice => &[EvidenceKind::Audio],
        EngineKind::Media => &[
            EvidenceKind::Image,
            EvidenceKind::Video,
            EvidenceKind::Audio,
        ],
        EngineKind::BotDevice => &[EvidenceKind::DeviceTelemetry],
        EngineKind::Challenge => &[EvidenceKind::ChallengeResponse],
    }
}

/// Whether an engine can currently run (`available` · `unavailable` in docs/api/v1.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Availability {
    /// The engine can run.
    Available,
    /// The engine cannot run: its provider is down, misconfigured or does not offer it.
    Unavailable,
}

impl Availability {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[Self::Available, Self::Unavailable];

    /// The wire name used by docs/api/v1.md.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
        }
    }

    /// Whether this is [`Availability::Available`].
    #[must_use]
    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }
}

impl fmt::Display for Availability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An engine request would carry more than [`EngineRequest::MAX_EVIDENCE`] evidence
/// references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an engine request carries at most 16 evidence references")]
pub struct TooMuchEvidence;

/// One check's assessment request: `{ check_id, evidence, options, request_id }`.
///
/// Holds at most [`EngineRequest::MAX_EVIDENCE`] evidence references, all bound to this
/// check. `Debug` prints only the number of evidence references: evidence URIs must never
/// reach logs (docs/architecture.md §10).
#[derive(Clone, PartialEq, Eq)]
pub struct EngineRequest {
    check_id: CheckId,
    evidence: Vec<EvidenceRef>,
    options: CheckOptions,
    request_id: RequestId,
}

impl EngineRequest {
    /// Maximum number of evidence references per request (16).
    pub const MAX_EVIDENCE: usize = MAX_EVIDENCE_PER_CHECK;

    /// Builds a request; fails when more than [`EngineRequest::MAX_EVIDENCE`] evidence
    /// references are given.
    pub fn new(
        check_id: CheckId,
        evidence: Vec<EvidenceRef>,
        options: CheckOptions,
        request_id: RequestId,
    ) -> Result<Self, TooMuchEvidence> {
        if evidence.len() > Self::MAX_EVIDENCE {
            return Err(TooMuchEvidence);
        }
        Ok(Self {
            check_id,
            evidence,
            options,
            request_id,
        })
    }

    /// The session check being assessed. The inference provider sends it as
    /// `correlation_id`.
    #[must_use]
    pub const fn check_id(&self) -> CheckId {
        self.check_id
    }

    /// The evidence bound to the check, in binding order (order within a role is
    /// significant).
    #[must_use]
    pub fn evidence(&self) -> &[EvidenceRef] {
        &self.evidence
    }

    /// The check's options, validated and with defaults filled in.
    #[must_use]
    pub const fn options(&self) -> CheckOptions {
        self.options
    }

    /// The Truvia request id (`req_…`) to forward for correlation.
    #[must_use]
    pub const fn request_id(&self) -> RequestId {
        self.request_id
    }
}

impl fmt::Debug for EngineRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineRequest")
            .field("check_id", &self.check_id)
            .field("evidence_count", &self.evidence.len())
            .field("options", &self.options)
            .field("request_id", &self.request_id)
            .finish()
    }
}

/// The implementation that produced an assessment, as the engine reports it: the unvalidated
/// form of a domain [`ProviderRef`] `{ id, version }`.
///
/// Required on every assessment. [`EngineAssessment::validate`] checks that `id` is a valid
/// provider id and `version` is at most 64 characters, and records it as
/// `CheckResult.provider`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImplementationRef {
    /// Provider id, e.g. `inference:face-liveness`.
    pub id: String,
    /// Implementation version, e.g. `0.0.0-example`.
    pub version: String,
}

impl ImplementationRef {
    /// Builds a reference (unvalidated).
    pub fn new(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
        }
    }
}

/// One signal as the engine reports it: the unvalidated form of a domain [`Signal`].
#[derive(Debug, Clone, PartialEq)]
pub struct EngineSignal {
    /// Signal code; must be in the domain catalog (`truvia_domain::signal::CATALOG`).
    pub code: String,
    /// Severity of this occurrence.
    pub severity: Severity,
    /// Optional confidence; must be finite and within [0, 1].
    pub confidence: Option<f64>,
}

/// An engine's assessment of one check, before validation:
/// `{ outcome, risk_score, confidence, assurance, signals, implementation }`.
///
/// Engines must return `inconclusive` rather than a low-confidence `pass` or `fail`. The
/// orchestrator validates every assessment with [`EngineAssessment::validate`].
#[derive(Debug, Clone, PartialEq)]
pub struct EngineAssessment {
    /// The engine's outcome.
    pub outcome: CheckOutcome,
    /// Calibrated risk score; must be finite and within [0, 1].
    pub risk_score: Option<f64>,
    /// Confidence in the outcome; must be finite and within [0, 1].
    pub confidence: Option<f64>,
    /// Assurance contributed if the outcome is `pass`; at most the kind's ceiling.
    pub assurance: AssuranceLevel,
    /// Catalogued signals; at most 50.
    pub signals: Vec<EngineSignal>,
    /// The implementation that actually ran. Recorded as the check's provider.
    pub implementation: ImplementationRef,
}

/// An assessment violates the engine contract. It becomes `engine_error`.
///
/// Messages and [`AssessmentViolation::as_str`] name the rule, never the offending value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AssessmentViolation {
    /// `risk_score` is not finite or lies outside [0, 1].
    #[error("risk score must be a finite number between 0 and 1")]
    RiskScoreOutOfRange,
    /// `confidence` is not finite or lies outside [0, 1].
    #[error("confidence must be a finite number between 0 and 1")]
    ConfidenceOutOfRange,
    /// More than [`CheckResult::MAX_SIGNALS`] signals.
    #[error("an assessment carries at most 50 signals")]
    TooManySignals,
    /// A signal code is not in the catalog.
    #[error("signal code is not in the catalog")]
    UncataloguedSignal,
    /// A signal's confidence is not finite or lies outside [0, 1].
    #[error("signal confidence must be a finite number between 0 and 1")]
    SignalConfidenceOutOfRange,
    /// The assurance exceeds the engine kind's ceiling.
    #[error("assurance exceeds the engine kind's ceiling")]
    AssuranceAboveCeiling,
    /// The implementation id does not match `^[a-z0-9][a-z0-9._:-]{0,63}$`.
    #[error("implementation id is not a valid provider id")]
    InvalidImplementationId,
    /// The implementation version is longer than 64 characters.
    #[error("implementation version must be at most 64 characters")]
    InvalidImplementationVersion,
}

impl AssessmentViolation {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::RiskScoreOutOfRange,
        Self::ConfidenceOutOfRange,
        Self::TooManySignals,
        Self::UncataloguedSignal,
        Self::SignalConfidenceOutOfRange,
        Self::AssuranceAboveCeiling,
        Self::InvalidImplementationId,
        Self::InvalidImplementationVersion,
    ];

    /// A stable, value-free name for logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskScoreOutOfRange => "risk_score_out_of_range",
            Self::ConfidenceOutOfRange => "confidence_out_of_range",
            Self::TooManySignals => "too_many_signals",
            Self::UncataloguedSignal => "uncatalogued_signal",
            Self::SignalConfidenceOutOfRange => "signal_confidence_out_of_range",
            Self::AssuranceAboveCeiling => "assurance_above_ceiling",
            Self::InvalidImplementationId => "invalid_implementation_id",
            Self::InvalidImplementationVersion => "invalid_implementation_version",
        }
    }
}

impl EngineAssessment {
    /// Validates the assessment for a check of `kind` and turns it into the check's result,
    /// stamped with `completed_at`:
    ///
    /// * scores and signal confidences are finite and within [0, 1];
    /// * at most 50 signals, each code in the domain catalog;
    /// * the assurance does not exceed `kind.max_assurance()`, and the result passes every
    ///   other kind-dependent rule of [`CheckResult::validate_for`];
    /// * the implementation id is a valid provider id and its version is at most 64
    ///   characters. It becomes `CheckResult.provider`.
    pub fn validate(
        self,
        kind: EngineKind,
        completed_at: OffsetDateTime,
    ) -> Result<CheckResult, AssessmentViolation> {
        let risk_score = self
            .risk_score
            .map(RiskScore::new)
            .transpose()
            .map_err(|_| AssessmentViolation::RiskScoreOutOfRange)?;
        let confidence = self
            .confidence
            .map(Confidence::new)
            .transpose()
            .map_err(|_| AssessmentViolation::ConfidenceOutOfRange)?;
        // Count first, so an oversized list is rejected before any code is looked up.
        if self.signals.len() > CheckResult::MAX_SIGNALS {
            return Err(AssessmentViolation::TooManySignals);
        }
        let signals = self
            .signals
            .iter()
            .map(validate_signal)
            .collect::<Result<Vec<_>, _>>()?;
        let id = ProviderId::parse(&self.implementation.id)
            .map_err(|_| AssessmentViolation::InvalidImplementationId)?;
        let provider = ProviderRef::new(id, self.implementation.version)
            .map_err(|_| AssessmentViolation::InvalidImplementationVersion)?;
        let result = CheckResult {
            outcome: self.outcome,
            risk_score,
            confidence,
            assurance: self.assurance,
            signals,
            provider,
            completed_at,
        };
        result.validate_for(kind).map_err(|error| match error {
            CheckResultError::AssuranceAboveCeiling => AssessmentViolation::AssuranceAboveCeiling,
            CheckResultError::TooManySignals => AssessmentViolation::TooManySignals,
        })?;
        Ok(result)
    }
}

fn validate_signal(signal: &EngineSignal) -> Result<Signal, AssessmentViolation> {
    Ok(Signal {
        code: SignalCode::parse(&signal.code)
            .map_err(|_| AssessmentViolation::UncataloguedSignal)?,
        severity: signal.severity,
        confidence: signal
            .confidence
            .map(Confidence::new)
            .transpose()
            .map_err(|_| AssessmentViolation::SignalConfidenceOutOfRange)?,
    })
}

/// Why an engine could not produce an assessment.
///
/// The documented contract is `Unavailable | InvalidEvidence | Internal`. `Timeout` is a
/// deliberate addition: a provider's own client-side timeout maps to `timeout`, like the
/// orchestrator's (docs/architecture.md §8 error mapping). `Internal` carries a static,
/// value-free category for logs, never provider text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum EngineError {
    /// The provider is unreachable, or does not offer or cannot currently run this engine.
    #[error("the engine is unavailable")]
    Unavailable,
    /// The client-supplied evidence is missing, malformed or not accepted.
    #[error("the evidence is missing, malformed or not accepted")]
    InvalidEvidence,
    /// The provider's own client-side timeout fired.
    #[error("the engine timed out")]
    Timeout,
    /// The provider failed or violated its contract. The category is a static name such as
    /// `malformed_response`.
    #[error("the engine failed ({0})")]
    Internal(&'static str),
}

impl EngineError {
    /// The check error this maps to (docs/architecture.md §7, §8).
    #[must_use]
    pub const fn check_error_kind(self) -> CheckErrorKind {
        match self {
            Self::Unavailable => CheckErrorKind::EngineUnavailable,
            Self::InvalidEvidence => CheckErrorKind::InvalidEvidence,
            Self::Timeout => CheckErrorKind::Timeout,
            Self::Internal(_) => CheckErrorKind::EngineError,
        }
    }

    /// A stable, value-free name for logs: the variant, or the internal category.
    #[must_use]
    pub const fn cause(self) -> &'static str {
        match self {
            Self::Unavailable => "engine_unavailable",
            Self::InvalidEvidence => "invalid_evidence",
            Self::Timeout => "engine_timeout",
            Self::Internal(category) => category,
        }
    }
}

impl From<EngineError> for CheckErrorKind {
    fn from(error: EngineError) -> Self {
        error.check_error_kind()
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::evidence::{EvidenceUri, Sha256Digest};
    use truvia_domain::ids::EvidenceId;

    use super::*;

    fn evidence() -> EvidenceRef {
        EvidenceRef::new(
            EvidenceKind::Image,
            "selfie",
            EvidenceUri::new(EvidenceId::new()),
            "image/jpeg",
            Sha256Digest::from_bytes([7; 32]),
            1_024,
        )
        .unwrap()
    }

    fn assessment() -> EngineAssessment {
        EngineAssessment {
            outcome: CheckOutcome::Pass,
            risk_score: Some(0.08),
            confidence: Some(0.93),
            assurance: AssuranceLevel::Substantial,
            signals: vec![EngineSignal {
                code: "face.single_face_present".to_owned(),
                severity: Severity::Info,
                confidence: Some(0.99),
            }],
            implementation: ImplementationRef::new("inference:face-liveness", "0.0.0-example"),
        }
    }

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_797_069_899).unwrap()
    }

    #[test]
    fn requests_carry_at_most_sixteen_evidence_references() {
        let options = CheckOptions::default_for(EngineKind::FaceLiveness);
        let full = EngineRequest::new(
            CheckId::new(),
            vec![evidence(); 16],
            options,
            RequestId::new(),
        )
        .unwrap();
        assert_eq!(full.evidence().len(), EngineRequest::MAX_EVIDENCE);
        assert_eq!(full.options(), options);
        assert_eq!(
            EngineRequest::new(
                CheckId::new(),
                vec![evidence(); 17],
                options,
                RequestId::new()
            ),
            Err(TooMuchEvidence)
        );
        assert!(EngineRequest::new(CheckId::new(), Vec::new(), options, RequestId::new()).is_ok());
    }

    #[test]
    fn request_debug_never_prints_evidence_uris() {
        let item = evidence();
        let uri = item.uri().to_string();
        let request = EngineRequest::new(
            CheckId::new(),
            vec![item],
            CheckOptions::default_for(EngineKind::FaceLiveness),
            RequestId::new(),
        )
        .unwrap();
        let debug = format!("{request:?}");
        assert!(!debug.contains(&uri), "{debug}");
        assert!(!debug.contains("evidence://"), "{debug}");
        assert!(debug.contains("evidence_count: 1"), "{debug}");
        assert!(
            debug.contains(&format!("{:?}", request.check_id())),
            "{debug}"
        );
    }

    #[test]
    fn a_valid_assessment_becomes_a_check_result() {
        let result = assessment()
            .validate(EngineKind::FaceLiveness, at())
            .unwrap();
        assert_eq!(result.outcome, CheckOutcome::Pass);
        assert_eq!(result.risk_score.map(RiskScore::get), Some(0.08));
        assert_eq!(result.confidence.map(Confidence::get), Some(0.93));
        assert_eq!(result.assurance, AssuranceLevel::Substantial);
        assert_eq!(result.signals.len(), 1);
        assert_eq!(result.signals[0].code.as_str(), "face.single_face_present");
        assert_eq!(
            result.signals[0].confidence.map(Confidence::get),
            Some(0.99)
        );
        assert_eq!(result.provider.id().as_str(), "inference:face-liveness");
        assert_eq!(result.provider.version(), "0.0.0-example");
        assert_eq!(result.completed_at, at());
    }

    #[test]
    fn boundaries_are_accepted() {
        let mut edge = assessment();
        edge.risk_score = Some(1.0);
        edge.confidence = Some(0.0);
        edge.signals = vec![
            EngineSignal {
                code: "media.recompression_detected".to_owned(),
                severity: Severity::Low,
                confidence: None,
            };
            CheckResult::MAX_SIGNALS
        ];
        edge.implementation = ImplementationRef::new("a".repeat(64), "v".repeat(64));
        assert!(edge.validate(EngineKind::FaceLiveness, at()).is_ok());

        let mut empty = assessment();
        empty.risk_score = None;
        empty.confidence = None;
        empty.signals = Vec::new();
        empty.assurance = AssuranceLevel::None;
        empty.implementation = ImplementationRef::new("x", "");
        assert!(empty.validate(EngineKind::BotDevice, at()).is_ok());
    }

    #[test]
    fn every_violation_is_detected() {
        type Mutation = fn(&mut EngineAssessment);
        let cases: [(Mutation, EngineKind, AssessmentViolation); 14] = [
            (
                |a| a.risk_score = Some(f64::NAN),
                EngineKind::FaceLiveness,
                AssessmentViolation::RiskScoreOutOfRange,
            ),
            (
                |a| a.risk_score = Some(1.000_001),
                EngineKind::FaceLiveness,
                AssessmentViolation::RiskScoreOutOfRange,
            ),
            (
                |a| a.risk_score = Some(-0.1),
                EngineKind::FaceLiveness,
                AssessmentViolation::RiskScoreOutOfRange,
            ),
            (
                |a| a.confidence = Some(f64::INFINITY),
                EngineKind::FaceLiveness,
                AssessmentViolation::ConfidenceOutOfRange,
            ),
            (
                |a| a.signals = vec![a.signals[0].clone(); 51],
                EngineKind::FaceLiveness,
                AssessmentViolation::TooManySignals,
            ),
            (
                |a| a.signals[0].code = "network.asn_12345".to_owned(),
                EngineKind::FaceLiveness,
                AssessmentViolation::UncataloguedSignal,
            ),
            (
                |a| a.signals[0].confidence = Some(2.0),
                EngineKind::FaceLiveness,
                AssessmentViolation::SignalConfidenceOutOfRange,
            ),
            (
                |a| a.assurance = AssuranceLevel::High,
                EngineKind::FaceLiveness,
                AssessmentViolation::AssuranceAboveCeiling,
            ),
            (
                |a| a.assurance = AssuranceLevel::Low,
                EngineKind::BotDevice,
                AssessmentViolation::AssuranceAboveCeiling,
            ),
            (
                |a| a.assurance = AssuranceLevel::Substantial,
                EngineKind::Challenge,
                AssessmentViolation::AssuranceAboveCeiling,
            ),
            (
                |a| a.implementation.id = "Inference:Face".to_owned(),
                EngineKind::FaceLiveness,
                AssessmentViolation::InvalidImplementationId,
            ),
            (
                |a| a.implementation.id = String::new(),
                EngineKind::FaceLiveness,
                AssessmentViolation::InvalidImplementationId,
            ),
            (
                |a| a.implementation.id = format!("inference:{}", "d".repeat(55)),
                EngineKind::FaceLiveness,
                AssessmentViolation::InvalidImplementationId,
            ),
            (
                |a| a.implementation.version = "v".repeat(65),
                EngineKind::FaceLiveness,
                AssessmentViolation::InvalidImplementationVersion,
            ),
        ];
        for (index, (mutate, kind, expected)) in cases.into_iter().enumerate() {
            let mut candidate = assessment();
            mutate(&mut candidate);
            assert_eq!(
                candidate.validate(kind, at()),
                Err(expected),
                "case {index}"
            );
        }
    }

    #[test]
    fn violation_names_are_unique_and_value_free() {
        let mut names: Vec<_> = AssessmentViolation::ALL
            .iter()
            .map(|v| v.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), AssessmentViolation::ALL.len());
        let mut bad = assessment();
        bad.signals[0].code = "network.ip_10_1_2_3".to_owned();
        let error = bad.validate(EngineKind::FaceLiveness, at()).unwrap_err();
        assert!(!error.to_string().contains("10_1_2_3"));
    }

    #[test]
    fn engine_errors_map_to_check_errors() {
        let cases = [
            (EngineError::Unavailable, CheckErrorKind::EngineUnavailable),
            (
                EngineError::InvalidEvidence,
                CheckErrorKind::InvalidEvidence,
            ),
            (EngineError::Timeout, CheckErrorKind::Timeout),
            (EngineError::Internal("x"), CheckErrorKind::EngineError),
        ];
        for (error, expected) in cases {
            assert_eq!(error.check_error_kind(), expected, "{error}");
            assert_eq!(CheckErrorKind::from(error), expected);
        }
        assert_eq!(
            EngineError::Internal("malformed_response").cause(),
            "malformed_response"
        );
        assert_eq!(EngineError::Timeout.cause(), "engine_timeout");
    }

    #[test]
    fn availability_uses_documented_wire_names() {
        let names: Vec<_> = Availability::ALL.iter().map(|a| a.to_string()).collect();
        assert_eq!(names, ["available", "unavailable"]);
        assert!(Availability::Available.is_available());
        assert!(!Availability::Unavailable.is_available());
    }

    /// The role namespace each engine kind owns in the domain's evidence vocabulary.
    fn role_namespace(kind: EngineKind) -> &'static str {
        match kind {
            EngineKind::FaceLiveness => "selfie",
            EngineKind::Document => "document",
            EngineKind::Voice => "voice",
            EngineKind::Media => "media",
            EngineKind::BotDevice => "device",
            EngineKind::Challenge => "challenge",
        }
    }

    #[test]
    fn evidence_formats_follow_the_domain_role_vocabulary() {
        for kind in EngineKind::ALL {
            let namespace = role_namespace(*kind);
            let in_namespace = |role: &&str| {
                *role == namespace
                    || role
                        .strip_prefix(namespace)
                        .is_some_and(|rest| rest.starts_with('.'))
            };
            let expected: Vec<EvidenceKind> = EvidenceKind::ALL
                .iter()
                .copied()
                .filter(|evidence| evidence.roles().iter().any(in_namespace))
                .collect();
            assert_eq!(evidence_formats(*kind), expected.as_slice(), "{kind}");
        }
    }
}
