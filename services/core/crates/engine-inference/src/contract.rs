//! Rust mirror of the inference contract v1 (`contracts/inference/v1/README.md`).
//!
//! The golden fixtures in `contracts/inference/v1/examples` parse with these types and
//! round-trip exactly; this crate's tests enforce it.
//!
//! * Requests ([`AnalyzeRequest`], [`EvidenceInput`]) serialize exactly like the fixtures.
//! * Responses ([`DetectorList`], [`AnalyzeResponse`], [`Problem`]) ignore unknown fields,
//!   but an unknown enum value or an out-of-range number fails to parse: the Core treats it
//!   as a contract violation. Signal codes are kept as strings here; the orchestrator checks
//!   them against the domain catalog.
//!
//! The wire types are separate from the domain types on purpose, so a domain refactor never
//! changes the wire format by accident. Enums whose wire names are identical to the domain's
//! reuse the domain enum.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use truvia_domain::check::CheckOutcome;
use truvia_domain::engine::{AssuranceLevel, Confidence, EngineKind, RiskScore};
use truvia_domain::evidence::{EvidenceKind, EvidenceRef, EvidenceRole, EvidenceUri, Sha256Digest};
use truvia_domain::signal::Severity;

/// The payload format of a piece of evidence (`image`, `video`, `audio`, `document`,
/// `device_telemetry`, `challenge_response`): the domain's [`EvidenceKind`].
pub type InputKind = EvidenceKind;

/// Maximum number of inputs per analyze request.
pub const MAX_INPUTS: usize = 16;
/// Maximum number of signals per analyze response.
pub const MAX_SIGNALS: usize = 50;
/// Maximum detector name length.
pub const MAX_DETECTOR_NAME_LEN: usize = 64;

/// Whether `name` is a valid detector name: `^[a-z0-9][a-z0-9._-]{0,63}$`.
#[must_use]
pub fn is_valid_detector_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let valid_first = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    valid_first
        && name.len() <= MAX_DETECTOR_NAME_LEN
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `GET /v1/detectors`: the detectors the service offers (may be empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorList {
    /// The detectors.
    pub detectors: Vec<Detector>,
}

impl DetectorList {
    /// The detector named `name`, if offered.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&Detector> {
        self.detectors.iter().find(|detector| detector.name == name)
    }
}

/// One detector of a [`DetectorList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detector {
    /// Name, `^[a-z0-9][a-z0-9._-]{0,63}$`.
    pub name: String,
    /// Implementation version, at most 64 characters.
    pub version: String,
    /// The engine kind it implements.
    pub engine_kind: EngineKind,
    /// The input kinds it accepts.
    pub accepted_inputs: Vec<InputKind>,
    /// Whether it can run.
    pub status: DetectorStatus,
}

/// A detector's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorStatus {
    /// It can run.
    Available,
    /// It is starting (loading models).
    Loading,
    /// It cannot run.
    Unavailable,
}

impl DetectorStatus {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Loading => "loading",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for DetectorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `POST /v1/analyze` request body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzeRequest {
    /// The detector name.
    pub detector: String,
    /// The engine kind of the check. The service answers `404 detector_not_found` when the
    /// named detector implements another kind.
    pub engine_kind: EngineKind,
    /// The Core's check id (`chk_…`); no tenant data.
    pub correlation_id: String,
    /// 1 to 16 evidence references, by reference only.
    pub inputs: Vec<EvidenceInput>,
    /// The check's typed options, serialized (`{}` in v1).
    #[serde(default)]
    pub options: Map<String, Value>,
}

/// One evidence reference of an [`AnalyzeRequest`]:
/// `{ kind, role, uri, content_type, sha256, size_bytes }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceInput {
    /// Payload format.
    pub kind: InputKind,
    /// Purpose, e.g. `selfie.frame`.
    pub role: EvidenceRole,
    /// `evidence://evd_<32 hex>`.
    pub uri: EvidenceUri,
    /// Media type as received.
    pub content_type: String,
    /// SHA-256 of the bytes as received, 64 lowercase hex characters.
    pub sha256: Sha256Digest,
    /// Size of the bytes as received.
    pub size_bytes: u64,
}

impl From<&EvidenceRef> for EvidenceInput {
    fn from(evidence: &EvidenceRef) -> Self {
        Self {
            kind: evidence.kind(),
            role: evidence.role(),
            uri: evidence.uri(),
            content_type: evidence.content_type().to_owned(),
            sha256: evidence.sha256(),
            size_bytes: evidence.size_bytes(),
        }
    }
}

/// `POST /v1/analyze` success body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalyzeResponse {
    /// Echoed from the request; the Core rejects a mismatch.
    pub correlation_id: String,
    /// The implementation that actually ran; the Core rejects a name or engine kind
    /// mismatch.
    pub detector: DetectorRef,
    /// The outcome.
    pub outcome: CheckOutcome,
    /// Risk score in [0, 1], or null.
    pub risk_score: Option<RiskScore>,
    /// Confidence in [0, 1], or null.
    pub confidence: Option<Confidence>,
    /// Assurance contributed if the outcome is `pass`.
    pub assurance: AssuranceLevel,
    /// At most 50 signals.
    pub signals: Vec<Signal>,
    /// Detector run time.
    pub duration_ms: u64,
}

/// The `detector` of an [`AnalyzeResponse`]: `{ name, version, engine_kind }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorRef {
    /// Detector name.
    pub name: String,
    /// Implementation version, at most 64 characters, no U+0000.
    pub version: String,
    /// The engine kind the detector implements; the Core rejects one that differs from the
    /// request's.
    pub engine_kind: EngineKind,
}

/// One signal of an [`AnalyzeResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signal {
    /// Signal code; must be in the Core's catalog (checked by the orchestrator).
    pub code: String,
    /// Severity.
    pub severity: Severity,
    /// Confidence in [0, 1], or null.
    pub confidence: Option<Confidence>,
}

/// RFC 9457 problem details, the body of every error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// `urn:truvia:problem:<code>`.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// Title.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// Machine-readable code, e.g. `detector_not_found`.
    pub code: String,
    /// Human-readable detail. May name request values: never log it.
    pub detail: String,
    /// The request id the service used.
    pub request_id: String,
    /// Field errors, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<ProblemFieldError>>,
}

/// One entry of [`Problem::errors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemFieldError {
    /// Field path, e.g. `inputs[0].kind`.
    pub field: String,
    /// Machine-readable code.
    pub code: String,
    /// Message; never echoes submitted values.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_names_follow_the_contract_pattern() {
        for valid in ["face-liveness", "a", "0", "doc.v1_beta", &"d".repeat(64)] {
            assert!(is_valid_detector_name(valid), "{valid}");
        }
        for invalid in ["", "-x", ".x", "Face", "a:b", "a b", "ü", &"d".repeat(65)] {
            assert!(!is_valid_detector_name(invalid), "{invalid}");
        }
    }

    #[test]
    fn detector_statuses_use_wire_names() {
        for status in [
            DetectorStatus::Available,
            DetectorStatus::Loading,
            DetectorStatus::Unavailable,
        ] {
            assert_eq!(
                serde_json::to_value(status).unwrap(),
                Value::String(status.to_string())
            );
        }
    }
}
