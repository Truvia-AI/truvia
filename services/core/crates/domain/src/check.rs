//! Checks and their results (docs/architecture.md §5.7).
//!
//! A session has one check per policy check, identified by the policy's [`CheckKey`]. Results
//! contain normalized assessments only: never media, templates, embeddings or document fields.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use crate::engine::{AssuranceLevel, Confidence, EngineKind, ProviderRef, RiskScore};
use crate::ids::CheckId;
use crate::signal::Signal;

/// A check's key within a policy: `^[a-z][a-z0-9_]{0,39}$`, unique per policy, defaulting to
/// the engine kind's name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheckKey(String);

/// A string is not a valid check key. The input is not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("check key must match ^[a-z][a-z0-9_]{{0,39}}$")]
pub struct InvalidCheckKey;

impl CheckKey {
    /// Maximum length in characters.
    pub const MAX_LEN: usize = 40;

    /// Validates a key.
    pub fn parse(value: &str) -> Result<Self, InvalidCheckKey> {
        let mut bytes = value.bytes();
        let valid_first = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
        let valid_rest = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid_first && valid_rest && value.len() <= Self::MAX_LEN {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidCheckKey)
        }
    }

    /// The default key for a check of `kind`: the kind's wire name.
    #[must_use]
    pub fn default_for(kind: EngineKind) -> Self {
        Self(kind.as_str().to_owned())
    }

    /// The key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<EngineKind> for CheckKey {
    fn from(kind: EngineKind) -> Self {
        Self::default_for(kind)
    }
}

impl fmt::Display for CheckKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for CheckKey {
    type Err = InvalidCheckKey;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Serialize for CheckKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CheckKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

wire_enum! {
    /// Persisted check status.
    pub enum CheckStatus {
        /// Created with the session; not dispatched (yet).
        Pending => "pending",
        /// Dispatched to an engine.
        Running => "running",
        /// The engine returned an assessment.
        Completed => "completed",
        /// The check failed to run.
        Errored => "errored",
    }
}

wire_enum! {
    /// An engine's assessment. Engines return `inconclusive` rather than a low-confidence
    /// `pass` or `fail`.
    pub enum CheckOutcome {
        /// The evidence supports the claim.
        Pass => "pass",
        /// The evidence contradicts the claim.
        Fail => "fail",
        /// The evidence does not allow a confident assessment.
        Inconclusive => "inconclusive",
    }
}

wire_enum! {
    /// Why a check failed to run.
    pub enum CheckErrorKind {
        /// No engine is bound, or the provider reported itself unavailable.
        EngineUnavailable => "engine_unavailable",
        /// The engine did not answer within the engine (or processing) timeout.
        Timeout => "timeout",
        /// Client-supplied evidence is missing or malformed.
        InvalidEvidence => "invalid_evidence",
        /// The engine failed, or violated the engine contract.
        EngineError => "engine_error",
    }
}

/// A completed check's normalized assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// The engine's outcome.
    pub outcome: CheckOutcome,
    /// Calibrated risk score, if the engine reports one.
    #[serde(default)]
    pub risk_score: Option<RiskScore>,
    /// Confidence in the outcome; recorded, not evaluated by evaluator v1.
    #[serde(default)]
    pub confidence: Option<Confidence>,
    /// Assurance contributed if `outcome = pass`; at most the engine kind's ceiling.
    pub assurance: AssuranceLevel,
    /// Catalogued signals; at most [`CheckResult::MAX_SIGNALS`].
    #[serde(default)]
    pub signals: Vec<Signal>,
    /// The implementation that actually ran (from the assessment, never the descriptor).
    pub provider: ProviderRef,
    /// When the result was recorded.
    #[serde(with = "time::serde::rfc3339")]
    pub completed_at: OffsetDateTime,
}

/// A result violates the engine contract for its engine kind; it becomes `engine_error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckResultError {
    /// The assurance exceeds the engine kind's ceiling.
    #[error("assurance exceeds the engine kind's ceiling")]
    AssuranceAboveCeiling,
    /// More than [`CheckResult::MAX_SIGNALS`] signals.
    #[error("too many signals")]
    TooManySignals,
}

impl CheckResult {
    /// Maximum number of signals per result.
    pub const MAX_SIGNALS: usize = 50;

    /// Checks the rules that depend on the engine kind. Score ranges, signal codes and the
    /// provider id are already guaranteed by their types.
    pub fn validate_for(&self, kind: EngineKind) -> Result<(), CheckResultError> {
        if self.assurance > kind.max_assurance() {
            return Err(CheckResultError::AssuranceAboveCeiling);
        }
        if self.signals.len() > Self::MAX_SIGNALS {
            return Err(CheckResultError::TooManySignals);
        }
        Ok(())
    }
}

/// A check's state as the evaluator sees it.
///
/// Serialized (e.g. in a decision's `evaluated_checks` snapshot) as `{"status": "pending"}`,
/// `{"status": "running"}`, `{"status": "completed", "result": {…}}` or
/// `{"status": "errored", "error": "timeout"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "CheckStateRepr", into = "CheckStateRepr")]
pub enum CheckState {
    /// Not dispatched; reads as `check_missing` when required.
    Pending,
    /// Dispatched, no result yet; reads as `check_missing` when required.
    Running,
    /// The engine returned an assessment.
    Completed(CheckResult),
    /// The check failed to run.
    Errored(CheckErrorKind),
}

impl CheckState {
    /// The persisted status corresponding to this state.
    #[must_use]
    pub const fn status(&self) -> CheckStatus {
        match self {
            Self::Pending => CheckStatus::Pending,
            Self::Running => CheckStatus::Running,
            Self::Completed(_) => CheckStatus::Completed,
            Self::Errored(_) => CheckStatus::Errored,
        }
    }

    /// The result, if completed.
    #[must_use]
    pub const fn result(&self) -> Option<&CheckResult> {
        match self {
            Self::Completed(result) => Some(result),
            _ => None,
        }
    }

    /// The error, if errored.
    #[must_use]
    pub const fn error(&self) -> Option<CheckErrorKind> {
        match self {
            Self::Errored(error) => Some(*error),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum CheckStateRepr {
    Pending,
    Running,
    Completed { result: CheckResult },
    Errored { error: CheckErrorKind },
}

impl From<CheckStateRepr> for CheckState {
    fn from(repr: CheckStateRepr) -> Self {
        match repr {
            CheckStateRepr::Pending => Self::Pending,
            CheckStateRepr::Running => Self::Running,
            CheckStateRepr::Completed { result } => Self::Completed(result),
            CheckStateRepr::Errored { error } => Self::Errored(error),
        }
    }
}

impl From<CheckState> for CheckStateRepr {
    fn from(state: CheckState) -> Self {
        match state {
            CheckState::Pending => Self::Pending,
            CheckState::Running => Self::Running,
            CheckState::Completed(result) => Self::Completed { result },
            CheckState::Errored(error) => Self::Errored { error },
        }
    }
}

/// The evaluator's input for one check: `{ check_id, key, engine, state }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckEvaluation {
    /// The session check's id.
    pub check_id: CheckId,
    /// The policy check key it belongs to.
    pub key: CheckKey,
    /// The policy check's engine kind.
    pub engine: EngineKind,
    /// Its state.
    pub state: CheckState,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::engine::ProviderId;
    use crate::signal::{Severity, SignalCode};

    fn result(assurance: AssuranceLevel, signals: usize) -> CheckResult {
        let signal = Signal {
            code: SignalCode::parse("face.single_face_present").unwrap(),
            severity: Severity::Info,
            confidence: None,
        };
        CheckResult {
            outcome: CheckOutcome::Pass,
            risk_score: Some(RiskScore::new(0.08).unwrap()),
            confidence: Some(Confidence::new(0.93).unwrap()),
            assurance,
            signals: vec![signal; signals],
            provider: ProviderRef::new(
                ProviderId::parse("inference:face-liveness").unwrap(),
                "0.0.0-example",
            )
            .unwrap(),
            completed_at: OffsetDateTime::from_unix_timestamp(1_797_069_899).unwrap(),
        }
    }

    #[test]
    fn check_key_follows_the_documented_pattern() {
        for valid in [
            "liveness",
            "a",
            "face_liveness",
            "c2",
            &format!("a{}", "b".repeat(39)),
        ] {
            assert_eq!(CheckKey::parse(valid).unwrap().as_str(), valid);
        }
        for invalid in [
            "",
            "Liveness",
            "1check",
            "_x",
            "has-dash",
            "has space",
            "dot.ted",
            &format!("a{}", "b".repeat(40)),
        ] {
            assert_eq!(CheckKey::parse(invalid), Err(InvalidCheckKey), "{invalid}");
        }
    }

    #[test]
    fn default_keys_are_engine_kind_names_and_valid() {
        for kind in EngineKind::ALL {
            let key = CheckKey::default_for(*kind);
            assert_eq!(key.as_str(), kind.as_str());
            assert_eq!(CheckKey::parse(key.as_str()).unwrap(), key);
            assert_eq!(CheckKey::from(*kind), key);
        }
    }

    #[test]
    fn check_key_serde_validates() {
        let key: CheckKey = serde_json::from_value(json!("device")).unwrap();
        assert_eq!(serde_json::to_value(&key).unwrap(), json!("device"));
        assert_eq!(key.to_string(), "device");
        assert_eq!("device".parse::<CheckKey>().unwrap(), key);
        assert!(serde_json::from_value::<CheckKey>(json!("Device")).is_err());
    }

    #[test]
    fn enums_use_documented_wire_names() {
        let statuses: Vec<_> = CheckStatus::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(statuses, ["pending", "running", "completed", "errored"]);
        let outcomes: Vec<_> = CheckOutcome::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(outcomes, ["pass", "fail", "inconclusive"]);
        let errors: Vec<_> = CheckErrorKind::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            errors,
            [
                "engine_unavailable",
                "timeout",
                "invalid_evidence",
                "engine_error"
            ]
        );
    }

    #[test]
    fn validate_for_enforces_the_ceiling_and_signal_limit() {
        assert_eq!(
            result(AssuranceLevel::Substantial, 1).validate_for(EngineKind::FaceLiveness),
            Ok(())
        );
        assert_eq!(
            result(AssuranceLevel::High, 1).validate_for(EngineKind::FaceLiveness),
            Err(CheckResultError::AssuranceAboveCeiling)
        );
        assert_eq!(
            result(AssuranceLevel::Low, 0).validate_for(EngineKind::BotDevice),
            Err(CheckResultError::AssuranceAboveCeiling)
        );
        assert_eq!(
            result(AssuranceLevel::Low, 0).validate_for(EngineKind::Challenge),
            Ok(())
        );
        assert_eq!(
            result(AssuranceLevel::None, 50).validate_for(EngineKind::Media),
            Ok(())
        );
        assert_eq!(
            result(AssuranceLevel::None, 51).validate_for(EngineKind::Media),
            Err(CheckResultError::TooManySignals)
        );
    }

    #[test]
    fn result_serializes_like_the_api_example() {
        let value = serde_json::to_value(result(AssuranceLevel::Substantial, 1)).unwrap();
        assert_eq!(
            value,
            json!({
                "outcome": "pass",
                "risk_score": 0.08,
                "confidence": 0.93,
                "assurance": "substantial",
                "signals": [{"code": "face.single_face_present", "severity": "info", "confidence": null}],
                "provider": {"id": "inference:face-liveness", "version": "0.0.0-example"},
                "completed_at": "2026-12-12T10:04:59Z"
            })
        );
        let back: CheckResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result(AssuranceLevel::Substantial, 1));
    }

    #[test]
    fn check_state_has_a_tagged_representation() {
        let cases = [
            (CheckState::Pending, json!({"status": "pending"})),
            (CheckState::Running, json!({"status": "running"})),
            (
                CheckState::Errored(CheckErrorKind::Timeout),
                json!({"status": "errored", "error": "timeout"}),
            ),
        ];
        for (state, expected) in cases {
            assert_eq!(serde_json::to_value(&state).unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<CheckState>(expected).unwrap(),
                state
            );
        }
        let completed = CheckState::Completed(result(AssuranceLevel::Low, 0));
        let value = serde_json::to_value(&completed).unwrap();
        assert_eq!(value["status"], "completed");
        assert_eq!(value["result"]["outcome"], "pass");
        assert_eq!(
            serde_json::from_value::<CheckState>(value).unwrap(),
            completed
        );
        assert!(serde_json::from_value::<CheckState>(json!({"status": "done"})).is_err());
    }

    #[test]
    fn check_state_accessors() {
        let completed = CheckState::Completed(result(AssuranceLevel::Low, 0));
        assert_eq!(completed.status(), CheckStatus::Completed);
        assert!(completed.result().is_some());
        assert_eq!(completed.error(), None);
        let errored = CheckState::Errored(CheckErrorKind::EngineUnavailable);
        assert_eq!(errored.status(), CheckStatus::Errored);
        assert_eq!(errored.error(), Some(CheckErrorKind::EngineUnavailable));
        assert!(errored.result().is_none());
        assert_eq!(CheckState::Pending.status(), CheckStatus::Pending);
        assert_eq!(CheckState::Running.status(), CheckStatus::Running);
    }

    #[test]
    fn evaluation_round_trips() {
        let evaluation = CheckEvaluation {
            check_id: CheckId::new(),
            key: CheckKey::parse("liveness").unwrap(),
            engine: EngineKind::FaceLiveness,
            state: CheckState::Errored(CheckErrorKind::EngineUnavailable),
        };
        let value = serde_json::to_value(&evaluation).unwrap();
        assert_eq!(
            value["state"],
            json!({"status": "errored", "error": "engine_unavailable"})
        );
        assert_eq!(
            serde_json::from_value::<CheckEvaluation>(value).unwrap(),
            evaluation
        );
    }
}
