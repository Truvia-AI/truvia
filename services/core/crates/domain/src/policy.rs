//! Policies (docs/architecture.md §5.5).
//!
//! A policy version is immutable data: which checks to run and how to turn their results into
//! a decision. Two forms exist:
//!
//! * [`PolicySpecInput`]: what the API accepts (`spec` in `POST /v1/policies`). Optional
//!   fields may be omitted and unknown fields are rejected.
//! * [`PolicySpec`]: the fully expanded form, produced by [`PolicySpecInput::expand`], stored
//!   in `policy_versions.spec`, returned by the API and consumed by the evaluator, which
//!   never applies defaults.
//!
//! Compatibility rule: a new field, including any new check option, must default to the
//! behavior that existed before it was introduced.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::Duration;

use crate::check::CheckKey;
use crate::decision::DecisionOutcome;
use crate::engine::{AssuranceLevel, EngineKind};
use crate::errors::{FieldError, FieldErrorCode};

/// Maximum number of checks per policy.
pub const MAX_CHECKS: usize = 8;
/// Default `decision.review_threshold`.
pub const DEFAULT_REVIEW_THRESHOLD: f64 = 0.5;
/// Minimum `session.ttl_seconds`.
pub const MIN_TTL_SECONDS: u32 = 300;
/// Maximum `session.ttl_seconds`.
pub const MAX_TTL_SECONDS: u32 = 86_400;
/// Default `session.ttl_seconds`.
pub const DEFAULT_TTL_SECONDS: u32 = 1_800;
/// Minimum `session.data_retention_days`.
pub const MIN_DATA_RETENTION_DAYS: u32 = 1;
/// Maximum `session.data_retention_days`.
pub const MAX_DATA_RETENTION_DAYS: u32 = 365;
/// Default `session.data_retention_days`.
pub const DEFAULT_DATA_RETENTION_DAYS: u32 = 30;

wire_enum! {
    /// Candidate outcome for a required check that completed with `fail`.
    #[derive(Default)]
    pub enum OnCheckFailed {
        /// `rejected` (default).
        #[default]
        Reject => "reject",
        /// `review_required`.
        Review => "review",
    }
}

wire_enum! {
    /// Candidate outcome for a required check that completed with `inconclusive`.
    #[derive(Default)]
    pub enum OnCheckInconclusive {
        /// `review_required` (default).
        #[default]
        Review => "review",
        /// `rejected`.
        Reject => "reject",
        /// `unable_to_verify`.
        UnableToVerify => "unable_to_verify",
    }
}

wire_enum! {
    /// Candidate outcome for a required check whose engine is unavailable.
    #[derive(Default)]
    pub enum OnEngineUnavailable {
        /// `unable_to_verify` (default).
        #[default]
        UnableToVerify => "unable_to_verify",
        /// `review_required`.
        Review => "review",
    }
}

impl OnCheckFailed {
    /// The decision outcome this setting maps to.
    #[must_use]
    pub const fn outcome(self) -> DecisionOutcome {
        match self {
            Self::Reject => DecisionOutcome::Rejected,
            Self::Review => DecisionOutcome::ReviewRequired,
        }
    }
}

impl OnCheckInconclusive {
    /// The decision outcome this setting maps to.
    #[must_use]
    pub const fn outcome(self) -> DecisionOutcome {
        match self {
            Self::Review => DecisionOutcome::ReviewRequired,
            Self::Reject => DecisionOutcome::Rejected,
            Self::UnableToVerify => DecisionOutcome::UnableToVerify,
        }
    }
}

impl OnEngineUnavailable {
    /// The decision outcome this setting maps to.
    #[must_use]
    pub const fn outcome(self) -> DecisionOutcome {
        match self {
            Self::UnableToVerify => DecisionOutcome::UnableToVerify,
            Self::Review => DecisionOutcome::ReviewRequired,
        }
    }
}

/// How check results become a decision. Missing fields take their documented defaults.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecisionRules {
    /// Risk score at or above which a check raises the outcome to `review_required`:
    /// `0 < x ≤ 1`, default 0.5.
    pub review_threshold: f64,
    /// Risk score at or above which a **required** check rejects. `None` (default) means
    /// risk never auto-rejects; otherwise `review_threshold ≤ x ≤ 1`.
    pub reject_threshold: Option<f64>,
    /// Required check completed with `fail`; default `reject`.
    pub on_check_failed: OnCheckFailed,
    /// Required check completed with `inconclusive`; default `review`.
    pub on_check_inconclusive: OnCheckInconclusive,
    /// Required check's engine unavailable; default `unable_to_verify`.
    pub on_engine_unavailable: OnEngineUnavailable,
    /// Minimum assurance for `verified`; default `low`. Must not exceed the highest ceiling
    /// among the required checks' engine kinds.
    pub min_assurance: AssuranceLevel,
}

impl Default for DecisionRules {
    fn default() -> Self {
        Self {
            review_threshold: DEFAULT_REVIEW_THRESHOLD,
            reject_threshold: None,
            on_check_failed: OnCheckFailed::default(),
            on_check_inconclusive: OnCheckInconclusive::default(),
            on_engine_unavailable: OnEngineUnavailable::default(),
            min_assurance: AssuranceLevel::Low,
        }
    }
}

/// Session lifetime settings. Missing fields take their documented defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionSettings {
    /// Session lifetime: 300 to 86400 seconds, default 1800.
    pub ttl_seconds: u32,
    /// Days after `expires_at` before the session is purged: 1 to 365, default 30.
    pub data_retention_days: u32,
}

impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_TTL_SECONDS,
            data_retention_days: DEFAULT_DATA_RETENTION_DAYS,
        }
    }
}

impl SessionSettings {
    /// The session lifetime (`expires_at = created_at + ttl`).
    #[must_use]
    pub fn ttl(&self) -> Duration {
        Duration::seconds(i64::from(self.ttl_seconds))
    }

    /// The retention period (`purge_after = expires_at + data_retention`).
    #[must_use]
    pub fn data_retention(&self) -> Duration {
        Duration::days(i64::from(self.data_retention_days))
    }
}

macro_rules! empty_options {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {
        $(
            $(#[$meta])*
            ///
            /// The v0.1 schema is empty: only `{}` is accepted.
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
            #[serde(deny_unknown_fields)]
            pub struct $name {}
        )+
    };
}

empty_options!(
    /// Options for `face_liveness` checks.
    FaceLivenessOptions,
    /// Options for `document` checks.
    DocumentOptions,
    /// Options for `voice` checks.
    VoiceOptions,
    /// Options for `media` checks.
    MediaOptions,
    /// Options for `bot_device` checks.
    BotDeviceOptions,
    /// Options for `challenge` checks.
    ChallengeOptions,
);

/// Provider-neutral check options, typed per engine kind. Provider settings and credentials
/// belong to the provider binding, never to a policy.
///
/// Serializes as the variant's object (`{}` today). It has no standalone `Deserialize`: the
/// engine kind decides the schema, so options are parsed with [`CheckOptions::from_json`] or
/// as part of a [`CheckSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum CheckOptions {
    /// `face_liveness`.
    FaceLiveness(FaceLivenessOptions),
    /// `document`.
    Document(DocumentOptions),
    /// `voice`.
    Voice(VoiceOptions),
    /// `media`.
    Media(MediaOptions),
    /// `bot_device`.
    BotDevice(BotDeviceOptions),
    /// `challenge`.
    Challenge(ChallengeOptions),
}

impl CheckOptions {
    /// The defaults for `kind`.
    #[must_use]
    pub const fn default_for(kind: EngineKind) -> Self {
        match kind {
            EngineKind::FaceLiveness => Self::FaceLiveness(FaceLivenessOptions {}),
            EngineKind::Document => Self::Document(DocumentOptions {}),
            EngineKind::Voice => Self::Voice(VoiceOptions {}),
            EngineKind::Media => Self::Media(MediaOptions {}),
            EngineKind::BotDevice => Self::BotDevice(BotDeviceOptions {}),
            EngineKind::Challenge => Self::Challenge(ChallengeOptions {}),
        }
    }

    /// The engine kind these options belong to.
    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        match self {
            Self::FaceLiveness(_) => EngineKind::FaceLiveness,
            Self::Document(_) => EngineKind::Document,
            Self::Voice(_) => EngineKind::Voice,
            Self::Media(_) => EngineKind::Media,
            Self::BotDevice(_) => EngineKind::BotDevice,
            Self::Challenge(_) => EngineKind::Challenge,
        }
    }

    /// Parses an options object for `kind`. Errors are reported at `{field}.<name>` (for
    /// example `spec.checks[0].options.mode`), or at `{field}` when the name is not a plain
    /// identifier, so arbitrary input is never echoed.
    pub fn from_json(
        kind: EngineKind,
        options: &Map<String, Value>,
        field: &str,
    ) -> Result<Self, Vec<FieldError>> {
        match kind {
            EngineKind::FaceLiveness => parse_options(options, field).map(Self::FaceLiveness),
            EngineKind::Document => parse_options(options, field).map(Self::Document),
            EngineKind::Voice => parse_options(options, field).map(Self::Voice),
            EngineKind::Media => parse_options(options, field).map(Self::Media),
            EngineKind::BotDevice => parse_options(options, field).map(Self::BotDevice),
            EngineKind::Challenge => parse_options(options, field).map(Self::Challenge),
        }
    }
}

/// Parses one options struct, attributing errors to individual option names.
///
/// Each entry is first deserialized on its own. That works for every options struct because
/// the compatibility rule gives every option a default, so a single field is always a complete
/// object.
fn parse_options<T: DeserializeOwned>(
    options: &Map<String, Value>,
    field: &str,
) -> Result<T, Vec<FieldError>> {
    let mut errors = Vec::new();
    for (name, value) in options {
        let single = Map::from_iter([(name.clone(), value.clone())]);
        if let Err(error) = serde_json::from_value::<T>(Value::Object(single)) {
            let path = if is_plain_identifier(name) {
                format!("{field}.{name}")
            } else {
                field.to_owned()
            };
            // serde reports unknown fields as "unknown field `name`, …".
            if error.to_string().starts_with("unknown field") {
                errors.push(FieldError::new(
                    path,
                    FieldErrorCode::UnknownField,
                    "is not an option of this engine kind",
                ));
            } else {
                errors.push(FieldError::new(
                    path,
                    FieldErrorCode::InvalidValue,
                    "has an invalid value",
                ));
            }
        }
    }
    errors.dedup();
    if !errors.is_empty() {
        return Err(errors);
    }
    serde_json::from_value(Value::Object(options.clone())).map_err(|_| {
        vec![FieldError::new(
            field,
            FieldErrorCode::InvalidValue,
            "is not valid for this engine kind",
        )]
    })
}

fn is_plain_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

const fn default_required() -> bool {
    true
}

/// A check entry as accepted by the API. Only `engine` is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSpecInput {
    /// Optional key, `^[a-z][a-z0-9_]{0,39}$`; defaults to the engine kind's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The engine kind.
    pub engine: EngineKind,
    /// Whether the check must pass for `verified`; default `true`.
    #[serde(default = "default_required")]
    pub required: bool,
    /// Options for the engine kind; default `{}`.
    #[serde(default)]
    pub options: Map<String, Value>,
}

impl CheckSpecInput {
    /// A required check of `engine` with every other field defaulted.
    #[must_use]
    pub fn new(engine: EngineKind) -> Self {
        Self {
            key: None,
            engine,
            required: true,
            options: Map::new(),
        }
    }
}

/// A policy spec as accepted by the API. `decision` and `session` may be omitted, as may
/// any of their fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpecInput {
    /// 1 to 8 checks, at least one required.
    #[serde(default)]
    pub checks: Vec<CheckSpecInput>,
    /// Decision rules.
    #[serde(default)]
    pub decision: DecisionRules,
    /// Session settings.
    #[serde(default)]
    pub session: SessionSettings,
}

/// A fully expanded check entry: `{ key, engine, required, options }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CheckSpecRepr")]
pub struct CheckSpec {
    /// Key, unique within the policy; the identity of the check.
    pub key: CheckKey,
    /// Engine kind.
    pub engine: EngineKind,
    /// Whether the check must pass for `verified`.
    pub required: bool,
    /// Options; their variant must match `engine`.
    pub options: CheckOptions,
}

impl CheckSpec {
    /// A required check of `engine` with the default key and options.
    #[must_use]
    pub fn new(engine: EngineKind) -> Self {
        Self {
            key: CheckKey::default_for(engine),
            engine,
            required: true,
            options: CheckOptions::default_for(engine),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckSpecRepr {
    key: CheckKey,
    engine: EngineKind,
    required: bool,
    options: Map<String, Value>,
}

impl TryFrom<CheckSpecRepr> for CheckSpec {
    type Error = FieldError;

    fn try_from(repr: CheckSpecRepr) -> Result<Self, Self::Error> {
        let options =
            CheckOptions::from_json(repr.engine, &repr.options, "options").map_err(|errors| {
                errors.into_iter().next().unwrap_or_else(|| {
                    FieldError::new("options", FieldErrorCode::InvalidValue, "is invalid")
                })
            })?;
        Ok(Self {
            key: repr.key,
            engine: repr.engine,
            required: repr.required,
            options,
        })
    }
}

/// A fully expanded, validated policy spec, as stored in `policy_versions.spec`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    /// The checks, in policy order.
    pub checks: Vec<CheckSpec>,
    /// Decision rules.
    pub decision: DecisionRules,
    /// Session settings.
    pub session: SessionSettings,
}

impl PolicySpec {
    /// Validates an expanded spec against every rule of docs/architecture.md §5.5.
    pub fn validate(&self) -> Result<(), Vec<FieldError>> {
        let mut errors = Vec::new();
        for (index, check) in self.checks.iter().enumerate() {
            if check.options.kind() != check.engine {
                errors.push(FieldError::new(
                    format!("spec.checks[{index}].options"),
                    FieldErrorCode::InvalidValue,
                    "does not belong to the check's engine kind",
                ));
            }
        }
        let views: Vec<_> = self
            .checks
            .iter()
            .map(|check| CheckView {
                key: Some(&check.key),
                engine: check.engine,
                required: check.required,
            })
            .collect();
        validate_rules(&views, &self.decision, &self.session, &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// The check with `key`, if any.
    #[must_use]
    pub fn check(&self, key: &CheckKey) -> Option<&CheckSpec> {
        self.checks.iter().find(|check| &check.key == key)
    }
}

impl PolicySpecInput {
    /// Validates the input and materializes every default (key, required, options, decision
    /// rules, session settings), returning the spec to store. Reports every error found.
    pub fn expand(&self) -> Result<PolicySpec, Vec<FieldError>> {
        let mut errors = Vec::new();
        let mut parsed = Vec::with_capacity(self.checks.len());
        for (index, input) in self.checks.iter().enumerate() {
            let key = match &input.key {
                None => Some(CheckKey::default_for(input.engine)),
                Some(raw) => CheckKey::parse(raw)
                    .map_err(|_| {
                        errors.push(FieldError::new(
                            format!("spec.checks[{index}].key"),
                            FieldErrorCode::InvalidFormat,
                            "must match ^[a-z][a-z0-9_]{0,39}$",
                        ));
                    })
                    .ok(),
            };
            let field = format!("spec.checks[{index}].options");
            let options = CheckOptions::from_json(input.engine, &input.options, &field)
                .map_err(|mut option_errors| errors.append(&mut option_errors))
                .ok();
            parsed.push((key, input.engine, input.required, options));
        }

        let views: Vec<_> = parsed
            .iter()
            .map(|(key, engine, required, _)| CheckView {
                key: key.as_ref(),
                engine: *engine,
                required: *required,
            })
            .collect();
        validate_rules(&views, &self.decision, &self.session, &mut errors);

        // Every `None` above recorded an error, so `checks` is `Some` whenever `errors` is
        // empty.
        let checks: Option<Vec<CheckSpec>> = parsed
            .into_iter()
            .map(|(key, engine, required, options)| {
                Some(CheckSpec {
                    key: key?,
                    engine,
                    required,
                    options: options?,
                })
            })
            .collect();
        match checks {
            Some(checks) if errors.is_empty() => Ok(PolicySpec {
                checks,
                decision: self.decision,
                session: self.session,
            }),
            _ => Err(errors),
        }
    }
}

/// What the spec-level rules need to know about a check. `key` is `None` when the submitted
/// key was invalid (already reported).
struct CheckView<'a> {
    key: Option<&'a CheckKey>,
    engine: EngineKind,
    required: bool,
}

fn validate_rules(
    checks: &[CheckView<'_>],
    decision: &DecisionRules,
    session: &SessionSettings,
    errors: &mut Vec<FieldError>,
) {
    if checks.is_empty() {
        errors.push(FieldError::new(
            "spec.checks",
            FieldErrorCode::TooFew,
            "must contain at least 1 check",
        ));
    } else if checks.len() > MAX_CHECKS {
        errors.push(FieldError::new(
            "spec.checks",
            FieldErrorCode::TooMany,
            "must contain at most 8 checks",
        ));
    }
    if !checks.is_empty() && !checks.iter().any(|check| check.required) {
        errors.push(FieldError::new(
            "spec.checks",
            FieldErrorCode::NoRequiredCheck,
            "at least one check must be required",
        ));
    }
    for (index, check) in checks.iter().enumerate() {
        let earlier = &checks[..index];
        if let Some(key) = check.key
            && earlier.iter().any(|other| other.key == Some(key))
        {
            errors.push(FieldError::new(
                format!("spec.checks[{index}].key"),
                FieldErrorCode::Duplicate,
                "must be unique within the policy",
            ));
        }
        if earlier.iter().any(|other| other.engine == check.engine) {
            errors.push(FieldError::new(
                format!("spec.checks[{index}].engine"),
                FieldErrorCode::Duplicate,
                "each engine kind may appear only once per policy",
            ));
        }
    }

    let review = decision.review_threshold;
    let review_valid = review.is_finite() && review > 0.0 && review <= 1.0;
    if !review_valid {
        errors.push(FieldError::new(
            "spec.decision.review_threshold",
            FieldErrorCode::OutOfRange,
            "must be greater than 0 and at most 1",
        ));
    }
    if let Some(reject) = decision.reject_threshold {
        let above_lower_bound = if review_valid {
            reject >= review
        } else {
            reject > 0.0
        };
        if !(reject.is_finite() && above_lower_bound && reject <= 1.0) {
            errors.push(FieldError::new(
                "spec.decision.reject_threshold",
                FieldErrorCode::OutOfRange,
                "must be null, or at least review_threshold and at most 1",
            ));
        }
    }
    let ceiling = checks
        .iter()
        .filter(|check| check.required)
        .map(|check| check.engine.max_assurance())
        .max();
    if let Some(ceiling) = ceiling
        && decision.min_assurance > ceiling
    {
        errors.push(FieldError::new(
            "spec.decision.min_assurance",
            FieldErrorCode::ExceedsAssuranceCeiling,
            format!(
                "must not exceed {ceiling}, the highest max_assurance among the required \
                 checks' engine kinds"
            ),
        ));
    }

    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&session.ttl_seconds) {
        errors.push(FieldError::new(
            "spec.session.ttl_seconds",
            FieldErrorCode::OutOfRange,
            "must be between 300 and 86400",
        ));
    }
    if !(MIN_DATA_RETENTION_DAYS..=MAX_DATA_RETENTION_DAYS).contains(&session.data_retention_days) {
        errors.push(FieldError::new(
            "spec.session.data_retention_days",
            FieldErrorCode::OutOfRange,
            "must be between 1 and 365",
        ));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn input(value: Value) -> PolicySpecInput {
        serde_json::from_value(value).unwrap()
    }

    fn expand_errors(value: Value) -> Vec<(String, FieldErrorCode)> {
        input(value)
            .expand()
            .unwrap_err()
            .into_iter()
            .map(|error| (error.field, error.code))
            .collect()
    }

    fn err(field: &str, code: FieldErrorCode) -> (String, FieldErrorCode) {
        (field.to_owned(), code)
    }

    #[test]
    fn minimal_spec_expands_to_documented_defaults() {
        let spec = input(json!({"checks": [{"engine": "face_liveness"}]}))
            .expand()
            .unwrap();
        assert_eq!(
            serde_json::to_value(&spec).unwrap(),
            json!({
                "checks": [
                    {"key": "face_liveness", "engine": "face_liveness", "required": true, "options": {}}
                ],
                "decision": {
                    "review_threshold": 0.5,
                    "reject_threshold": null,
                    "on_check_failed": "reject",
                    "on_check_inconclusive": "review",
                    "on_engine_unavailable": "unable_to_verify",
                    "min_assurance": "low"
                },
                "session": {"ttl_seconds": 1800, "data_retention_days": 30}
            })
        );
        assert_eq!(spec.validate(), Ok(()));
    }

    #[test]
    fn architecture_example_is_valid_and_round_trips() {
        let value = json!({
            "checks": [
                {"key": "liveness", "engine": "face_liveness", "required": true, "options": {}},
                {"key": "device", "engine": "bot_device", "required": false, "options": {}}
            ],
            "decision": {
                "review_threshold": 0.5,
                "reject_threshold": null,
                "on_check_failed": "reject",
                "on_check_inconclusive": "review",
                "on_engine_unavailable": "unable_to_verify",
                "min_assurance": "low"
            },
            "session": {"ttl_seconds": 1800, "data_retention_days": 30}
        });
        let spec = input(value.clone()).expand().unwrap();
        assert_eq!(serde_json::to_value(&spec).unwrap(), value);
        let stored: PolicySpec = serde_json::from_value(value).unwrap();
        assert_eq!(stored, spec);
        assert_eq!(
            stored
                .check(&CheckKey::parse("device").unwrap())
                .map(|c| c.required),
            Some(false)
        );
        assert!(stored.check(&CheckKey::parse("other").unwrap()).is_none());
    }

    #[test]
    fn explicit_values_are_kept() {
        let spec = input(json!({
            "checks": [{"key": "doc", "engine": "document", "required": true}],
            "decision": {
                "review_threshold": 0.4,
                "reject_threshold": 0.9,
                "on_check_failed": "review",
                "on_check_inconclusive": "unable_to_verify",
                "on_engine_unavailable": "review",
                "min_assurance": "substantial"
            },
            "session": {"ttl_seconds": 300, "data_retention_days": 365}
        }))
        .expand()
        .unwrap();
        assert_eq!(spec.checks[0].key.as_str(), "doc");
        assert_eq!(spec.decision.reject_threshold, Some(0.9));
        assert_eq!(spec.decision.on_check_failed, OnCheckFailed::Review);
        assert_eq!(spec.decision.min_assurance, AssuranceLevel::Substantial);
        assert_eq!(spec.session.ttl(), Duration::seconds(300));
        assert_eq!(spec.session.data_retention(), Duration::days(365));
    }

    #[test]
    fn partial_decision_and_session_take_defaults_for_the_rest() {
        let spec = input(json!({
            "checks": [{"engine": "face_liveness"}],
            "decision": {"review_threshold": 0.7},
            "session": {"ttl_seconds": 600}
        }))
        .expand()
        .unwrap();
        assert_eq!(spec.decision.review_threshold, 0.7);
        assert_eq!(spec.decision.min_assurance, AssuranceLevel::Low);
        assert_eq!(spec.session.ttl_seconds, 600);
        assert_eq!(spec.session.data_retention_days, 30);
    }

    #[test]
    fn requires_between_one_and_eight_checks() {
        assert_eq!(
            expand_errors(json!({"checks": []})),
            vec![err("spec.checks", FieldErrorCode::TooFew)]
        );
        assert_eq!(
            expand_errors(json!({})),
            vec![err("spec.checks", FieldErrorCode::TooFew)]
        );
        let nine: Vec<_> = (0..9)
            .map(|i| json!({"key": format!("k{i}"), "engine": "face_liveness"}))
            .collect();
        let errors = expand_errors(json!({ "checks": nine }));
        assert!(
            errors.contains(&err("spec.checks", FieldErrorCode::TooMany)),
            "{errors:?}"
        );
    }

    #[test]
    fn requires_at_least_one_required_check() {
        assert_eq!(
            expand_errors(json!({
                "checks": [{"engine": "bot_device", "required": false}],
                "decision": {"min_assurance": "none"}
            })),
            vec![err("spec.checks", FieldErrorCode::NoRequiredCheck)]
        );
    }

    #[test]
    fn keys_must_be_unique_and_well_formed() {
        assert_eq!(
            expand_errors(json!({"checks": [
                {"key": "same", "engine": "face_liveness"},
                {"key": "same", "engine": "document"}
            ]})),
            vec![err("spec.checks[1].key", FieldErrorCode::Duplicate)]
        );
        // A default key collides with an explicit one.
        assert_eq!(
            expand_errors(json!({"checks": [
                {"engine": "face_liveness"},
                {"key": "face_liveness", "engine": "document"}
            ]})),
            vec![err("spec.checks[1].key", FieldErrorCode::Duplicate)]
        );
        assert_eq!(
            expand_errors(json!({"checks": [{"key": "Bad-Key", "engine": "face_liveness"}]})),
            vec![err("spec.checks[0].key", FieldErrorCode::InvalidFormat)]
        );
    }

    #[test]
    fn engine_kinds_must_be_unique() {
        assert_eq!(
            expand_errors(json!({"checks": [
                {"key": "a", "engine": "face_liveness"},
                {"key": "b", "engine": "face_liveness"}
            ]})),
            vec![err("spec.checks[1].engine", FieldErrorCode::Duplicate)]
        );
    }

    #[test]
    fn options_are_typed_per_engine_kind() {
        assert_eq!(
            expand_errors(
                json!({"checks": [{"engine": "face_liveness", "options": {"mode": "strict"}}]})
            ),
            vec![err(
                "spec.checks[0].options.mode",
                FieldErrorCode::UnknownField
            )]
        );
        // Names that are not plain identifiers are not echoed into the path.
        assert_eq!(
            expand_errors(json!({"checks": [
                {"engine": "document", "options": {"jane@example.com": 1, "a.b": 2}}
            ]})),
            vec![err("spec.checks[0].options", FieldErrorCode::UnknownField)]
        );
        for kind in EngineKind::ALL {
            let options = Map::from_iter([("x".to_owned(), json!(true))]);
            let errors = CheckOptions::from_json(*kind, &options, "o").unwrap_err();
            assert_eq!(
                errors,
                vec![FieldError::new(
                    "o.x",
                    FieldErrorCode::UnknownField,
                    "is not an option of this engine kind"
                )]
            );
            let parsed = CheckOptions::from_json(*kind, &Map::new(), "o").unwrap();
            assert_eq!(parsed, CheckOptions::default_for(*kind));
            assert_eq!(parsed.kind(), *kind);
            assert_eq!(serde_json::to_value(parsed).unwrap(), json!({}));
        }
    }

    #[test]
    fn thresholds_must_be_in_range() {
        let with_decision = |decision: Value| {
            expand_errors(json!({"checks": [{"engine": "face_liveness"}], "decision": decision}))
        };
        for review in [0.0, -0.1, 1.01] {
            assert_eq!(
                with_decision(json!({"review_threshold": review})),
                vec![err(
                    "spec.decision.review_threshold",
                    FieldErrorCode::OutOfRange
                )],
                "{review}"
            );
        }
        for reject in [0.49, 1.01, 0.0] {
            assert_eq!(
                with_decision(json!({"reject_threshold": reject})),
                vec![err(
                    "spec.decision.reject_threshold",
                    FieldErrorCode::OutOfRange
                )],
                "{reject}"
            );
        }
        // Boundaries are inclusive: review ≤ reject ≤ 1, and review = 1 is allowed.
        assert!(input(json!({"checks": [{"engine": "face_liveness"}], "decision": {"review_threshold": 1.0, "reject_threshold": 1.0}})).expand().is_ok());
        assert!(input(json!({"checks": [{"engine": "face_liveness"}], "decision": {"review_threshold": 0.6, "reject_threshold": 0.6}})).expand().is_ok());
        // When review is itself invalid, reject is only checked against (0, 1].
        assert_eq!(
            with_decision(json!({"review_threshold": 2.0, "reject_threshold": 0.3})),
            vec![err(
                "spec.decision.review_threshold",
                FieldErrorCode::OutOfRange
            )]
        );
    }

    #[test]
    fn non_finite_thresholds_are_rejected() {
        let mut spec = input(json!({"checks": [{"engine": "face_liveness"}]}))
            .expand()
            .unwrap();
        spec.decision.review_threshold = f64::NAN;
        spec.decision.reject_threshold = Some(f64::INFINITY);
        let fields: Vec<_> = spec
            .validate()
            .unwrap_err()
            .into_iter()
            .map(|e| e.field)
            .collect();
        assert_eq!(
            fields,
            [
                "spec.decision.review_threshold",
                "spec.decision.reject_threshold"
            ]
        );
    }

    #[test]
    fn min_assurance_must_not_exceed_required_ceilings() {
        // A bot_device-only policy must set min_assurance: none.
        assert_eq!(
            expand_errors(json!({"checks": [{"engine": "bot_device"}]})),
            vec![err(
                "spec.decision.min_assurance",
                FieldErrorCode::ExceedsAssuranceCeiling
            )]
        );
        assert!(
            input(
                json!({"checks": [{"engine": "bot_device"}], "decision": {"min_assurance": "none"}})
            )
            .expand()
            .is_ok()
        );
        // Only required checks count: an advisory face_liveness does not raise the ceiling.
        assert_eq!(
            expand_errors(json!({
                "checks": [{"engine": "challenge"}, {"engine": "face_liveness", "required": false}],
                "decision": {"min_assurance": "substantial"}
            })),
            vec![err(
                "spec.decision.min_assurance",
                FieldErrorCode::ExceedsAssuranceCeiling
            )]
        );
        assert!(
            input(
                json!({"checks": [{"engine": "challenge"}], "decision": {"min_assurance": "low"}})
            )
            .expand()
            .is_ok()
        );
        // `high` exceeds every kind's ceiling.
        assert_eq!(
            expand_errors(
                json!({"checks": [{"engine": "document"}], "decision": {"min_assurance": "high"}})
            ),
            vec![err(
                "spec.decision.min_assurance",
                FieldErrorCode::ExceedsAssuranceCeiling
            )]
        );
        let message = input(json!({"checks": [{"engine": "bot_device"}]}))
            .expand()
            .unwrap_err()[0]
            .message
            .clone();
        assert!(message.contains("none"), "{message}");
    }

    #[test]
    fn session_settings_must_be_in_range() {
        let with_session = |session: Value| {
            expand_errors(json!({"checks": [{"engine": "face_liveness"}], "session": session}))
        };
        for ttl in [299, 86_401, 0] {
            assert_eq!(
                with_session(json!({"ttl_seconds": ttl})),
                vec![err("spec.session.ttl_seconds", FieldErrorCode::OutOfRange)]
            );
        }
        for days in [0, 366] {
            assert_eq!(
                with_session(json!({"data_retention_days": days})),
                vec![err(
                    "spec.session.data_retention_days",
                    FieldErrorCode::OutOfRange
                )]
            );
        }
        assert!(input(json!({"checks": [{"engine": "face_liveness"}], "session": {"ttl_seconds": 86_400, "data_retention_days": 1}})).expand().is_ok());
    }

    #[test]
    fn every_error_is_reported_at_once() {
        let errors = expand_errors(json!({
            "checks": [
                {"key": "BAD", "engine": "face_liveness", "options": {"mode": 1}},
                {"engine": "face_liveness", "required": false}
            ],
            "decision": {"review_threshold": 0, "min_assurance": "high"},
            "session": {"ttl_seconds": 1, "data_retention_days": 0}
        }));
        for expected in [
            err("spec.checks[0].key", FieldErrorCode::InvalidFormat),
            err("spec.checks[0].options.mode", FieldErrorCode::UnknownField),
            err("spec.checks[1].engine", FieldErrorCode::Duplicate),
            err("spec.decision.review_threshold", FieldErrorCode::OutOfRange),
            err(
                "spec.decision.min_assurance",
                FieldErrorCode::ExceedsAssuranceCeiling,
            ),
            err("spec.session.ttl_seconds", FieldErrorCode::OutOfRange),
            err(
                "spec.session.data_retention_days",
                FieldErrorCode::OutOfRange,
            ),
        ] {
            assert!(
                errors.contains(&expected),
                "missing {expected:?} in {errors:?}"
            );
        }
        assert_eq!(errors.len(), 7, "{errors:?}");
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        for value in [
            json!({"checks": [{"engine": "face_liveness"}], "extra": 1}),
            json!({"checks": [{"engine": "face_liveness", "extra": 1}]}),
            json!({"checks": [{"engine": "face_liveness"}], "decision": {"extra": 1}}),
            json!({"checks": [{"engine": "face_liveness"}], "session": {"extra": 1}}),
        ] {
            let error = serde_json::from_value::<PolicySpecInput>(value.clone()).unwrap_err();
            assert!(
                error.to_string().starts_with("unknown field"),
                "{value}: {error}"
            );
        }
        assert!(
            serde_json::from_value::<PolicySpecInput>(json!({"checks": [{"engine": "nope"}]}))
                .is_err()
        );
        assert!(serde_json::from_value::<PolicySpecInput>(json!({"checks": [{}]})).is_err());
    }

    #[test]
    fn stored_specs_are_strict() {
        let mut value = serde_json::to_value(
            input(json!({"checks": [{"engine": "face_liveness"}]}))
                .expand()
                .unwrap(),
        )
        .unwrap();
        assert!(serde_json::from_value::<PolicySpec>(value.clone()).is_ok());
        value["checks"][0]["options"] = json!({"mode": "strict"});
        assert!(serde_json::from_value::<PolicySpec>(value.clone()).is_err());
        value["checks"][0]["options"] = json!({});
        value["checks"][0]
            .as_object_mut()
            .unwrap()
            .remove("required");
        assert!(serde_json::from_value::<PolicySpec>(value.clone()).is_err());
        value["checks"][0]["required"] = json!(true);
        value["checks"][0]["extra"] = json!(1);
        assert!(serde_json::from_value::<PolicySpec>(value).is_err());
    }

    #[test]
    fn validate_catches_mismatched_options() {
        let mut spec = PolicySpec {
            checks: vec![CheckSpec::new(EngineKind::FaceLiveness)],
            decision: DecisionRules::default(),
            session: SessionSettings::default(),
        };
        assert_eq!(spec.validate(), Ok(()));
        spec.checks[0].options = CheckOptions::default_for(EngineKind::Document);
        let errors = spec.validate().unwrap_err();
        assert_eq!(errors[0].field, "spec.checks[0].options");
        assert_eq!(errors[0].code, FieldErrorCode::InvalidValue);
    }

    #[test]
    fn setting_enums_map_to_outcomes() {
        assert_eq!(OnCheckFailed::Reject.outcome(), DecisionOutcome::Rejected);
        assert_eq!(
            OnCheckFailed::Review.outcome(),
            DecisionOutcome::ReviewRequired
        );
        assert_eq!(
            OnCheckInconclusive::Review.outcome(),
            DecisionOutcome::ReviewRequired
        );
        assert_eq!(
            OnCheckInconclusive::Reject.outcome(),
            DecisionOutcome::Rejected
        );
        assert_eq!(
            OnCheckInconclusive::UnableToVerify.outcome(),
            DecisionOutcome::UnableToVerify
        );
        assert_eq!(
            OnEngineUnavailable::UnableToVerify.outcome(),
            DecisionOutcome::UnableToVerify
        );
        assert_eq!(
            OnEngineUnavailable::Review.outcome(),
            DecisionOutcome::ReviewRequired
        );
        assert_eq!(OnCheckFailed::default(), OnCheckFailed::Reject);
        assert_eq!(OnCheckInconclusive::default(), OnCheckInconclusive::Review);
        assert_eq!(
            OnEngineUnavailable::default(),
            OnEngineUnavailable::UnableToVerify
        );
    }

    #[test]
    fn check_spec_input_helpers() {
        let check = CheckSpecInput::new(EngineKind::Voice);
        assert_eq!(
            serde_json::to_value(&check).unwrap(),
            json!({"engine": "voice", "required": true, "options": {}})
        );
        let spec = CheckSpec::new(EngineKind::Voice);
        assert_eq!(spec.key.as_str(), "voice");
        assert!(spec.required);
        assert_eq!(spec.options, CheckOptions::default_for(EngineKind::Voice));
    }
}
