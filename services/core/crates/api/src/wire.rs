//! Wire DTOs (docs/architecture.md §12): request bodies as submitted, and responses with the
//! field names, nesting, nulls, RFC 3339 timestamps, prefixed ids and snake_case enums of
//! docs/api/v1.md. They are separate from the Core's views, so an internal change never
//! changes the wire format by accident.
//!
//! Conventions: a documented field is always present (`null` when it has no value), except
//! readiness' `detectors` and `error`, which appear only when they apply (as documented).

use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
use truvia_core::{
    CheckView, ClientCheckView, ClientSessionView, CreatedSession, DecisionView, DependencyCheck,
    EngineView, Page, PolicyRef, PolicyView, Readiness, SessionView,
};
use truvia_domain::check::CheckResult;
use truvia_domain::decision::{Reason, RiskAssessment};
use truvia_domain::engine::ProviderId;
use truvia_domain::policy::{
    BotDeviceOptions, ChallengeOptions, CheckOptions, CheckSpec, DecisionRules, DocumentOptions,
    FaceLivenessOptions, MediaOptions, PolicySpec, SessionSettings, VoiceOptions,
};
use truvia_domain::signal::Signal;

// ------------------------------------------------------------------ request bodies

/// `POST /v1/policies`. Unknown fields are rejected (`422 unknown_field`); `null` counts as
/// absent. The Core validates the values.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatePolicyBody {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) spec: Option<Value>,
}

/// `POST /v1/policies/{policy_id}/versions`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishVersionBody {
    #[serde(default)]
    pub(crate) spec: Option<Value>,
}

/// `POST /v1/verification-sessions`. `policy_id` stays a string so a malformed or unknown
/// policy is reported with the other field errors (`422`, field `policy_id`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateSessionBody {
    #[serde(default)]
    pub(crate) policy_id: Option<String>,
    #[serde(default)]
    pub(crate) external_ref: Option<String>,
    #[serde(default)]
    pub(crate) return_url: Option<String>,
    #[serde(default)]
    pub(crate) metadata: Option<Value>,
}

// ------------------------------------------------------------------ shared pieces

/// An RFC 3339 UTC timestamp (`2026-12-12T10:00:00Z`, with fractional seconds when the
/// stored value has them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timestamp(OffsetDateTime);

impl From<OffsetDateTime> for Timestamp {
    fn from(value: OffsetDateTime) -> Self {
        Self(value)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let text = self
            .0
            .to_offset(UtcOffset::UTC)
            .format(&Rfc3339)
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&text)
    }
}

fn timestamp(value: Option<OffsetDateTime>) -> Option<Timestamp> {
    value.map(Timestamp)
}

/// `{"object": "list", "data": […], "has_more": …, "next_cursor": …}`.
#[derive(Debug, Serialize)]
pub(crate) struct List<T> {
    object: &'static str,
    data: Vec<T>,
    has_more: bool,
    next_cursor: Option<String>,
}

impl<T> List<T> {
    /// A complete, unpaginated list.
    pub(crate) fn complete(data: Vec<T>) -> Self {
        Self {
            object: "list",
            data,
            has_more: false,
            next_cursor: None,
        }
    }

    /// One page of a paginated list.
    pub(crate) fn page<V, C: ToString>(page: Page<V, C>, item: impl FnMut(V) -> T) -> Self {
        Self {
            object: "list",
            data: page.items.into_iter().map(item).collect(),
            has_more: page.has_more,
            next_cursor: page.next_cursor.map(|cursor| cursor.to_string()),
        }
    }
}

/// `{"id": "inference:face-liveness"}`.
#[derive(Debug, Serialize)]
struct ProviderDto {
    id: String,
}

impl From<&ProviderId> for ProviderDto {
    fn from(id: &ProviderId) -> Self {
        Self {
            id: id.as_str().to_owned(),
        }
    }
}

/// `{"id": "pol_…", "version": 1}`.
#[derive(Debug, Serialize)]
struct PolicyRefDto {
    id: String,
    version: u32,
}

impl From<PolicyRef> for PolicyRefDto {
    fn from(policy: PolicyRef) -> Self {
        Self {
            id: policy.id.to_string(),
            version: policy.version,
        }
    }
}

// ------------------------------------------------------------------ engines

/// An item of `GET /v1/engines`.
#[derive(Debug, Serialize)]
pub(crate) struct EngineDto {
    object: &'static str,
    kind: &'static str,
    availability: &'static str,
    provider: Option<ProviderDto>,
    max_assurance: &'static str,
}

impl From<EngineView> for EngineDto {
    fn from(engine: EngineView) -> Self {
        Self {
            object: "engine",
            kind: engine.kind.as_str(),
            availability: engine.availability.as_str(),
            provider: engine.provider.as_ref().map(ProviderDto::from),
            max_assurance: engine.max_assurance.as_str(),
        }
    }
}

// ------------------------------------------------------------------ policies

/// The policy object.
#[derive(Debug, Serialize)]
pub(crate) struct PolicyDto {
    object: &'static str,
    id: String,
    project_id: String,
    name: String,
    version: u32,
    spec: SpecDto,
    created_at: Timestamp,
    updated_at: Timestamp,
}

impl From<PolicyView> for PolicyDto {
    fn from(policy: PolicyView) -> Self {
        Self {
            object: "policy",
            id: policy.id.to_string(),
            project_id: policy.project_id.to_string(),
            name: policy.name.as_str().to_owned(),
            version: policy.version,
            spec: SpecDto::from(&policy.spec),
            created_at: policy.created_at.into(),
            updated_at: policy.updated_at.into(),
        }
    }
}

/// The fully expanded spec.
#[derive(Debug, Serialize)]
struct SpecDto {
    checks: Vec<CheckSpecDto>,
    decision: DecisionRulesDto,
    session: SessionSettingsDto,
}

impl From<&PolicySpec> for SpecDto {
    fn from(spec: &PolicySpec) -> Self {
        Self {
            checks: spec.checks.iter().map(CheckSpecDto::from).collect(),
            decision: DecisionRulesDto::from(&spec.decision),
            session: SessionSettingsDto::from(&spec.session),
        }
    }
}

#[derive(Debug, Serialize)]
struct CheckSpecDto {
    key: String,
    engine: &'static str,
    required: bool,
    options: Map<String, Value>,
}

impl From<&CheckSpec> for CheckSpecDto {
    fn from(check: &CheckSpec) -> Self {
        Self {
            key: check.key.as_str().to_owned(),
            engine: check.engine.as_str(),
            required: check.required,
            options: options(check.options),
        }
    }
}

/// Every kind's options are empty in v1 (`{}`). The patterns name the empty structs, so a
/// kind that gains options fails to compile here until its wire form is written.
fn options(options: CheckOptions) -> Map<String, Value> {
    match options {
        CheckOptions::FaceLiveness(FaceLivenessOptions {})
        | CheckOptions::Document(DocumentOptions {})
        | CheckOptions::Voice(VoiceOptions {})
        | CheckOptions::Media(MediaOptions {})
        | CheckOptions::BotDevice(BotDeviceOptions {})
        | CheckOptions::Challenge(ChallengeOptions {}) => Map::new(),
    }
}

#[derive(Debug, Serialize)]
struct DecisionRulesDto {
    review_threshold: f64,
    reject_threshold: Option<f64>,
    on_check_failed: &'static str,
    on_check_inconclusive: &'static str,
    on_engine_unavailable: &'static str,
    min_assurance: &'static str,
}

impl From<&DecisionRules> for DecisionRulesDto {
    fn from(rules: &DecisionRules) -> Self {
        Self {
            review_threshold: rules.review_threshold,
            reject_threshold: rules.reject_threshold,
            on_check_failed: rules.on_check_failed.as_str(),
            on_check_inconclusive: rules.on_check_inconclusive.as_str(),
            on_engine_unavailable: rules.on_engine_unavailable.as_str(),
            min_assurance: rules.min_assurance.as_str(),
        }
    }
}

#[derive(Debug, Serialize)]
struct SessionSettingsDto {
    ttl_seconds: u32,
    data_retention_days: u32,
}

impl From<&SessionSettings> for SessionSettingsDto {
    fn from(settings: &SessionSettings) -> Self {
        Self {
            ttl_seconds: settings.ttl_seconds,
            data_retention_days: settings.data_retention_days,
        }
    }
}

// ------------------------------------------------------------------ sessions

/// The session object.
#[derive(Serialize)]
pub(crate) struct SessionDto {
    object: &'static str,
    id: String,
    project_id: String,
    environment: &'static str,
    status: &'static str,
    policy: PolicyRefDto,
    external_ref: Option<String>,
    return_url: Option<String>,
    metadata: Map<String, Value>,
    checks: Vec<CheckDto>,
    decision: Option<DecisionDto>,
    created_at: Timestamp,
    expires_at: Timestamp,
    started_at: Option<Timestamp>,
    submitted_at: Option<Timestamp>,
    completed_at: Option<Timestamp>,
    canceled_at: Option<Timestamp>,
    expired_at: Option<Timestamp>,
}

impl From<SessionView> for SessionDto {
    fn from(session: SessionView) -> Self {
        Self {
            object: "verification_session",
            id: session.id.to_string(),
            project_id: session.project_id.to_string(),
            environment: session.environment.as_str(),
            status: session.status.as_str(),
            policy: session.policy.into(),
            external_ref: session
                .external_ref
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            return_url: session
                .return_url
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            metadata: session.metadata.into_map(),
            checks: session.checks.into_iter().map(CheckDto::from).collect(),
            decision: session.decision.map(DecisionDto::from),
            created_at: session.created_at.into(),
            expires_at: session.expires_at.into(),
            started_at: timestamp(session.started_at),
            submitted_at: timestamp(session.submitted_at),
            completed_at: timestamp(session.completed_at),
            canceled_at: timestamp(session.canceled_at),
            expired_at: timestamp(session.expired_at),
        }
    }
}

#[derive(Serialize)]
struct CheckDto {
    id: String,
    key: String,
    engine: &'static str,
    required: bool,
    status: &'static str,
    error: Option<CheckErrorDto>,
    result: Option<CheckResultDto>,
}

impl From<CheckView> for CheckDto {
    fn from(check: CheckView) -> Self {
        Self {
            id: check.id.to_string(),
            key: check.key.as_str().to_owned(),
            engine: check.engine.as_str(),
            required: check.required,
            status: check.status.as_str(),
            error: check.error.map(|error| CheckErrorDto {
                code: error.code.as_str(),
                provider: error.provider.as_ref().map(ProviderDto::from),
            }),
            result: check.result.as_ref().map(CheckResultDto::from),
        }
    }
}

#[derive(Debug, Serialize)]
struct CheckErrorDto {
    code: &'static str,
    provider: Option<ProviderDto>,
}

#[derive(Serialize)]
struct CheckResultDto {
    outcome: &'static str,
    risk_score: Option<f64>,
    confidence: Option<f64>,
    assurance: &'static str,
    signals: Vec<SignalDto>,
    provider: ProviderVersionDto,
    completed_at: Timestamp,
}

impl From<&CheckResult> for CheckResultDto {
    fn from(result: &CheckResult) -> Self {
        Self {
            outcome: result.outcome.as_str(),
            risk_score: result.risk_score.map(|score| score.get()),
            confidence: result.confidence.map(|confidence| confidence.get()),
            assurance: result.assurance.as_str(),
            signals: result.signals.iter().map(SignalDto::from).collect(),
            provider: ProviderVersionDto {
                id: result.provider.id().as_str().to_owned(),
                version: result.provider.version().to_owned(),
            },
            completed_at: result.completed_at.into(),
        }
    }
}

#[derive(Serialize)]
struct SignalDto {
    code: &'static str,
    severity: &'static str,
    confidence: Option<f64>,
}

impl From<&Signal> for SignalDto {
    fn from(signal: &Signal) -> Self {
        Self {
            code: signal.code.as_str(),
            severity: signal.severity.as_str(),
            confidence: signal.confidence.map(|confidence| confidence.get()),
        }
    }
}

/// `{"id": "inference:face-liveness", "version": "…"}`: the implementation that ran.
#[derive(Serialize)]
struct ProviderVersionDto {
    id: String,
    version: String,
}

#[derive(Serialize)]
struct DecisionDto {
    id: String,
    outcome: &'static str,
    risk: Option<RiskDto>,
    assurance: &'static str,
    reasons: Vec<ReasonDto>,
    policy: PolicyRefDto,
    evaluator_version: String,
    decided_by: &'static str,
    decided_at: Timestamp,
}

impl From<DecisionView> for DecisionDto {
    fn from(decision: DecisionView) -> Self {
        Self {
            id: decision.id.to_string(),
            outcome: decision.outcome.as_str(),
            risk: decision.risk.as_ref().map(RiskDto::from),
            assurance: decision.assurance.as_str(),
            reasons: decision.reasons.iter().map(ReasonDto::from).collect(),
            policy: decision.policy.into(),
            evaluator_version: decision.evaluator_version,
            decided_by: decision.decided_by.as_str(),
            decided_at: decision.decided_at.into(),
        }
    }
}

#[derive(Serialize)]
struct RiskDto {
    score: f64,
    level: &'static str,
}

impl From<&RiskAssessment> for RiskDto {
    fn from(risk: &RiskAssessment) -> Self {
        Self {
            score: risk.score.get(),
            level: risk.level.as_str(),
        }
    }
}

#[derive(Serialize)]
struct ReasonDto {
    code: &'static str,
    check_id: Option<String>,
    key: Option<String>,
    engine: Option<&'static str>,
}

impl From<&Reason> for ReasonDto {
    fn from(reason: &Reason) -> Self {
        Self {
            code: reason.code.as_str(),
            check_id: reason.check_id.map(|id| id.to_string()),
            key: reason.key.as_ref().map(|key| key.as_str().to_owned()),
            engine: reason.engine.map(|engine| engine.as_str()),
        }
    }
}

/// The creation response: the session object plus `client`, returned only here. No
/// `Debug`: it holds the client token.
#[derive(Serialize)]
pub(crate) struct CreatedSessionDto {
    #[serde(flatten)]
    session: SessionDto,
    client: ClientCredentialDto,
}

#[derive(Serialize)]
struct ClientCredentialDto {
    token: String,
    url: String,
}

impl From<CreatedSession> for CreatedSessionDto {
    fn from(created: CreatedSession) -> Self {
        Self {
            client: ClientCredentialDto {
                token: created.client.token().expose_secret().to_owned(),
                url: created.client.expose_url().to_owned(),
            },
            session: created.session.into(),
        }
    }
}

// ------------------------------------------------------------------ hosted page

/// The client session object. It never carries the decision, risk, results, signals,
/// reasons, policy internals, metadata or `external_ref`.
#[derive(Serialize)]
pub(crate) struct ClientSessionDto {
    object: &'static str,
    status: &'static str,
    expires_at: Timestamp,
    return_url: Option<String>,
    checks: Vec<ClientCheckDto>,
}

impl From<ClientSessionView> for ClientSessionDto {
    fn from(session: ClientSessionView) -> Self {
        Self {
            object: "client_session",
            status: session.status.as_str(),
            expires_at: session.expires_at.into(),
            return_url: session
                .return_url
                .as_ref()
                .map(|value| value.as_str().to_owned()),
            checks: session
                .checks
                .into_iter()
                .map(ClientCheckDto::from)
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct ClientCheckDto {
    id: String,
    key: String,
    engine: &'static str,
    status: &'static str,
    availability: &'static str,
}

impl From<ClientCheckView> for ClientCheckDto {
    fn from(check: ClientCheckView) -> Self {
        Self {
            id: check.id.to_string(),
            key: check.key.as_str().to_owned(),
            engine: check.engine.as_str(),
            status: check.status.as_str(),
            availability: check.availability.as_str(),
        }
    }
}

// ------------------------------------------------------------------ health

/// `GET /health/live`.
#[derive(Debug, Serialize)]
pub(crate) struct LiveDto<'a> {
    status: &'static str,
    service: &'a str,
    version: &'a str,
}

impl<'a> LiveDto<'a> {
    pub(crate) const fn new(service: &'a str, version: &'a str) -> Self {
        Self {
            status: "ok",
            service,
            version,
        }
    }
}

/// `GET /health/ready`: `checks` is an object keyed by dependency, in the Core's order
/// (postgres, redis, then the probes).
#[derive(Debug, Serialize)]
pub(crate) struct ReadyDto<'a> {
    status: &'static str,
    service: &'a str,
    version: &'a str,
    checks: Checks,
}

impl<'a> ReadyDto<'a> {
    pub(crate) fn new(readiness: &Readiness, service: &'a str, version: &'a str) -> Self {
        Self {
            status: readiness.status.as_str(),
            service,
            version,
            checks: Checks(readiness.checks.clone()),
        }
    }
}

#[derive(Debug)]
struct Checks(Vec<DependencyCheck>);

impl Serialize for Checks {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.0
                .iter()
                .map(|check| (check.name, DependencyCheckDto::from(check))),
        )
    }
}

#[derive(Debug, Serialize)]
struct DependencyCheckDto {
    status: &'static str,
    critical: bool,
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detectors: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
}

impl From<&DependencyCheck> for DependencyCheckDto {
    fn from(check: &DependencyCheck) -> Self {
        Self {
            status: check.status.as_str(),
            critical: check.critical,
            latency_ms: check.latency_ms,
            detectors: check.detectors,
            error: check.error,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::{Date, Month};
    use truvia_core::{DependencyStatus, ReadinessStatus};

    use super::*;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let value = |t: OffsetDateTime| serde_json::to_value(Timestamp(t)).unwrap();
        let date = Date::from_calendar_date(2026, Month::December, 12).unwrap();
        let utc = date.with_hms(10, 0, 0).unwrap().assume_utc();
        assert_eq!(value(utc), json!("2026-12-12T10:00:00Z"));
        let plus_two = date
            .with_hms_milli(12, 0, 0, 250)
            .unwrap()
            .assume_offset(UtcOffset::from_hms(2, 0, 0).unwrap());
        assert_eq!(value(plus_two), json!("2026-12-12T10:00:00.25Z"));
    }

    #[test]
    fn readiness_keeps_the_documented_shape_and_order() {
        let readiness = Readiness {
            status: ReadinessStatus::Degraded,
            checks: vec![
                DependencyCheck {
                    name: "postgres",
                    status: DependencyStatus::Ok,
                    critical: true,
                    latency_ms: Some(2),
                    detectors: None,
                    error: None,
                },
                DependencyCheck {
                    name: "redis",
                    status: DependencyStatus::Unavailable,
                    critical: false,
                    latency_ms: None,
                    detectors: None,
                    error: Some("not_configured"),
                },
                DependencyCheck {
                    name: "inference",
                    status: DependencyStatus::Ok,
                    critical: false,
                    latency_ms: Some(5),
                    detectors: Some(0),
                    error: None,
                },
            ],
        };
        let text = serde_json::to_string(&ReadyDto::new(&readiness, "core-api", "0.1.0")).unwrap();
        assert_eq!(
            text,
            concat!(
                r#"{"status":"degraded","service":"core-api","version":"0.1.0","checks":{"#,
                r#""postgres":{"status":"ok","critical":true,"latency_ms":2},"#,
                r#""redis":{"status":"unavailable","critical":false,"latency_ms":null,"error":"not_configured"},"#,
                r#""inference":{"status":"ok","critical":false,"latency_ms":5,"detectors":0}}}"#
            )
        );
        assert_eq!(
            serde_json::to_value(LiveDto::new("core-api", "0.1.0")).unwrap(),
            json!({"status": "ok", "service": "core-api", "version": "0.1.0"})
        );
    }

    #[test]
    fn every_check_options_kind_is_an_empty_object() {
        for kind in truvia_domain::engine::EngineKind::ALL {
            assert!(options(CheckOptions::default_for(*kind)).is_empty());
        }
    }
}
