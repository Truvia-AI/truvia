//! What the use cases return: core-level views that truvia-api maps onto the wire shapes of
//! docs/api/v1.md. They carry every field those shapes need and nothing else.
//!
//! Personal data (`external_ref`, `return_url`, `metadata`) appears only in [`SessionView`],
//! which the business that supplied it may read back, and `return_url` in
//! [`ClientSessionView`]. `Debug` never prints personal data, check results, signals, reasons
//! or credentials.

use std::fmt;

use time::OffsetDateTime;
use truvia_domain::check::{CheckErrorKind, CheckKey, CheckResult, CheckStatus};
use truvia_domain::credentials::ClientToken;
use truvia_domain::decision::{DecidedBy, DecisionOutcome, Reason, RiskAssessment};
use truvia_domain::engine::{AssuranceLevel, EngineKind, ProviderId};
use truvia_domain::ids::{CheckId, DecisionId, PolicyId, ProjectId, SessionId};
use truvia_domain::policy::PolicySpec;
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::{ExternalRef, Metadata, Name, ReturnUrl};
use truvia_engines::Availability;
use truvia_store::checks::SessionCheck;
use truvia_store::decisions::Decision;
use truvia_store::policies::PolicyRecord;
use truvia_store::sessions::SessionAggregate;
use truvia_store::{DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, PageRequest};

/// Which page of a list to read (docs/api/v1.md "Pagination"). Lists are newest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PageParams<C> {
    /// Items per page: 1 to 100, default 20. The API rejects out-of-range values with 400;
    /// the Core clamps defensively.
    pub limit: Option<u32>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<C>,
}

impl<C> PageParams<C> {
    /// The first page with the default size.
    #[must_use]
    pub const fn first() -> Self {
        Self {
            limit: None,
            cursor: None,
        }
    }

    pub(crate) fn request(self) -> PageRequest<C> {
        PageRequest {
            limit: self
                .limit
                .unwrap_or(DEFAULT_PAGE_LIMIT)
                .clamp(1, MAX_PAGE_LIMIT),
            cursor: self.cursor,
        }
    }
}

impl<C> Default for PageParams<C> {
    fn default() -> Self {
        Self::first()
    }
}

/// One page of a list: `{ "object": "list", "data", "has_more", "next_cursor" }`.
#[derive(Debug, Clone, PartialEq)]
pub struct Page<T, C> {
    /// The items, newest first.
    pub items: Vec<T>,
    /// Whether older items exist.
    pub has_more: bool,
    /// The cursor of the next page; `Some` exactly when `has_more`.
    pub next_cursor: Option<C>,
}

/// A policy version reference: `{ "id", "version" }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyRef {
    /// The policy.
    pub id: PolicyId,
    /// The version.
    pub version: u32,
}

/// A policy at one version (docs/api/v1.md "Policy object").
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyView {
    /// Id.
    pub id: PolicyId,
    /// The project.
    pub project_id: ProjectId,
    /// Display name.
    pub name: Name,
    /// The version this view shows.
    pub version: u32,
    /// The policy's current version (equal to `version` except for older versions).
    pub current_version: u32,
    /// The fully expanded spec of `version`.
    pub spec: PolicySpec,
    /// When the policy was created.
    pub created_at: OffsetDateTime,
    /// When the policy last changed (its latest publish).
    pub updated_at: OffsetDateTime,
    /// When `version` was published.
    pub version_created_at: OffsetDateTime,
}

impl From<PolicyRecord> for PolicyView {
    fn from(record: PolicyRecord) -> Self {
        Self {
            id: record.id,
            project_id: record.project_id,
            name: record.name,
            version: record.version,
            current_version: record.current_version,
            spec: record.spec,
            created_at: record.created_at,
            updated_at: record.updated_at,
            version_created_at: record.version_created_at,
        }
    }
}

/// A verification session as the business sees it (docs/api/v1.md "Session object").
#[derive(Clone, PartialEq)]
pub struct SessionView {
    /// Id.
    pub id: SessionId,
    /// The project.
    pub project_id: ProjectId,
    /// The project's environment.
    pub environment: Environment,
    /// Lifecycle status.
    pub status: SessionStatus,
    /// The pinned policy version.
    pub policy: PolicyRef,
    /// The business's reference (personal data, returned to the business only).
    pub external_ref: Option<ExternalRef>,
    /// The return URL (personal data, returned to the business only).
    pub return_url: Option<ReturnUrl>,
    /// The business metadata (personal data, returned to the business only); empty when none.
    pub metadata: Metadata,
    /// The checks, in policy order.
    pub checks: Vec<CheckView>,
    /// The current decision; `Some` exactly when `status = completed`.
    pub decision: Option<DecisionView>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// When the session expires if not submitted.
    pub expires_at: OffsetDateTime,
    /// When the end user started it.
    pub started_at: Option<OffsetDateTime>,
    /// When the end user submitted it.
    pub submitted_at: Option<OffsetDateTime>,
    /// When the decision was recorded.
    pub completed_at: Option<OffsetDateTime>,
    /// When it was canceled.
    pub canceled_at: Option<OffsetDateTime>,
    /// When it expired (the logical instant, `expires_at`).
    pub expired_at: Option<OffsetDateTime>,
}

impl SessionView {
    pub(crate) fn new(aggregate: SessionAggregate, environment: Environment) -> Self {
        let checks = aggregate
            .checks
            .iter()
            .map(|check| CheckView::new(check, aggregate.is_required(check)))
            .collect();
        let SessionAggregate {
            session, decision, ..
        } = aggregate;
        Self {
            id: session.id,
            project_id: session.project_id,
            environment,
            status: session.status,
            policy: PolicyRef {
                id: session.policy_id,
                version: session.policy_version,
            },
            external_ref: session.external_ref,
            return_url: session.return_url,
            metadata: session.metadata,
            checks,
            decision: decision.map(DecisionView::from),
            created_at: session.created_at,
            expires_at: session.expires_at,
            started_at: session.started_at,
            submitted_at: session.submitted_at,
            completed_at: session.completed_at,
            canceled_at: session.canceled_at,
            expired_at: session.expired_at,
        }
    }
}

/// Omits personal data.
impl fmt::Debug for SessionView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionView")
            .field("id", &self.id)
            .field("project_id", &self.project_id)
            .field("environment", &self.environment)
            .field("status", &self.status)
            .field("policy", &self.policy)
            .field("checks", &self.checks)
            .field("decision", &self.decision)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// One check of a [`SessionView`].
#[derive(Clone, PartialEq)]
pub struct CheckView {
    /// Id.
    pub id: CheckId,
    /// The policy check key.
    pub key: CheckKey,
    /// The engine kind.
    pub engine: EngineKind,
    /// Whether the pinned policy requires it.
    pub required: bool,
    /// `pending` · `running` · `completed` · `errored`.
    pub status: CheckStatus,
    /// When errored: `{ code, provider }`.
    pub error: Option<CheckErrorView>,
    /// When completed: the normalized result.
    pub result: Option<CheckResult>,
}

impl CheckView {
    fn new(check: &SessionCheck, required: bool) -> Self {
        Self {
            id: check.id,
            key: check.key.clone(),
            engine: check.engine,
            required,
            status: check.status(),
            error: check.state.error().map(|code| CheckErrorView {
                code,
                provider: check.provider_id.clone(),
            }),
            result: check.state.result().cloned(),
        }
    }
}

/// Omits the result (signals and scores never reach logs).
impl fmt::Debug for CheckView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckView")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("engine", &self.engine)
            .field("required", &self.required)
            .field("status", &self.status)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Why a check errored: `{ "code", "provider": { "id" } | null }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckErrorView {
    /// `engine_unavailable` · `timeout` · `invalid_evidence` · `engine_error`.
    pub code: CheckErrorKind,
    /// The provider bound when the check was dispatched or failed; `None` when unbound.
    pub provider: Option<ProviderId>,
}

/// The session's current decision.
#[derive(Clone, PartialEq)]
pub struct DecisionView {
    /// Id.
    pub id: DecisionId,
    /// The outcome.
    pub outcome: DecisionOutcome,
    /// The highest risk score over completed checks, with its band.
    pub risk: Option<RiskAssessment>,
    /// The assurance (`none` unless `verified`).
    pub assurance: AssuranceLevel,
    /// The reasons; `reasons[0]` explains the outcome.
    pub reasons: Vec<Reason>,
    /// The policy version evaluated.
    pub policy: PolicyRef,
    /// The evaluator version.
    pub evaluator_version: String,
    /// Who decided.
    pub decided_by: DecidedBy,
    /// When.
    pub decided_at: OffsetDateTime,
}

impl From<Decision> for DecisionView {
    fn from(decision: Decision) -> Self {
        Self {
            id: decision.id,
            outcome: decision.outcome,
            risk: decision.risk,
            assurance: decision.assurance,
            reasons: decision.reasons,
            policy: PolicyRef {
                id: decision.policy_id,
                version: decision.policy_version,
            },
            evaluator_version: decision.evaluator_version,
            decided_by: decision.decided_by,
            decided_at: decision.decided_at,
        }
    }
}

/// Omits the risk score and the reasons (never logged).
impl fmt::Debug for DecisionView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisionView")
            .field("id", &self.id)
            .field("outcome", &self.outcome)
            .field("assurance", &self.assurance)
            .field("policy", &self.policy)
            .field("evaluator_version", &self.evaluator_version)
            .field("decided_by", &self.decided_by)
            .field("decided_at", &self.decided_at)
            .finish_non_exhaustive()
    }
}

/// The one-time client credential of a new session: `{ "token", "url" }`. Both are secrets:
/// whoever holds them controls the session until it is submitted. Never log them.
#[derive(Clone)]
pub struct ClientCredential {
    token: ClientToken,
    url: String,
}

impl ClientCredential {
    pub(crate) const fn new(token: ClientToken, url: String) -> Self {
        Self { token, url }
    }

    /// The client token (`tvcs_…`); `expose_secret()` gives the plaintext.
    #[must_use]
    pub const fn token(&self) -> &ClientToken {
        &self.token
    }

    /// `{verify_base_url}/s/{token}`. Contains the token.
    #[must_use]
    pub fn expose_url(&self) -> &str {
        &self.url
    }
}

impl fmt::Debug for ClientCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientCredential([REDACTED])")
    }
}

/// The result of creating a session: the session plus the client credential, which is
/// returned only in the creation response.
#[derive(Debug, Clone)]
pub struct CreatedSession {
    /// The new session (`created`, no decision).
    pub session: SessionView,
    /// The one-time client credential.
    pub client: ClientCredential,
}

/// The hosted page's view of its session (docs/api/v1.md "Client session object"). It never
/// carries the decision, outcome, risk, results, signals, reasons, policy internals,
/// metadata or `external_ref`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientSessionView {
    /// The lifecycle status; `completed` means submitted, not verified.
    pub status: SessionStatus,
    /// When the session (and its client token) expires.
    pub expires_at: OffsetDateTime,
    /// Where to send the end user afterwards, if the business set it.
    pub return_url: Option<ReturnUrl>,
    /// The interactive checks, in policy order; passive checks (`bot_device`) are omitted.
    pub checks: Vec<ClientCheckView>,
}

/// One interactive check of a [`ClientSessionView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCheckView {
    /// Id.
    pub id: CheckId,
    /// The policy check key.
    pub key: CheckKey,
    /// The engine kind.
    pub engine: EngineKind,
    /// `pending` · `running` · `completed` · `errored`.
    pub status: CheckStatus,
    /// Whether the engine bound for the project's environment can currently run.
    pub availability: Availability,
}

/// One engine kind of `GET /v1/engines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineView {
    /// The kind.
    pub kind: EngineKind,
    /// Whether the bound engine can currently run; `unavailable` when unbound.
    pub availability: Availability,
    /// The bound provider (`{ "id" }`), or `None` when the kind is not bound.
    pub provider: Option<ProviderId>,
    /// The highest assurance the kind can provide.
    pub max_assurance: AssuranceLevel,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_params_default_and_clamp() {
        let default: PageParams<SessionId> = PageParams::default();
        assert_eq!(default.request().limit, 20);
        assert_eq!(default.request().cursor, None);
        let zero = PageParams::<SessionId> {
            limit: Some(0),
            cursor: None,
        };
        assert_eq!(zero.request().limit, 1);
        let huge = PageParams::<SessionId> {
            limit: Some(1000),
            cursor: None,
        };
        assert_eq!(huge.request().limit, 100);
        let cursor = SessionId::new();
        let next = PageParams {
            limit: Some(5),
            cursor: Some(cursor),
        };
        assert_eq!(next.request().cursor, Some(cursor));
        assert_eq!(next.request().limit, 5);
    }

    #[test]
    fn client_credentials_are_redacted() {
        let token = ClientToken::generate().unwrap();
        let secret = token.expose_secret().to_owned();
        let credential = ClientCredential::new(token, format!("http://localhost/s/{secret}"));
        assert_eq!(credential.token().expose_secret(), secret);
        assert!(credential.expose_url().ends_with(&secret));
        assert!(!format!("{credential:?}").contains(&secret));
    }
}
