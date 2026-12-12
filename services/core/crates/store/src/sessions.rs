//! Verification sessions and their lifecycle (docs/architecture.md §5.6, §10).
//!
//! Every lifecycle transition is one conditional
//! `UPDATE … WHERE status = ANY($allowed_from) … RETURNING`, so concurrent requests cannot
//! both win. The allowed-from statuses and the target status come from the domain state
//! machine ([`SessionEvent::allowed_from`], [`transition`]); this module adds only the SQL
//! and the timestamps. The **database clock** decides the time guards: `expire` requires
//! `expires_at <= now()`; `start`, `submit` (complete) and `cancel` require
//! `expires_at > now()`.
//!
//! A transition reports [`TransitionResult::Applied`] with the new row,
//! [`TransitionResult::NotApplied`] with the current status (the event is a no-op or
//! invalid there, or a time guard failed) or [`TransitionResult::NotFound`]. The caller
//! decides between no-op and `409 invalid_state` with [`transition`], applies lazy expiry
//! (`expiry_due`) or recovery (`recovery_due`) in its own transaction, and writes the audit
//! and outbox rows in the same transaction as an applied transition.
//!
//! Sessions past `purge_after` (redacted or due for purge) are invisible to every function
//! here, exactly as if they did not exist.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use truvia_domain::check::{CheckErrorKind, CheckEvaluation, CheckStatus};
use truvia_domain::decision::{DecidedBy, DecisionDraft};
use truvia_domain::engine::ProviderId;
use truvia_domain::ids::{CheckId, DecisionId, PolicyId, ProjectId, SessionId, TenantId};
use truvia_domain::policy::PolicySpec;
use truvia_domain::session::{SessionEvent, SessionStatus, Transition, transition};
use truvia_domain::validation::{ExternalRef, Metadata, ReturnUrl};
use uuid::Uuid;

use crate::checks::{self, CheckRow, CheckUpdate, SessionCheck, check_columns};
use crate::decisions::{self, Decision, NewDecision};
use crate::decode;
use crate::error::StoreError;
use crate::page::{Page, PageRequest};
use crate::store::TenantTx;

/// A session to create. The store pins the policy's current version and creates one
/// `pending` check per policy check.
#[derive(Clone, PartialEq)]
pub struct NewSession {
    /// A policy of the transaction's project.
    pub policy_id: PolicyId,
    /// The business's opaque reference (personal data).
    pub external_ref: Option<ExternalRef>,
    /// Where to send the end user afterwards, validated for the project's environment
    /// (personal data).
    pub return_url: Option<ReturnUrl>,
    /// Business metadata (personal data).
    pub metadata: Metadata,
    /// `CredentialHasher::hash_client_token` of the session's client token.
    pub client_token_hash: [u8; 32],
}

impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("policy_id", &self.policy_id)
            .finish_non_exhaustive()
    }
}

/// A verification session row.
///
/// `Debug` omits `external_ref`, `return_url` and `metadata`: they are personal data and
/// must never reach logs (§10).
#[derive(Clone, PartialEq)]
pub struct Session {
    /// Id.
    pub id: SessionId,
    /// Tenant.
    pub tenant_id: TenantId,
    /// Project.
    pub project_id: ProjectId,
    /// The policy.
    pub policy_id: PolicyId,
    /// The pinned version.
    pub policy_version: u32,
    /// Lifecycle status.
    pub status: SessionStatus,
    /// The business's opaque reference.
    pub external_ref: Option<ExternalRef>,
    /// The return URL.
    pub return_url: Option<ReturnUrl>,
    /// Business metadata.
    pub metadata: Metadata,
    /// The current decision; set exactly when `status = completed`.
    pub current_decision_id: Option<DecisionId>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
    /// `created_at + ttl`.
    pub expires_at: OffsetDateTime,
    /// When the client started the session.
    pub started_at: Option<OffsetDateTime>,
    /// When the client submitted it.
    pub submitted_at: Option<OffsetDateTime>,
    /// After this instant a `processing` session is finalized by recovery.
    pub processing_deadline: Option<OffsetDateTime>,
    /// When the decision was recorded.
    pub completed_at: Option<OffsetDateTime>,
    /// When it was canceled.
    pub canceled_at: Option<OffsetDateTime>,
    /// The logical expiry instant (`expires_at`), once expiry is persisted.
    pub expired_at: Option<OffsetDateTime>,
    /// When the aggregate becomes invisible and is purged.
    pub purge_after: OffsetDateTime,
    /// The database clock (`now()`, the transaction's start time) when the row was read.
    /// The time-based helpers compare against it, never against the application clock.
    pub observed_at: OffsetDateTime,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("project_id", &self.project_id)
            .field("policy_id", &self.policy_id)
            .field("policy_version", &self.policy_version)
            .field("status", &self.status)
            .field("current_decision_id", &self.current_decision_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("started_at", &self.started_at)
            .field("submitted_at", &self.submitted_at)
            .field("processing_deadline", &self.processing_deadline)
            .field("completed_at", &self.completed_at)
            .field("canceled_at", &self.canceled_at)
            .field("expired_at", &self.expired_at)
            .field("purge_after", &self.purge_after)
            .field("observed_at", &self.observed_at)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Whether lazy expiry applies: an active (`created`/`in_progress`) session with
    /// `expires_at <= now()` by the database clock. Persist it with [`expire`] in its own
    /// transaction before anything else.
    #[must_use]
    pub fn expiry_due(&self) -> bool {
        self.status.is_active() && self.expires_at <= self.observed_at
    }

    /// Whether recovery applies: a `processing` session past its `processing_deadline` by
    /// the database clock. Finalize it with [`begin_recovery`] and [`finalize`] first.
    #[must_use]
    pub fn recovery_due(&self) -> bool {
        self.status == SessionStatus::Processing
            && self
                .processing_deadline
                .is_some_and(|deadline| deadline <= self.observed_at)
    }
}

/// A session with its pinned policy spec, its checks (in policy order) and its current
/// decision: everything the API's session object needs except the project environment.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionAggregate {
    /// The session.
    pub session: Session,
    /// The pinned policy version's spec (source of `required` and the decision rules).
    pub policy: PolicySpec,
    /// The checks, ordered by position.
    pub checks: Vec<SessionCheck>,
    /// The current decision, exactly when `completed`.
    pub decision: Option<Decision>,
}

impl SessionAggregate {
    /// The evaluator's inputs: one evaluation per check.
    #[must_use]
    pub fn evaluations(&self) -> Vec<CheckEvaluation> {
        self.checks.iter().map(SessionCheck::evaluation).collect()
    }

    /// Whether the pinned policy marks the check `required`. A check whose key is not in
    /// the policy (impossible for a consistent session) is not required.
    #[must_use]
    pub fn is_required(&self, check: &SessionCheck) -> bool {
        self.policy
            .check(&check.key)
            .is_some_and(|spec| spec.required && spec.engine == check.engine)
    }
}

/// The outcome of a lifecycle transition.
#[derive(Debug, Clone, PartialEq)]
pub enum TransitionResult<T> {
    /// The conditional `UPDATE` matched: the transition happened in this transaction.
    Applied(T),
    /// The session is visible but the transition did not apply: its status is not in the
    /// event's allowed-from set (use [`transition`] to tell no-op from invalid), or a time
    /// guard failed. Nothing was changed by the call.
    NotApplied {
        /// The status now.
        current: SessionStatus,
        /// [`Session::expiry_due`]: expire it (own transaction) before answering.
        expiry_due: bool,
        /// [`Session::recovery_due`]: finalize it by recovery before answering.
        recovery_due: bool,
    },
    /// No visible session with this id in the transaction's project.
    NotFound,
}

impl<T> TransitionResult<T> {
    /// The applied value, if any.
    pub fn applied(self) -> Option<T> {
        match self {
            Self::Applied(value) => Some(value),
            Self::NotApplied { .. } | Self::NotFound => None,
        }
    }

    /// Maps the applied value.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> TransitionResult<U> {
        match self {
            Self::Applied(value) => TransitionResult::Applied(f(value)),
            Self::NotApplied {
                current,
                expiry_due,
                recovery_due,
            } => TransitionResult::NotApplied {
                current,
                expiry_due,
                recovery_due,
            },
            Self::NotFound => TransitionResult::NotFound,
        }
    }
}

/// An applied status change: the row after the change and the status it left, for the
/// audit metadata (`session.canceled` / `session.expired` record `from_status`).
#[derive(Debug, Clone, PartialEq)]
pub struct SessionTransition {
    /// The session after the transition.
    pub session: Session,
    /// The status before it.
    pub from_status: SessionStatus,
}

/// A check dispatched to an engine at submission (T1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedCheck {
    /// A `pending` check of the session.
    pub check_id: CheckId,
    /// The provider the check was bound to, recorded so that an error or a recovery
    /// timeout reports it.
    pub provider_id: Option<ProviderId>,
}

/// Submission (T1 of completion): `in_progress → processing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    /// `TRUVIA_PROCESSING_TIMEOUT_MS`: `processing_deadline = now() + processing_timeout`.
    pub processing_timeout: Duration,
    /// The checks dispatched to engines; they become `running`. Checks not listed stay
    /// `pending`: those whose bound engine requires evidence and has none. (An unbound check
    /// is dispatched; the orchestrator errors it as `engine_unavailable`.)
    pub dispatched: Vec<DispatchedCheck>,
}

/// The result of an applied submission.
#[derive(Debug, Clone, PartialEq)]
pub struct Submitted {
    /// The session, now `processing`.
    pub session: Session,
    /// All checks of the session after marking the dispatched ones `running`.
    pub checks: Vec<SessionCheck>,
}

/// The event that finalizes a `processing` session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FinalizeEvent {
    /// T2 of completion: the orchestrator returned.
    RecordDecision,
    /// Recovery: the processing deadline passed (by the database clock).
    DeadlinePassed,
}

impl FinalizeEvent {
    /// The domain event.
    #[must_use]
    pub const fn event(self) -> SessionEvent {
        match self {
            Self::RecordDecision => SessionEvent::RecordDecision,
            Self::DeadlinePassed => SessionEvent::DeadlinePassed,
        }
    }
}

/// Finalization (T2 of completion, or recovery): records results, inserts the decision
/// and completes the session.
#[derive(Debug, Clone, PartialEq)]
pub struct Finalization {
    /// Which event finalizes the session.
    pub event: FinalizeEvent,
    /// Results and errors to record first (write-once).
    pub results: Vec<CheckUpdate>,
    /// The evaluator's output over the final check states.
    pub draft: DecisionDraft,
    /// The evaluator's inputs (stored as the decision's snapshot).
    pub evaluated_checks: Vec<CheckEvaluation>,
    /// Who decided.
    pub decided_by: DecidedBy,
}

/// The result of an applied finalization.
#[derive(Debug, Clone, PartialEq)]
pub struct Finalized {
    /// The session, now `completed` with `current_decision_id`.
    pub session: Session,
    /// The inserted decision.
    pub decision: Decision,
    /// All checks after recording the results.
    pub checks: Vec<SessionCheck>,
}

/// The result of [`redact`].
#[derive(Debug, Clone, PartialEq)]
pub struct Redacted {
    /// The session after redaction (`purge_after = now()`: invisible from now on).
    pub session: Session,
    /// The status before redaction.
    pub from_status: SessionStatus,
    /// Whether redaction canceled the session (it was active and not expired).
    pub canceled: bool,
}

/// Filters for [`list`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionListQuery {
    /// Page size and cursor.
    pub page: PageRequest<SessionId>,
    /// Exact `external_ref` match (to find a data subject's sessions).
    pub external_ref: Option<ExternalRef>,
}

/// The columns of a [`SessionRow`] for `verification_sessions AS s`, plus `observed_at`.
macro_rules! session_columns {
    () => {
        "s.id, s.tenant_id, s.project_id, s.policy_id, s.policy_version, s.status,
         s.external_ref, s.return_url, s.metadata, s.current_decision_id, s.created_at,
         s.updated_at, s.expires_at, s.started_at, s.submitted_at, s.processing_deadline,
         s.completed_at, s.canceled_at, s.expired_at, s.purge_after, now() AS observed_at"
    };
}

/// A `WITH target AS (…)` that locks one visible session of the scope in an allowed-from
/// status (`$1` id, `$2` tenant, `$3` project, `$4` allowed-from), with an extra guard.
macro_rules! lock_target {
    ($guard:literal) => {
        concat!(
            "WITH target AS (
                 SELECT id, status AS from_status
                   FROM verification_sessions
                  WHERE id = $1 AND tenant_id = $2 AND project_id = $3
                    AND purge_after > now()
                    AND status = ANY($4) ",
            $guard,
            "
                  FOR UPDATE) "
        )
    };
}

const START_SQL: &str = concat!(
    lock_target!("AND expires_at > now()"),
    "UPDATE verification_sessions AS s
        SET status = $5, started_at = now(), updated_at = now()
       FROM target AS t
      WHERE s.id = t.id
     RETURNING ",
    session_columns!(),
    ", t.from_status"
);

const CANCEL_SQL: &str = concat!(
    lock_target!("AND expires_at > now()"),
    "UPDATE verification_sessions AS s
        SET status = $5, canceled_at = now(), updated_at = now()
       FROM target AS t
      WHERE s.id = t.id
     RETURNING ",
    session_columns!(),
    ", t.from_status"
);

const EXPIRE_SQL: &str = concat!(
    lock_target!("AND expires_at <= now()"),
    "UPDATE verification_sessions AS s
        SET status = $5, expired_at = s.expires_at, updated_at = now()
       FROM target AS t
      WHERE s.id = t.id
     RETURNING ",
    session_columns!(),
    ", t.from_status"
);

const SUBMIT_SQL: &str = concat!(
    lock_target!("AND expires_at > now()"),
    "UPDATE verification_sessions AS s
        SET status = $5, submitted_at = now(),
            processing_deadline = now() + $6 * interval '1 millisecond',
            updated_at = now()
       FROM target AS t
      WHERE s.id = t.id
     RETURNING ",
    session_columns!(),
    ", t.from_status"
);

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    policy_id: Uuid,
    policy_version: i32,
    status: String,
    external_ref: Option<String>,
    return_url: Option<String>,
    metadata: Value,
    current_decision_id: Option<Uuid>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    submitted_at: Option<OffsetDateTime>,
    processing_deadline: Option<OffsetDateTime>,
    completed_at: Option<OffsetDateTime>,
    canceled_at: Option<OffsetDateTime>,
    expired_at: Option<OffsetDateTime>,
    purge_after: OffsetDateTime,
    observed_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct TransitionRow {
    #[sqlx(flatten)]
    session: SessionRow,
    from_status: String,
}

#[derive(sqlx::FromRow)]
struct SessionSpecRow {
    #[sqlx(flatten)]
    session: SessionRow,
    spec: Value,
}

#[derive(sqlx::FromRow)]
struct RedactRow {
    #[sqlx(flatten)]
    session: SessionRow,
    from_status: String,
    canceled: bool,
}

impl TryFrom<SessionRow> for Session {
    type Error = StoreError;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
        let external_ref = row
            .external_ref
            .map(|value| {
                ExternalRef::parse(&value)
                    .map_err(|_| StoreError::invalid_stored("verification_sessions.external_ref"))
            })
            .transpose()?;
        // Deserializing re-checks only the environment-independent rules; the environment
        // rule was applied when the session was created.
        let return_url = row
            .return_url
            .map(|value| {
                decode::from_json::<ReturnUrl>(
                    Value::String(value),
                    "verification_sessions.return_url",
                )
            })
            .transpose()?;
        Ok(Self {
            id: SessionId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            project_id: ProjectId::from_uuid(row.project_id),
            policy_id: PolicyId::from_uuid(row.policy_id),
            policy_version: decode::version(
                row.policy_version,
                "verification_sessions.policy_version",
            )?,
            status: decode::wire(row.status, "verification_sessions.status")?,
            external_ref,
            return_url,
            metadata: decode::from_json(row.metadata, "verification_sessions.metadata")?,
            current_decision_id: row.current_decision_id.map(DecisionId::from_uuid),
            created_at: row.created_at,
            updated_at: row.updated_at,
            expires_at: row.expires_at,
            started_at: row.started_at,
            submitted_at: row.submitted_at,
            processing_deadline: row.processing_deadline,
            completed_at: row.completed_at,
            canceled_at: row.canceled_at,
            expired_at: row.expired_at,
            purge_after: row.purge_after,
            observed_at: row.observed_at,
        })
    }
}

impl TryFrom<TransitionRow> for SessionTransition {
    type Error = StoreError;

    fn try_from(row: TransitionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            from_status: decode::wire(row.from_status, "verification_sessions.status")?,
            session: row.session.try_into()?,
        })
    }
}

/// The allowed-from statuses of an event and the single status it moves them to, both
/// from the domain state machine.
struct Plan {
    allowed_from: Vec<&'static str>,
    to: SessionStatus,
}

fn plan(event: SessionEvent) -> Result<Plan, StoreError> {
    let allowed = event.allowed_from();
    let mut to = None;
    for from in &allowed {
        match (transition(*from, event), to) {
            (Ok(Transition::To(status)), None) => to = Some(status),
            (Ok(Transition::To(status)), Some(previous)) if status == previous => {}
            _ => {
                return Err(StoreError::misuse(
                    "a store transition needs one target status for every allowed-from status",
                ));
            }
        }
    }
    let to = to.ok_or_else(|| StoreError::misuse("the event changes no status"))?;
    Ok(Plan {
        allowed_from: allowed.iter().map(|status| status.as_str()).collect(),
        to,
    })
}

/// Reads one visible session row of the transaction's project.
async fn fetch_session(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<Option<Session>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: Option<SessionRow> = sqlx::query_as(concat!(
        "SELECT ",
        session_columns!(),
        " FROM verification_sessions AS s
          WHERE s.id = $1 AND s.tenant_id = $2 AND s.project_id = $3
            AND s.purge_after > now()"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    row.map(Session::try_from).transpose()
}

/// Explains why a transition matched no row.
async fn not_applied<T>(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<TransitionResult<T>, StoreError> {
    Ok(match fetch_session(tx, id).await? {
        None => TransitionResult::NotFound,
        Some(session) => TransitionResult::NotApplied {
            current: session.status,
            expiry_due: session.expiry_due(),
            recovery_due: session.recovery_due(),
        },
    })
}

/// Runs one of the `lock_target!` transition statements.
async fn apply(
    tx: &mut TenantTx<'_>,
    sql: &'static str,
    id: SessionId,
    event: SessionEvent,
) -> Result<TransitionResult<SessionTransition>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let plan = plan(event)?;
    let row: Option<TransitionRow> = sqlx::query_as(sql)
        .bind(id.as_uuid())
        .bind(tenant_id.as_uuid())
        .bind(project_id.as_uuid())
        .bind(&plan.allowed_from)
        .bind(plan.to.as_str())
        .fetch_optional(tx.conn())
        .await?;
    match row {
        Some(row) => Ok(TransitionResult::Applied(row.try_into()?)),
        None => not_applied(tx, id).await,
    }
}

/// Assembles aggregates from session rows: two more queries load every check and current
/// decision of the page.
async fn assemble(
    tx: &mut TenantTx<'_>,
    rows: Vec<SessionSpecRow>,
) -> Result<Vec<SessionAggregate>, StoreError> {
    let session_ids: Vec<Uuid> = rows.iter().map(|row| row.session.id).collect();
    let decision_ids: Vec<Uuid> = rows
        .iter()
        .filter_map(|row| row.session.current_decision_id)
        .collect();
    let mut checks_by_session: HashMap<SessionId, Vec<SessionCheck>> = HashMap::new();
    for check in checks::for_sessions(tx, &session_ids).await? {
        checks_by_session
            .entry(check.session_id)
            .or_default()
            .push(check);
    }
    let mut decisions_by_id: HashMap<DecisionId, Decision> = decisions::by_ids(tx, &decision_ids)
        .await?
        .into_iter()
        .map(|decision| (decision.id, decision))
        .collect();
    let mut specs: HashMap<(Uuid, i32), PolicySpec> = HashMap::new();
    let mut aggregates = Vec::with_capacity(rows.len());
    for row in rows {
        let spec_key = (row.session.policy_id, row.session.policy_version);
        let policy = match specs.get(&spec_key) {
            Some(spec) => spec.clone(),
            None => {
                let spec: PolicySpec = decode::from_json(row.spec, "policy_versions.spec")?;
                specs.insert(spec_key, spec.clone());
                spec
            }
        };
        let session = Session::try_from(row.session)?;
        let checks = checks_by_session.remove(&session.id).unwrap_or_default();
        let decision = match session.current_decision_id {
            None => None,
            Some(decision_id) => Some(decisions_by_id.remove(&decision_id).ok_or_else(|| {
                StoreError::invalid_stored("verification_sessions.current_decision_id")
            })?),
        };
        aggregates.push(SessionAggregate {
            session,
            policy,
            checks,
            decision,
        });
    }
    Ok(aggregates)
}

/// Creates a session in the transaction's project: pins the policy's current version,
/// computes `expires_at = now() + ttl` and `purge_after = expires_at +
/// data_retention_days` with the **database** clock, and creates one `pending` check per
/// policy check (`position` = index in the policy). Audit (`session.created`) is the
/// caller's.
///
/// Errors: [`StoreError::NotFound`] for a policy outside the project;
/// [`StoreError::Conflict`]`(client_token_hash_exists)` if the token hash is taken.
pub async fn insert(
    tx: &mut TenantTx<'_>,
    session: &NewSession,
) -> Result<SessionAggregate, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let (version, spec): (i32, Value) = sqlx::query_as(
        "SELECT p.current_version, v.spec
           FROM policies AS p
           JOIN policy_versions AS v
             ON v.tenant_id = p.tenant_id AND v.project_id = p.project_id
            AND v.policy_id = p.id AND v.version = p.current_version
          WHERE p.id = $1 AND p.tenant_id = $2 AND p.project_id = $3",
    )
    .bind(session.policy_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    let policy: PolicySpec = decode::from_json(spec, "policy_versions.spec")?;
    let metadata = decode::to_json(&session.metadata, "the session metadata")?;
    let retention_hours = i64::from(policy.session.data_retention_days) * 24;

    let row: SessionRow = sqlx::query_as(concat!(
        "WITH times AS (SELECT now() + make_interval(secs => $11) AS expires_at)
         INSERT INTO verification_sessions AS s (
             id, tenant_id, project_id, policy_id, policy_version, status, external_ref,
             return_url, metadata, client_token_hash, created_at, updated_at, expires_at,
             purge_after)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), now(), t.expires_at,
                t.expires_at + $12 * interval '1 hour'
           FROM times AS t
         RETURNING ",
        session_columns!()
    ))
    .bind(SessionId::new().as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(session.policy_id.as_uuid())
    .bind(version)
    .bind(SessionStatus::Created.as_str())
    .bind(session.external_ref.as_ref().map(ExternalRef::as_str))
    .bind(session.return_url.as_ref().map(ReturnUrl::as_str))
    .bind(metadata)
    .bind(session.client_token_hash)
    .bind(f64::from(policy.session.ttl_seconds))
    .bind(retention_hours)
    .fetch_one(tx.conn())
    .await?;
    let created = Session::try_from(row)?;

    let mut ids = Vec::with_capacity(policy.checks.len());
    let mut keys = Vec::with_capacity(policy.checks.len());
    let mut engines = Vec::with_capacity(policy.checks.len());
    let mut positions = Vec::with_capacity(policy.checks.len());
    for (index, check) in policy.checks.iter().enumerate() {
        ids.push(CheckId::new().as_uuid());
        keys.push(check.key.as_str());
        engines.push(check.engine.as_str());
        positions
            .push(i16::try_from(index).map_err(|_| StoreError::misuse("too many policy checks"))?);
    }
    let rows: Vec<CheckRow> = sqlx::query_as(concat!(
        "INSERT INTO session_checks AS c (
             id, tenant_id, project_id, session_id, key, engine, position, status,
             created_at, updated_at)
         SELECT d.id, $1, $2, $3, d.key, d.engine, d.position, $4, now(), now()
           FROM unnest($5::uuid[], $6::text[], $7::text[], $8::smallint[])
                AS d(id, key, engine, position)
         RETURNING ",
        check_columns!()
    ))
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(created.id.as_uuid())
    .bind(CheckStatus::Pending.as_str())
    .bind(&ids)
    .bind(&keys)
    .bind(&engines)
    .bind(&positions)
    .fetch_all(tx.conn())
    .await?;
    let mut checks = checks::decode_rows(rows)?;
    checks.sort_by_key(|check| check.position);

    Ok(SessionAggregate {
        session: created,
        policy,
        checks,
        decision: None,
    })
}

/// Reads a visible session row (no checks, no decision).
pub async fn get_session(tx: &mut TenantTx<'_>, id: SessionId) -> Result<Session, StoreError> {
    fetch_session(tx, id).await?.ok_or(StoreError::NotFound)
}

/// Reads a visible session with its pinned spec, checks and current decision.
/// [`StoreError::NotFound`] for an unknown, foreign or invisible (past `purge_after`)
/// session.
pub async fn get(tx: &mut TenantTx<'_>, id: SessionId) -> Result<SessionAggregate, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: Option<SessionSpecRow> = sqlx::query_as(concat!(
        "SELECT ",
        session_columns!(),
        ", v.spec
           FROM verification_sessions AS s
           JOIN policy_versions AS v
             ON v.tenant_id = s.tenant_id AND v.project_id = s.project_id
            AND v.policy_id = s.policy_id AND v.version = s.policy_version
          WHERE s.id = $1 AND s.tenant_id = $2 AND s.project_id = $3
            AND s.purge_after > now()"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let row = row.ok_or(StoreError::NotFound)?;
    assemble(tx, vec![row])
        .await?
        .pop()
        .ok_or(StoreError::NotFound)
}

/// Lists the project's visible sessions, newest first, optionally only those with an
/// exact `external_ref`. Run [`expire_due`] (and commit) first so stale sessions show as
/// `expired`.
pub async fn list(
    tx: &mut TenantTx<'_>,
    query: &SessionListQuery,
) -> Result<Page<SessionAggregate, SessionId>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let cursor = query.page.cursor.map(SessionId::as_uuid);
    let fetch_limit = query.page.fetch_limit();
    let rows: Vec<SessionSpecRow> = match &query.external_ref {
        None => {
            sqlx::query_as(concat!(
                "SELECT ",
                session_columns!(),
                ", v.spec
                   FROM verification_sessions AS s
                   JOIN policy_versions AS v
                     ON v.tenant_id = s.tenant_id AND v.project_id = s.project_id
                    AND v.policy_id = s.policy_id AND v.version = s.policy_version
                  WHERE s.tenant_id = $1 AND s.project_id = $2 AND s.purge_after > now()
                    AND s.id < coalesce($3, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)
                  ORDER BY s.id DESC
                  LIMIT $4"
            ))
            .bind(tenant_id.as_uuid())
            .bind(project_id.as_uuid())
            .bind(cursor)
            .bind(fetch_limit)
            .fetch_all(tx.conn())
            .await?
        }
        Some(external_ref) => {
            sqlx::query_as(concat!(
                "SELECT ",
                session_columns!(),
                ", v.spec
                   FROM verification_sessions AS s
                   JOIN policy_versions AS v
                     ON v.tenant_id = s.tenant_id AND v.project_id = s.project_id
                    AND v.policy_id = s.policy_id AND v.version = s.policy_version
                  WHERE s.tenant_id = $1 AND s.project_id = $2 AND s.purge_after > now()
                    AND s.external_ref = $5
                    AND s.id < coalesce($3, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)
                  ORDER BY s.id DESC
                  LIMIT $4"
            ))
            .bind(tenant_id.as_uuid())
            .bind(project_id.as_uuid())
            .bind(cursor)
            .bind(fetch_limit)
            .bind(external_ref.as_str())
            .fetch_all(tx.conn())
            .await?
        }
    };
    let fetched = Page::from_fetched(rows, query.page.effective_limit(), |row| {
        SessionId::from_uuid(row.session.id)
    });
    Ok(Page {
        items: assemble(tx, fetched.items).await?,
        has_more: fetched.has_more,
        next_cursor: fetched.next_cursor,
    })
}

/// `start`: `created → in_progress`, `started_at = now()`, guarded by
/// `expires_at > now()`. Audit (`session.started`) is the caller's.
pub async fn start(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<TransitionResult<SessionTransition>, StoreError> {
    apply(tx, START_SQL, id, SessionEvent::Start).await
}

/// `cancel`: `created | in_progress → canceled`, `canceled_at = now()`, guarded by
/// `expires_at > now()`. Audit (`session.canceled {from_status}`) and the outbox row are
/// the caller's.
pub async fn cancel(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<TransitionResult<SessionTransition>, StoreError> {
    apply(tx, CANCEL_SQL, id, SessionEvent::Cancel).await
}

/// Lazy expiry of one session: `created | in_progress → expired` when
/// `expires_at <= now()`, with `expired_at = expires_at` (the logical instant). Commit it in
/// its own transaction, with the caller's audit (`session.expired {from_status}`) and outbox
/// rows.
pub async fn expire(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<TransitionResult<SessionTransition>, StoreError> {
    apply(tx, EXPIRE_SQL, id, SessionEvent::Expire).await
}

/// Set-based lazy expiry: expires every visible session of the transaction's project that
/// is `created`/`in_progress` with `expires_at <= now()` (one `UPDATE … RETURNING`), and
/// returns each with its `from_status` so the caller can write the audit and outbox rows
/// in the same transaction. Rows are locked in id order.
pub async fn expire_due(tx: &mut TenantTx<'_>) -> Result<Vec<SessionTransition>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let plan = plan(SessionEvent::Expire)?;
    let rows: Vec<TransitionRow> = sqlx::query_as(concat!(
        "WITH due AS (
             SELECT id, status AS from_status
               FROM verification_sessions
              WHERE tenant_id = $1 AND project_id = $2 AND purge_after > now()
                AND status = ANY($3) AND expires_at <= now()
              ORDER BY id
                FOR UPDATE)
         UPDATE verification_sessions AS s
            SET status = $4, expired_at = s.expires_at, updated_at = now()
           FROM due AS d
          WHERE s.id = d.id
         RETURNING ",
        session_columns!(),
        ", d.from_status"
    ))
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(&plan.allowed_from)
    .bind(plan.to.as_str())
    .fetch_all(tx.conn())
    .await?;
    let mut expired = rows
        .into_iter()
        .map(SessionTransition::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    expired.sort_by_key(|transition| transition.session.id);
    Ok(expired)
}

/// T1 of completion: `in_progress → processing` guarded by `expires_at > now()`, with
/// `submitted_at = now()` and `processing_deadline = now() + processing_timeout`, then the
/// dispatched checks (which must be `pending` checks of the session) become `running`
/// with `started_at = now()` and their bound provider. Audit (`session.submitted`) is the
/// caller's.
///
/// Errors: [`StoreError::NotFound`] when a dispatched check is not a `pending` check of
/// the session. The session update has already run in the transaction, so roll back on
/// any error.
pub async fn submit(
    tx: &mut TenantTx<'_>,
    id: SessionId,
    submission: &Submission,
) -> Result<TransitionResult<Submitted>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let distinct: HashSet<CheckId> = submission
        .dispatched
        .iter()
        .map(|dispatched| dispatched.check_id)
        .collect();
    if distinct.len() != submission.dispatched.len() {
        return Err(StoreError::misuse("a check is dispatched twice"));
    }
    let timeout_ms = i64::try_from(submission.processing_timeout.as_millis())
        .map_err(|_| StoreError::misuse("processing timeout out of range"))?;
    let plan = plan(SessionEvent::Complete)?;
    let row: Option<TransitionRow> = sqlx::query_as(SUBMIT_SQL)
        .bind(id.as_uuid())
        .bind(tenant_id.as_uuid())
        .bind(project_id.as_uuid())
        .bind(&plan.allowed_from)
        .bind(plan.to.as_str())
        .bind(timeout_ms)
        .fetch_optional(tx.conn())
        .await?;
    let Some(row) = row else {
        return not_applied(tx, id).await;
    };
    let session = Session::try_from(row.session)?;

    if !submission.dispatched.is_empty() {
        let check_ids: Vec<Uuid> = submission
            .dispatched
            .iter()
            .map(|dispatched| dispatched.check_id.as_uuid())
            .collect();
        let providers: Vec<Option<&str>> = submission
            .dispatched
            .iter()
            .map(|dispatched| dispatched.provider_id.as_ref().map(ProviderId::as_str))
            .collect();
        let marked: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE session_checks AS c
                SET status = $4, provider_id = d.provider_id, started_at = now(),
                    updated_at = now()
               FROM unnest($5::uuid[], $6::text[]) AS d(id, provider_id)
              WHERE c.id = d.id AND c.session_id = $1 AND c.tenant_id = $2
                AND c.project_id = $3 AND c.status = $7
             RETURNING c.id",
        )
        .bind(id.as_uuid())
        .bind(tenant_id.as_uuid())
        .bind(project_id.as_uuid())
        .bind(CheckStatus::Running.as_str())
        .bind(&check_ids)
        .bind(&providers)
        .bind(CheckStatus::Pending.as_str())
        .fetch_all(tx.conn())
        .await?;
        if marked.len() != check_ids.len() {
            return Err(StoreError::NotFound);
        }
    }
    let checks = checks::for_sessions(tx, &[id.as_uuid()]).await?;
    Ok(TransitionResult::Applied(Submitted { session, checks }))
}

/// Recovery, step 1: locks a `processing` session whose `processing_deadline <= now()`
/// and turns its `running` checks into `errored(timeout)` (keeping the provider bound at
/// dispatch), or `errored(engine_unavailable)` for a check dispatched with no bound engine
/// (`provider_id` null). `pending` checks stay pending (they read as `check_missing`). Returns the
/// aggregate to evaluate; then call [`finalize`] with [`FinalizeEvent::DeadlinePassed`]
/// in the same transaction.
pub async fn begin_recovery(
    tx: &mut TenantTx<'_>,
    id: SessionId,
) -> Result<TransitionResult<SessionAggregate>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let plan = plan(SessionEvent::DeadlinePassed)?;
    let row: Option<SessionSpecRow> = sqlx::query_as(concat!(
        "SELECT ",
        session_columns!(),
        ", v.spec
           FROM verification_sessions AS s
           JOIN policy_versions AS v
             ON v.tenant_id = s.tenant_id AND v.project_id = s.project_id
            AND v.policy_id = s.policy_id AND v.version = s.policy_version
          WHERE s.id = $1 AND s.tenant_id = $2 AND s.project_id = $3
            AND s.purge_after > now()
            AND s.status = ANY($4) AND s.processing_deadline <= now()
            FOR UPDATE OF s"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(&plan.allowed_from)
    .fetch_optional(tx.conn())
    .await?;
    let Some(row) = row else {
        return not_applied(tx, id).await;
    };
    // T1 stores provider_id NULL exactly for checks with no bound engine; T2 would have
    // recorded those as engine_unavailable, so recovery does too.
    sqlx::query(
        "UPDATE session_checks
            SET status = $4,
                error_code = CASE WHEN provider_id IS NULL THEN $7 ELSE $5 END,
                completed_at = now(), updated_at = now()
          WHERE session_id = $1 AND tenant_id = $2 AND project_id = $3 AND status = $6",
    )
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(CheckStatus::Errored.as_str())
    .bind(CheckErrorKind::Timeout.as_str())
    .bind(CheckStatus::Running.as_str())
    .bind(CheckErrorKind::EngineUnavailable.as_str())
    .execute(tx.conn())
    .await?;
    let aggregate = assemble(tx, vec![row])
        .await?
        .pop()
        .ok_or(StoreError::NotFound)?;
    Ok(TransitionResult::Applied(aggregate))
}

/// T2 of completion, or recovery step 2: `processing → completed`.
///
/// 1. Locks the session if its status is in the event's allowed-from set (and, for
///    [`FinalizeEvent::DeadlinePassed`], `processing_deadline <= now()`); otherwise
///    returns [`TransitionResult::NotApplied`] / [`TransitionResult::NotFound`] without
///    writing anything.
/// 2. Records `results` (write-once).
/// 3. Inserts the decision (the session's pinned policy version; the unique index on the
///    initial decision prevents double finalization).
/// 4. `UPDATE … SET status = 'completed', current_decision_id, completed_at = now() WHERE
///    id = $1 AND status = ANY($allowed_from)`.
///
/// Anything but `Applied` after step 1, and any error, means the transaction holds partial
/// writes: roll it back. The outbox row and audit (`session.completed`) are the caller's.
pub async fn finalize(
    tx: &mut TenantTx<'_>,
    id: SessionId,
    finalization: &Finalization,
) -> Result<TransitionResult<Finalized>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let plan = plan(finalization.event.event())?;
    let deadline_guard = finalization.event == FinalizeEvent::DeadlinePassed;
    let locked: Option<Uuid> = sqlx::query_scalar(
        "SELECT id
           FROM verification_sessions
          WHERE id = $1 AND tenant_id = $2 AND project_id = $3 AND purge_after > now()
            AND status = ANY($4)
            AND (NOT $5 OR processing_deadline <= now())
            FOR UPDATE",
    )
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(&plan.allowed_from)
    .bind(deadline_guard)
    .fetch_optional(tx.conn())
    .await?;
    if locked.is_none() {
        return not_applied(tx, id).await;
    }

    for update in &finalization.results {
        checks::record(tx, id, update).await?;
    }
    let decision = decisions::insert(
        tx,
        &NewDecision {
            session_id: id,
            draft: finalization.draft.clone(),
            evaluated_checks: finalization.evaluated_checks.clone(),
            decided_by: finalization.decided_by,
            supersedes: None,
        },
    )
    .await?;
    let row: Option<SessionRow> = sqlx::query_as(concat!(
        "UPDATE verification_sessions AS s
            SET status = $5, current_decision_id = $6, completed_at = now(), updated_at = now()
          WHERE s.id = $1 AND s.tenant_id = $2 AND s.project_id = $3 AND s.status = ANY($4)
         RETURNING ",
        session_columns!()
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(&plan.allowed_from)
    .bind(plan.to.as_str())
    .bind(decision.id.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let Some(row) = row else {
        return not_applied(tx, id).await;
    };
    let session = Session::try_from(row)?;
    let checks = checks::for_sessions(tx, &[id.as_uuid()]).await?;
    Ok(TransitionResult::Applied(Finalized {
        session,
        decision,
        checks,
    }))
}

/// Redaction (`POST …/redact`): cancels the session if it is active and not expired (the
/// domain's `cancel` rule and guard), and sets `purge_after = now()`, which makes the whole
/// aggregate invisible from this transaction on and due for the next purge. Audit
/// (`session.redaction_requested`, and `session.canceled` when `canceled`) and the outbox
/// row are the caller's; insert them after this call (the audit and outbox inserts do not
/// require a visible session).
///
/// [`StoreError::NotFound`] for an unknown, foreign or already invisible session (so a
/// repeated redaction is `NotFound`).
pub async fn redact(tx: &mut TenantTx<'_>, id: SessionId) -> Result<Redacted, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let plan = plan(SessionEvent::Cancel)?;
    let row: Option<RedactRow> = sqlx::query_as(concat!(
        "WITH target AS (
             SELECT id, status AS from_status,
                    (status = ANY($4) AND expires_at > now()) AS do_cancel
               FROM verification_sessions
              WHERE id = $1 AND tenant_id = $2 AND project_id = $3 AND purge_after > now()
                FOR UPDATE)
         UPDATE verification_sessions AS s
            SET status = CASE WHEN t.do_cancel THEN $5 ELSE s.status END,
                canceled_at = CASE WHEN t.do_cancel THEN now() ELSE s.canceled_at END,
                purge_after = now(),
                updated_at = now()
           FROM target AS t
          WHERE s.id = t.id
         RETURNING ",
        session_columns!(),
        ", t.from_status, t.do_cancel AS canceled"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(&plan.allowed_from)
    .bind(plan.to.as_str())
    .fetch_optional(tx.conn())
    .await?;
    let row = row.ok_or(StoreError::NotFound)?;
    Ok(Redacted {
        from_status: decode::wire(row.from_status, "verification_sessions.status")?,
        canceled: row.canceled,
        session: row.session.try_into()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_come_from_the_domain_state_machine() {
        let start = plan(SessionEvent::Start).unwrap();
        assert_eq!(start.allowed_from, vec!["created"]);
        assert_eq!(start.to, SessionStatus::InProgress);

        let cancel = plan(SessionEvent::Cancel).unwrap();
        assert_eq!(cancel.allowed_from, vec!["created", "in_progress"]);
        assert_eq!(cancel.to, SessionStatus::Canceled);

        let expire = plan(SessionEvent::Expire).unwrap();
        assert_eq!(expire.allowed_from, vec!["created", "in_progress"]);
        assert_eq!(expire.to, SessionStatus::Expired);

        let complete = plan(SessionEvent::Complete).unwrap();
        assert_eq!(complete.allowed_from, vec!["in_progress"]);
        assert_eq!(complete.to, SessionStatus::Processing);

        for event in [FinalizeEvent::RecordDecision, FinalizeEvent::DeadlinePassed] {
            let finalize = plan(event.event()).unwrap();
            assert_eq!(finalize.allowed_from, vec!["processing"]);
            assert_eq!(finalize.to, SessionStatus::Completed);
        }
    }

    #[test]
    fn transition_result_helpers() {
        let applied: TransitionResult<u8> = TransitionResult::Applied(3);
        assert_eq!(applied.clone().applied(), Some(3));
        assert_eq!(applied.map(u32::from), TransitionResult::Applied(3_u32));
        let not_applied: TransitionResult<u8> = TransitionResult::NotApplied {
            current: SessionStatus::Expired,
            expiry_due: false,
            recovery_due: false,
        };
        assert_eq!(not_applied.clone().applied(), None);
        assert_eq!(
            not_applied.map(u32::from),
            TransitionResult::NotApplied {
                current: SessionStatus::Expired,
                expiry_due: false,
                recovery_due: false,
            }
        );
        assert_eq!(
            TransitionResult::<u8>::NotFound.map(u32::from),
            TransitionResult::NotFound
        );
    }
}
