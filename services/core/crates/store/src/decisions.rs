//! Decisions (docs/architecture.md §5.8). Append-only: a superseded decision stays and the
//! session's `current_decision_id` moves.
//!
//! The usual way to record the initial decision is [`crate::sessions::finalize`], which
//! inserts it and completes the session in one step. [`insert`] is the building block.

use serde_json::Value;
use time::OffsetDateTime;
use truvia_domain::check::CheckEvaluation;
use truvia_domain::decision::{DecidedBy, DecisionDraft, DecisionOutcome, Reason, RiskAssessment};
use truvia_domain::engine::{AssuranceLevel, RiskScore};
use truvia_domain::ids::{DecisionId, PolicyId, SessionId};
use uuid::Uuid;

use crate::decode;
use crate::error::StoreError;
use crate::store::TenantTx;

/// A decision to record.
#[derive(Debug, Clone, PartialEq)]
pub struct NewDecision {
    /// The session. The decision takes the session's pinned policy version.
    pub session_id: SessionId,
    /// The evaluator's output.
    pub draft: DecisionDraft,
    /// The evaluator's inputs (snapshot).
    pub evaluated_checks: Vec<CheckEvaluation>,
    /// Who decided.
    pub decided_by: DecidedBy,
    /// The decision this one supersedes (future human review); `None` for the initial one.
    pub supersedes: Option<DecisionId>,
}

/// A recorded decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// Id.
    pub id: DecisionId,
    /// The session.
    pub session_id: SessionId,
    /// The policy the session pinned.
    pub policy_id: PolicyId,
    /// The pinned version.
    pub policy_version: u32,
    /// The outcome.
    pub outcome: DecisionOutcome,
    /// The highest risk score over completed checks, with its band.
    pub risk: Option<RiskAssessment>,
    /// The reported assurance.
    pub assurance: AssuranceLevel,
    /// The reasons; `reasons[0]` explains the outcome.
    pub reasons: Vec<Reason>,
    /// The evaluator's inputs.
    pub evaluated_checks: Vec<CheckEvaluation>,
    /// The evaluator version.
    pub evaluator_version: String,
    /// Who decided.
    pub decided_by: DecidedBy,
    /// The superseded decision, if any.
    pub supersedes_decision_id: Option<DecisionId>,
    /// When the decision was recorded.
    pub decided_at: OffsetDateTime,
}

/// The columns of a [`DecisionRow`], for `decisions AS d`.
macro_rules! decision_columns {
    () => {
        "d.id, d.session_id, d.policy_id, d.policy_version, d.outcome, d.risk_score,
         d.risk_level, d.assurance, d.reasons, d.evaluated_checks, d.evaluator_version,
         d.decided_by, d.supersedes_decision_id, d.decided_at"
    };
}

#[derive(sqlx::FromRow)]
pub(crate) struct DecisionRow {
    id: Uuid,
    session_id: Uuid,
    policy_id: Uuid,
    policy_version: i32,
    outcome: String,
    risk_score: Option<f64>,
    risk_level: Option<String>,
    assurance: String,
    reasons: Value,
    evaluated_checks: Value,
    evaluator_version: String,
    decided_by: String,
    supersedes_decision_id: Option<Uuid>,
    decided_at: OffsetDateTime,
}

impl TryFrom<DecisionRow> for Decision {
    type Error = StoreError;

    fn try_from(row: DecisionRow) -> Result<Self, Self::Error> {
        let risk = match (row.risk_score, row.risk_level) {
            (None, None) => None,
            (Some(score), Some(level)) => Some(RiskAssessment {
                score: RiskScore::new(score)
                    .map_err(|_| StoreError::invalid_stored("decisions.risk_score"))?,
                level: decode::wire(level, "decisions.risk_level")?,
            }),
            _ => return Err(StoreError::invalid_stored("decisions.risk_level")),
        };
        Ok(Self {
            id: DecisionId::from_uuid(row.id),
            session_id: SessionId::from_uuid(row.session_id),
            policy_id: PolicyId::from_uuid(row.policy_id),
            policy_version: decode::version(row.policy_version, "decisions.policy_version")?,
            outcome: decode::wire(row.outcome, "decisions.outcome")?,
            risk,
            assurance: decode::wire(row.assurance, "decisions.assurance")?,
            reasons: decode::from_json(row.reasons, "decisions.reasons")?,
            evaluated_checks: decode::from_json(
                row.evaluated_checks,
                "decisions.evaluated_checks",
            )?,
            evaluator_version: row.evaluator_version,
            decided_by: decode::wire(row.decided_by, "decisions.decided_by")?,
            supersedes_decision_id: row.supersedes_decision_id.map(DecisionId::from_uuid),
            decided_at: row.decided_at,
        })
    }
}

/// Inserts a decision for a visible session (not past `purge_after`), taking the session's
/// pinned `policy_id` and `policy_version`. It does not touch the session; see
/// [`crate::sessions::finalize`].
///
/// Errors: [`StoreError::NotFound`] for an unknown or invisible session, or a `supersedes`
/// decision of another session; [`StoreError::Conflict`] with
/// [`crate::conflict::SESSION_ALREADY_DECIDED`] when the session already has its initial
/// decision, or [`crate::conflict::DECISION_ALREADY_SUPERSEDED`].
pub async fn insert(tx: &mut TenantTx<'_>, decision: &NewDecision) -> Result<Decision, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let draft = &decision.draft;
    let reasons = decode::to_json(&draft.reasons, "the decision reasons")?;
    let evaluated = decode::to_json(&decision.evaluated_checks, "the evaluated checks")?;
    let row: Option<DecisionRow> = sqlx::query_as(concat!(
        "INSERT INTO decisions AS d (
             id, tenant_id, project_id, session_id, policy_id, policy_version, outcome,
             risk_score, risk_level, assurance, reasons, evaluated_checks, evaluator_version,
             decided_by, supersedes_decision_id, decided_at)
         SELECT $1, s.tenant_id, s.project_id, s.id, s.policy_id, s.policy_version, $5,
                $6, $7, $8, $9, $10, $11, $12, $13, now()
           FROM verification_sessions AS s
          WHERE s.id = $2 AND s.tenant_id = $3 AND s.project_id = $4
            AND s.purge_after > now()
         RETURNING ",
        decision_columns!()
    ))
    .bind(DecisionId::new().as_uuid())
    .bind(decision.session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(draft.outcome.as_str())
    .bind(draft.risk.map(|risk| risk.score.get()))
    .bind(draft.risk.map(|risk| risk.level.as_str()))
    .bind(draft.assurance.as_str())
    .bind(reasons)
    .bind(evaluated)
    .bind(draft.evaluator_version.as_str())
    .bind(decision.decided_by.as_str())
    .bind(decision.supersedes.map(DecisionId::as_uuid))
    .fetch_optional(tx.conn())
    .await?;
    row.ok_or(StoreError::NotFound)?.try_into()
}

/// Reads a decision of a visible session.
pub async fn get(tx: &mut TenantTx<'_>, id: DecisionId) -> Result<Decision, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: DecisionRow = sqlx::query_as(concat!(
        "SELECT ",
        decision_columns!(),
        " FROM decisions AS d
           JOIN verification_sessions AS s
             ON s.tenant_id = d.tenant_id AND s.project_id = d.project_id AND s.id = d.session_id
          WHERE d.id = $1 AND d.tenant_id = $2 AND d.project_id = $3
            AND s.purge_after > now()"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// The session's current decision (`current_decision_id`): `None` unless the session is
/// `completed`. [`StoreError::NotFound`] for an unknown or invisible session.
pub async fn get_current(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
) -> Result<Option<Decision>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let current: Option<Option<Uuid>> = sqlx::query_scalar(
        "SELECT current_decision_id
           FROM verification_sessions
          WHERE id = $1 AND tenant_id = $2 AND project_id = $3 AND purge_after > now()",
    )
    .bind(session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    match current {
        None => Err(StoreError::NotFound),
        Some(None) => Ok(None),
        Some(Some(id)) => get(tx, DecisionId::from_uuid(id)).await.map(Some),
    }
}

/// The given decisions, by id. Callers have already established that their sessions are
/// visible.
pub(crate) async fn by_ids(
    tx: &mut TenantTx<'_>,
    ids: &[Uuid],
) -> Result<Vec<Decision>, StoreError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (tenant_id, project_id) = tx.project_scope()?;
    let rows: Vec<DecisionRow> = sqlx::query_as(concat!(
        "SELECT ",
        decision_columns!(),
        " FROM decisions AS d
          WHERE d.id = ANY($1) AND d.tenant_id = $2 AND d.project_id = $3"
    ))
    .bind(ids)
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    rows.into_iter().map(Decision::try_from).collect()
}
