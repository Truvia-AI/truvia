//! Session checks (docs/architecture.md §5.7).
//!
//! A session has one check per policy check, created `pending` with the session
//! ([`crate::sessions::insert`]). Results are **write-once**: besides the explicit status
//! filter below, a restrictive row-level-security policy lets `truvia_app` update only
//! `pending` and `running` checks, so a finished check can never be rewritten. Writing to a
//! finished check is reported as [`StoreError::Conflict`]`(`[`conflict::CHECK_ALREADY_FINISHED`]`)`.
//!
//! [`conflict::CHECK_ALREADY_FINISHED`]: crate::conflict::CHECK_ALREADY_FINISHED

use serde_json::Value;
use time::OffsetDateTime;
use truvia_domain::check::{
    CheckErrorKind, CheckEvaluation, CheckKey, CheckResult, CheckState, CheckStatus,
};
use truvia_domain::engine::{EngineKind, ProviderId};
use truvia_domain::ids::{CheckId, SessionId};
use uuid::Uuid;

use crate::decode;
use crate::error::{StoreError, conflict};
use crate::store::TenantTx;

/// A session check as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionCheck {
    /// Id.
    pub id: CheckId,
    /// Its session.
    pub session_id: SessionId,
    /// The policy check's key. `required` and options live in the pinned policy version.
    pub key: CheckKey,
    /// The policy check's engine kind.
    pub engine: EngineKind,
    /// Index of the check in the pinned policy's `checks`.
    pub position: u16,
    /// Status, with the result when completed or the error when errored.
    pub state: CheckState,
    /// The provider that produced the result (completed), or the provider bound when the
    /// check was dispatched or failed (running, errored), if any.
    pub provider_id: Option<ProviderId>,
    /// When the check was created (with the session).
    pub created_at: OffsetDateTime,
    /// When it was dispatched.
    pub started_at: Option<OffsetDateTime>,
    /// When it completed or errored.
    pub completed_at: Option<OffsetDateTime>,
    /// When the row last changed.
    pub updated_at: OffsetDateTime,
}

impl SessionCheck {
    /// The persisted status.
    #[must_use]
    pub const fn status(&self) -> CheckStatus {
        self.state.status()
    }

    /// The evaluator's input for this check.
    #[must_use]
    pub fn evaluation(&self) -> CheckEvaluation {
        CheckEvaluation {
            check_id: self.id,
            key: self.key.clone(),
            engine: self.engine,
            state: self.state.clone(),
        }
    }
}

/// A result or error to record on a check (see [`record`]).
#[derive(Debug, Clone, PartialEq)]
pub enum CheckUpdate {
    /// The engine returned an assessment: the check becomes `completed`, with
    /// `provider_id = result.provider.id`.
    Completed {
        /// The check.
        check_id: CheckId,
        /// The validated result (`CheckResult::validate_for` the check's engine kind).
        result: CheckResult,
    },
    /// The check failed to run: it becomes `errored`.
    Errored {
        /// The check.
        check_id: CheckId,
        /// Why.
        error: CheckErrorKind,
        /// The bound provider, if there was one. `None` keeps the provider recorded at
        /// dispatch, if any.
        provider_id: Option<ProviderId>,
    },
}

impl CheckUpdate {
    /// The check the update applies to.
    #[must_use]
    pub const fn check_id(&self) -> CheckId {
        match self {
            Self::Completed { check_id, .. } | Self::Errored { check_id, .. } => *check_id,
        }
    }
}

/// The columns of a [`CheckRow`], for `session_checks AS c`.
macro_rules! check_columns {
    () => {
        "c.id, c.session_id, c.key, c.engine, c.position, c.status, c.result, c.error_code,
         c.provider_id, c.created_at, c.started_at, c.completed_at, c.updated_at"
    };
}
pub(crate) use check_columns;

#[derive(sqlx::FromRow)]
pub(crate) struct CheckRow {
    id: Uuid,
    session_id: Uuid,
    key: String,
    engine: String,
    position: i16,
    status: String,
    result: Option<Value>,
    error_code: Option<String>,
    provider_id: Option<String>,
    created_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    completed_at: Option<OffsetDateTime>,
    updated_at: OffsetDateTime,
}

impl TryFrom<CheckRow> for SessionCheck {
    type Error = StoreError;

    fn try_from(row: CheckRow) -> Result<Self, Self::Error> {
        let status: CheckStatus = decode::wire(row.status, "session_checks.status")?;
        let state = match status {
            CheckStatus::Pending => CheckState::Pending,
            CheckStatus::Running => CheckState::Running,
            CheckStatus::Completed => {
                let result = row
                    .result
                    .ok_or_else(|| StoreError::invalid_stored("session_checks.result"))?;
                CheckState::Completed(decode::from_json(result, "session_checks.result")?)
            }
            CheckStatus::Errored => {
                let error = row
                    .error_code
                    .ok_or_else(|| StoreError::invalid_stored("session_checks.error_code"))?;
                CheckState::Errored(decode::wire(error, "session_checks.error_code")?)
            }
        };
        let provider_id = row
            .provider_id
            .map(|id| {
                ProviderId::parse(&id)
                    .map_err(|_| StoreError::invalid_stored("session_checks.provider_id"))
            })
            .transpose()?;
        Ok(Self {
            id: CheckId::from_uuid(row.id),
            session_id: SessionId::from_uuid(row.session_id),
            key: CheckKey::parse(&row.key)
                .map_err(|_| StoreError::invalid_stored("session_checks.key"))?,
            engine: decode::wire(row.engine, "session_checks.engine")?,
            position: u16::try_from(row.position)
                .map_err(|_| StoreError::invalid_stored("session_checks.position"))?,
            state,
            provider_id,
            created_at: row.created_at,
            started_at: row.started_at,
            completed_at: row.completed_at,
            updated_at: row.updated_at,
        })
    }
}

/// Decodes rows into checks.
pub(crate) fn decode_rows(rows: Vec<CheckRow>) -> Result<Vec<SessionCheck>, StoreError> {
    rows.into_iter().map(SessionCheck::try_from).collect()
}

/// The checks of the given sessions, ordered by session and position. Callers have already
/// established that the sessions are visible.
pub(crate) async fn for_sessions(
    tx: &mut TenantTx<'_>,
    session_ids: &[Uuid],
) -> Result<Vec<SessionCheck>, StoreError> {
    if session_ids.is_empty() {
        return Ok(Vec::new());
    }
    let (tenant_id, project_id) = tx.project_scope()?;
    let rows: Vec<CheckRow> = sqlx::query_as(concat!(
        "SELECT ",
        check_columns!(),
        " FROM session_checks AS c
          WHERE c.session_id = ANY($1) AND c.tenant_id = $2 AND c.project_id = $3
          ORDER BY c.session_id, c.position"
    ))
    .bind(session_ids)
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    decode_rows(rows)
}

/// The checks of a visible session (not past `purge_after`), in policy order. An unknown
/// or invisible session has no checks.
pub async fn list_for_session(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
) -> Result<Vec<SessionCheck>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let rows: Vec<CheckRow> = sqlx::query_as(concat!(
        "SELECT ",
        check_columns!(),
        " FROM session_checks AS c
           JOIN verification_sessions AS s
             ON s.tenant_id = c.tenant_id AND s.project_id = c.project_id AND s.id = c.session_id
          WHERE c.session_id = $1 AND c.tenant_id = $2 AND c.project_id = $3
            AND s.purge_after > now()
          ORDER BY c.position"
    ))
    .bind(session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    decode_rows(rows)
}

/// Why an update matched no row: the check is finished (write-once) or does not exist in
/// a visible session.
async fn explain_unmatched(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
    check_id: CheckId,
) -> Result<StoreError, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
               FROM session_checks AS c
               JOIN verification_sessions AS s
                 ON s.tenant_id = c.tenant_id AND s.project_id = c.project_id
                AND s.id = c.session_id
              WHERE c.id = $1 AND c.session_id = $2 AND c.tenant_id = $3 AND c.project_id = $4
                AND s.purge_after > now())",
    )
    .bind(check_id.as_uuid())
    .bind(session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    Ok(if exists {
        StoreError::Conflict(conflict::CHECK_ALREADY_FINISHED)
    } else {
        StoreError::NotFound
    })
}

/// Records a completed result: `status = 'completed'`, `result`, `provider_id =
/// result.provider.id`, `completed_at = now()`. Only a `pending` or `running` check of a
/// visible session is updated.
///
/// Errors: [`StoreError::Conflict`]`(check_already_finished)` when the check is already
/// `completed` or `errored`; [`StoreError::NotFound`] when the check is not in the session
/// or the session is invisible.
pub async fn record_result(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
    check_id: CheckId,
    result: &CheckResult,
) -> Result<SessionCheck, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let json = decode::to_json(result, "the check result")?;
    let row: Option<CheckRow> = sqlx::query_as(concat!(
        "UPDATE session_checks AS c
            SET status = $5, result = $6, provider_id = $7, completed_at = now(),
                updated_at = now()
          WHERE c.id = $1 AND c.session_id = $2 AND c.tenant_id = $3 AND c.project_id = $4
            AND c.status = ANY($8)
            AND EXISTS (
                SELECT 1 FROM verification_sessions AS s
                 WHERE s.tenant_id = c.tenant_id AND s.project_id = c.project_id
                   AND s.id = c.session_id AND s.purge_after > now())
         RETURNING ",
        check_columns!()
    ))
    .bind(check_id.as_uuid())
    .bind(session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(CheckStatus::Completed.as_str())
    .bind(json)
    .bind(result.provider.id().as_str())
    .bind(unfinished_statuses())
    .fetch_optional(tx.conn())
    .await?;
    match row {
        Some(row) => row.try_into(),
        None => Err(explain_unmatched(tx, session_id, check_id).await?),
    }
}

/// Records an error: `status = 'errored'`, `error_code`, `completed_at = now()`, and
/// `provider_id = coalesce(provider_id, <recorded provider>)`, so the provider bound at
/// dispatch is kept when `provider_id` is `None`. Same rules and errors as
/// [`record_result`].
pub async fn record_error(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
    check_id: CheckId,
    error: CheckErrorKind,
    provider_id: Option<&ProviderId>,
) -> Result<SessionCheck, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: Option<CheckRow> = sqlx::query_as(concat!(
        "UPDATE session_checks AS c
            SET status = $5, error_code = $6, provider_id = coalesce($7, c.provider_id),
                completed_at = now(), updated_at = now()
          WHERE c.id = $1 AND c.session_id = $2 AND c.tenant_id = $3 AND c.project_id = $4
            AND c.status = ANY($8)
            AND EXISTS (
                SELECT 1 FROM verification_sessions AS s
                 WHERE s.tenant_id = c.tenant_id AND s.project_id = c.project_id
                   AND s.id = c.session_id AND s.purge_after > now())
         RETURNING ",
        check_columns!()
    ))
    .bind(check_id.as_uuid())
    .bind(session_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(CheckStatus::Errored.as_str())
    .bind(error.as_str())
    .bind(provider_id.map(ProviderId::as_str))
    .bind(unfinished_statuses())
    .fetch_optional(tx.conn())
    .await?;
    match row {
        Some(row) => row.try_into(),
        None => Err(explain_unmatched(tx, session_id, check_id).await?),
    }
}

/// Records one [`CheckUpdate`] (see [`record_result`] and [`record_error`]).
pub async fn record(
    tx: &mut TenantTx<'_>,
    session_id: SessionId,
    update: &CheckUpdate,
) -> Result<SessionCheck, StoreError> {
    match update {
        CheckUpdate::Completed { check_id, result } => {
            record_result(tx, session_id, *check_id, result).await
        }
        CheckUpdate::Errored {
            check_id,
            error,
            provider_id,
        } => record_error(tx, session_id, *check_id, *error, provider_id.as_ref()).await,
    }
}

/// The statuses a check may still be updated from (the write-once rule).
pub(crate) fn unfinished_statuses() -> Vec<&'static str> {
    [CheckStatus::Pending, CheckStatus::Running]
        .iter()
        .map(|status| status.as_str())
        .collect()
}
