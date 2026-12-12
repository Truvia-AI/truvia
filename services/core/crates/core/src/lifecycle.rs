//! Lazy expiry, recovery and completion: the shared mechanics of docs/architecture.md §5.6.
//!
//! * [`settle`] reads a session and first applies whatever is due: lazy expiry (persisted in
//!   its own transaction) and recovery of a `processing` session past its deadline. Every
//!   read and write path goes through it, so no caller ever answers with stale state.
//! * [`recover`] finalizes a `processing` session whose deadline passed, in one
//!   transaction.
//! * [`submit_and_complete`] is completion from T1 on: T1, the orchestrator and T2. It runs
//!   in a detached task, so request cancellation cannot abort it, not even while T1
//!   commits.
//!
//! No transaction or pooled connection is ever held while another is opened, or while
//! engines run.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use tracing::{error, info, warn};
use truvia_domain::audit::{
    AuditActor, AuditMetadata, AuditTarget, NoMetadata, SessionCompletedMetadata,
    SessionEndedMetadata,
};
use truvia_domain::check::{CheckErrorKind, CheckEvaluation, CheckState};
use truvia_domain::decision::{DecidedBy, evaluate};
use truvia_domain::ids::{CheckId, SessionId};
use truvia_domain::policy::PolicySpec;
use truvia_domain::session::{SessionEvent, SessionStatus, Transition, transition};
use truvia_engines::{PlannedCheck, RunOutcome};
use truvia_store::checks::{CheckUpdate, SessionCheck};
use truvia_store::decisions::Decision;
use truvia_store::sessions::{
    self, DispatchedCheck, Finalization, FinalizeEvent, Session, SessionAggregate,
    SessionTransition, Submission, TransitionResult,
};
use truvia_store::{Scope, StoreError, TenantTx};

use crate::error::CoreError;
use crate::principal::RequestCtx;
use crate::shared::{Shared, audit, outbox_for};

/// How often a use case re-reads and retries when a concurrent request changed the session
/// between its read and its write. Each round implies real progress by someone else (the
/// lifecycle is acyclic), so this bound is never reached in practice.
pub(crate) const MAX_ROUNDS: usize = 4;

/// The error when [`MAX_ROUNDS`] did not suffice.
pub(crate) fn contention(session_id: SessionId) -> CoreError {
    CoreError::Internal(format!(
        "session {session_id} kept changing concurrently; gave up after {MAX_ROUNDS} attempts"
    ))
}

/// How a use case proceeds after its transition did not apply and the session was settled.
pub(crate) enum Next {
    /// The event is a no-op in the current status: answer with the current state.
    NoOp,
    /// The event is possible now (the status changed in between): try again.
    Retry,
}

/// Classifies `event` in `status` with the domain state machine: no-op, retry, or
/// [`CoreError::InvalidState`].
pub(crate) fn next_step(status: SessionStatus, event: SessionEvent) -> Result<Next, CoreError> {
    match transition(status, event) {
        Ok(Transition::NoOp) => Ok(Next::NoOp),
        Ok(Transition::To(_)) => Ok(Next::Retry),
        Err(_) => Err(CoreError::InvalidState { current: status }),
    }
}

/// Writes the audit (`session.expired {from_status}`, by the system) and outbox
/// (`verification_session.expired`) rows of a persisted expiry.
pub(crate) async fn record_expiry(
    tx: &mut TenantTx<'_>,
    expired: &SessionTransition,
    ctx: &RequestCtx,
) -> Result<(), StoreError> {
    audit(
        tx,
        AuditActor::System,
        AuditTarget::Session(expired.session.id),
        AuditMetadata::SessionExpired(SessionEndedMetadata {
            from_status: expired.from_status,
        }),
        ctx,
    )
    .await?;
    outbox_for(tx, &expired.session).await
}

/// Logs a committed expiry.
pub(crate) fn log_expiry(expired: &SessionTransition) {
    info!(
        session_id = %expired.session.id,
        from_status = %expired.from_status,
        "session expired"
    );
}

/// Writes the audit (`session.completed {decision_id, outcome}`, by the system) and outbox
/// (`verification_session.completed`) rows of a finalization.
async fn record_completion(
    tx: &mut TenantTx<'_>,
    session: &Session,
    decision: &Decision,
    ctx: &RequestCtx,
) -> Result<(), StoreError> {
    audit(
        tx,
        AuditActor::System,
        AuditTarget::Session(session.id),
        AuditMetadata::SessionCompleted(SessionCompletedMetadata {
            decision_id: decision.id,
            outcome: decision.outcome,
        }),
        ctx,
    )
    .await?;
    outbox_for(tx, session).await
}

/// Reads a session after applying what is due:
///
/// * an active session at or after `expires_at` is persisted as `expired` (with its audit
///   and outbox rows) and committed in its own transaction;
/// * a `processing` session past `processing_deadline` is finalized by [`recover`].
///
/// [`CoreError::NotFound`] for unknown, foreign, redacted or purged sessions.
pub(crate) async fn settle(
    shared: &Shared,
    scope: Scope,
    session_id: SessionId,
    ctx: &RequestCtx,
) -> Result<SessionAggregate, CoreError> {
    for _ in 0..MAX_ROUNDS {
        let mut tx = shared.store.begin(scope).await?;
        let aggregate = sessions::get(&mut tx, session_id).await?;
        if aggregate.session.expiry_due() {
            match sessions::expire(&mut tx, session_id).await? {
                TransitionResult::Applied(expired) => {
                    record_expiry(&mut tx, &expired, ctx).await?;
                    let aggregate = sessions::get(&mut tx, session_id).await?;
                    tx.commit().await?;
                    log_expiry(&expired);
                    return Ok(aggregate);
                }
                TransitionResult::NotFound => return Err(CoreError::NotFound),
                // Changed concurrently (expired, canceled or started elsewhere): re-read.
                TransitionResult::NotApplied { .. } => {
                    tx.rollback().await?;
                    continue;
                }
            }
        }
        tx.rollback().await?;
        if aggregate.session.recovery_due() {
            recover(shared, scope, session_id, ctx).await?;
            continue;
        }
        return Ok(aggregate);
    }
    Err(contention(session_id))
}

/// Recovery (§5.6): in one transaction, turns the `running` checks of a `processing`
/// session past its deadline into `errored(timeout)`, or `errored(engine_unavailable)` when
/// no engine was bound at dispatch (pending checks stay pending), evaluates
/// the policy normally and records the system decision with its outbox and audit rows. If
/// someone else finalized the session first, everything is rolled back; the caller re-reads.
pub(crate) async fn recover(
    shared: &Shared,
    scope: Scope,
    session_id: SessionId,
    ctx: &RequestCtx,
) -> Result<(), CoreError> {
    let mut tx = shared.store.begin(scope).await?;
    let aggregate = match sessions::begin_recovery(&mut tx, session_id).await? {
        TransitionResult::Applied(aggregate) => aggregate,
        TransitionResult::NotApplied { .. } | TransitionResult::NotFound => {
            tx.rollback().await?;
            return Ok(());
        }
    };
    let evaluations = aggregate.evaluations();
    let draft = evaluate(&aggregate.policy, &evaluations);
    let finalization = Finalization {
        event: FinalizeEvent::DeadlinePassed,
        results: Vec::new(),
        draft,
        evaluated_checks: evaluations,
        decided_by: DecidedBy::System,
    };
    match sessions::finalize(&mut tx, session_id, &finalization).await? {
        TransitionResult::Applied(finalized) => {
            record_completion(&mut tx, &finalized.session, &finalized.decision, ctx).await?;
            tx.commit().await?;
            warn!(
                session_id = %session_id,
                decision_id = %finalized.decision.id,
                outcome = %finalized.decision.outcome,
                "processing deadline passed; session finalized by recovery"
            );
        }
        TransitionResult::NotApplied { .. } | TransitionResult::NotFound => {
            tx.rollback().await?;
        }
    }
    Ok(())
}

/// Everything completion needs once the session was read as `in_progress`, moved into the
/// detached task.
pub(crate) struct CompletionJob {
    pub(crate) shared: Arc<Shared>,
    pub(crate) scope: Scope,
    pub(crate) session_id: SessionId,
    /// The pinned policy version's spec.
    pub(crate) policy: PolicySpec,
    /// The checks to dispatch, with their resolved engines and empty evidence.
    pub(crate) plan: Vec<PlannedCheck>,
    pub(crate) ctx: RequestCtx,
}

/// What T1 of a [`CompletionJob`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubmitOutcome {
    /// T1 committed; then the orchestrator ran and T2 finalized the session (a T2 failure is
    /// logged and leaves the session `processing` until recovery).
    Submitted,
    /// The session is no longer `in_progress` or reached `expires_at` since it was read:
    /// settle and classify again.
    NotApplied,
    /// The session is gone (redacted).
    NotFound,
}

/// Completion after the session was read as `in_progress` (§5.6 steps 2 to 4), meant to run
/// in a detached task so that request cancellation cannot abort it at any point, not even
/// while T1 commits:
///
/// * **T1:** `in_progress → processing` (`submitted_at`, `processing_deadline`), the planned
///   checks become `running`, audit `session.submitted`;
/// * then the orchestrator and **T2** ([`run_completion`]), with no transaction open while
///   engines run.
///
/// Errors: only from T1 (nothing was submitted, or the commit's outcome is unknown and
/// recovery finalizes the session after its deadline).
pub(crate) async fn submit_and_complete(job: CompletionJob) -> Result<SubmitOutcome, CoreError> {
    let CompletionJob {
        shared,
        scope,
        session_id,
        policy,
        plan,
        ctx,
    } = job;
    let submission = Submission {
        processing_timeout: shared.settings.processing_timeout,
        dispatched: plan
            .iter()
            .map(|check| DispatchedCheck {
                check_id: check.check_id,
                provider_id: check
                    .engine
                    .as_ref()
                    .map(|engine| engine.descriptor().provider_id.clone()),
            })
            .collect(),
    };
    let mut tx = shared.store.begin(scope).await?;
    let submitted = match sessions::submit(&mut tx, session_id, &submission).await? {
        TransitionResult::Applied(submitted) => submitted,
        TransitionResult::NotApplied { .. } => {
            tx.rollback().await?;
            return Ok(SubmitOutcome::NotApplied);
        }
        TransitionResult::NotFound => return Ok(SubmitOutcome::NotFound),
    };
    audit(
        &mut tx,
        AuditActor::Client(session_id),
        AuditTarget::Session(session_id),
        AuditMetadata::SessionSubmitted(NoMetadata {}),
        &ctx,
    )
    .await?;
    tx.commit().await?;
    info!(
        session_id = %session_id,
        dispatched = submission.dispatched.len(),
        checks = submitted.checks.len(),
        "session submitted"
    );
    // Logged here rather than by the request, which may be gone by now.
    if let Err(failure) = run_completion(
        &shared,
        scope,
        session_id,
        &policy,
        plan,
        submitted.checks,
        &ctx,
    )
    .await
    {
        error!(
            session_id = %session_id,
            error = %failure,
            "finalization failed; the session stays processing until recovery"
        );
    }
    Ok(SubmitOutcome::Submitted)
}

/// T2 of completion (§5.6): runs the orchestrator with no transaction open, then records the
/// check runs, evaluates the policy over every check (`checks`: all checks of the session
/// after T1, dispatched ones `running`) and finalizes the session with the system decision,
/// its outbox row and audit `session.completed`, all in one transaction that is rolled back
/// entirely when someone else (recovery) finalized the session first.
async fn run_completion(
    shared: &Shared,
    scope: Scope,
    session_id: SessionId,
    policy: &PolicySpec,
    plan: Vec<PlannedCheck>,
    checks: Vec<SessionCheck>,
    ctx: &RequestCtx,
) -> Result<(), CoreError> {
    let started = Instant::now();
    let dispatched: Vec<CheckId> = plan.iter().map(|check| check.check_id).collect();
    let runs = shared.orchestrator.run(plan, ctx.request_id).await;

    let mut results = Vec::with_capacity(dispatched.len());
    let mut states: HashMap<CheckId, CheckState> = HashMap::with_capacity(dispatched.len());
    for run in runs {
        let state = run.state();
        results.push(match run.outcome {
            RunOutcome::Completed(result) => CheckUpdate::Completed {
                check_id: run.check_id,
                result,
            },
            RunOutcome::Errored { error, provider } => CheckUpdate::Errored {
                check_id: run.check_id,
                error,
                provider_id: provider,
            },
        });
        states.insert(run.check_id, state);
    }
    // Every dispatched check gets a run; a missing one is a contract breach by the
    // orchestrator, recorded as an engine error rather than left `running` (fail closed).
    let ran: HashSet<CheckId> = states.keys().copied().collect();
    for check_id in dispatched.into_iter().filter(|id| !ran.contains(id)) {
        error!(session_id = %session_id, check_id = %check_id, "dispatched check produced no run");
        results.push(CheckUpdate::Errored {
            check_id,
            error: CheckErrorKind::EngineError,
            provider_id: None,
        });
        states.insert(check_id, CheckState::Errored(CheckErrorKind::EngineError));
    }

    let evaluations: Vec<CheckEvaluation> = checks
        .iter()
        .map(|check| {
            let mut evaluation = check.evaluation();
            if let Some(state) = states.remove(&check.id) {
                evaluation.state = state;
            }
            evaluation
        })
        .collect();
    let draft = evaluate(policy, &evaluations);
    let finalization = Finalization {
        event: FinalizeEvent::RecordDecision,
        results,
        draft,
        evaluated_checks: evaluations,
        decided_by: DecidedBy::System,
    };

    let mut tx = shared.store.begin(scope).await?;
    match sessions::finalize(&mut tx, session_id, &finalization).await? {
        TransitionResult::Applied(finalized) => {
            record_completion(&mut tx, &finalized.session, &finalized.decision, ctx).await?;
            tx.commit().await?;
            info!(
                session_id = %session_id,
                decision_id = %finalized.decision.id,
                outcome = %finalized.decision.outcome,
                duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "session completed"
            );
        }
        TransitionResult::NotApplied { current, .. } => {
            tx.rollback().await?;
            info!(
                session_id = %session_id,
                status = %current,
                "session already finalized; discarded the late check results"
            );
        }
        TransitionResult::NotFound => {
            tx.rollback().await?;
            info!(session_id = %session_id, "session disappeared before finalization");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_step_follows_the_state_machine() {
        use SessionEvent as E;
        use SessionStatus as S;
        assert!(matches!(next_step(S::InProgress, E::Start), Ok(Next::NoOp)));
        assert!(matches!(next_step(S::Created, E::Start), Ok(Next::Retry)));
        assert!(matches!(next_step(S::Canceled, E::Cancel), Ok(Next::NoOp)));
        assert!(matches!(
            next_step(S::Processing, E::Complete),
            Ok(Next::NoOp)
        ));
        assert!(matches!(
            next_step(S::Completed, E::Complete),
            Ok(Next::NoOp)
        ));
        assert_eq!(
            next_step(S::Expired, E::Cancel).err(),
            Some(CoreError::InvalidState {
                current: S::Expired
            })
        );
        assert_eq!(
            next_step(S::Created, E::Complete).err(),
            Some(CoreError::InvalidState {
                current: S::Created
            })
        );
    }

    #[test]
    fn contention_names_only_the_session() {
        let id = SessionId::new();
        let CoreError::Internal(text) = contention(id) else {
            panic!("expected an internal error");
        };
        assert!(text.contains(&id.to_string()));
    }
}
