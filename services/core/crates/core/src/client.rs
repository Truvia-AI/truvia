//! The hosted page's session use cases (docs/architecture.md §5.6, §5.7; docs/api/v1.md
//! "Hosted-page (client) API").

use std::fmt;
use std::sync::Arc;

use futures::future::join_all;
use tracing::{Instrument as _, error, info};
use truvia_domain::audit::{AuditActor, AuditMetadata, AuditTarget, NoMetadata};
use truvia_domain::check::CheckStatus;
use truvia_domain::policy::CheckOptions;
use truvia_domain::session::SessionEvent;
use truvia_engines::{Dispatch, PlannedCheck};
use truvia_store::sessions::{self, SessionAggregate, TransitionResult};

use crate::error::CoreError;
use crate::lifecycle::{
    CompletionJob, MAX_ROUNDS, Next, SubmitOutcome, contention, next_step, settle,
    submit_and_complete,
};
use crate::principal::{Principal, RequestCtx};
use crate::shared::{Shared, audit, availability_of};
use crate::views::{ClientCheckView, ClientSessionView};

/// Use cases of the hosted page. Every method requires a client principal and acts on the
/// principal's own session only.
///
/// Responses never include the decision, outcome, risk, results, signals, reasons, policy
/// internals, metadata or `external_ref`, and omit passive checks.
#[derive(Clone)]
pub struct ClientSessionService {
    shared: Arc<Shared>,
}

impl fmt::Debug for ClientSessionService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSessionService")
            .finish_non_exhaustive()
    }
}

impl ClientSessionService {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// `GET /v1/client/session`: the client view after lazy expiry and recovery. Works on
    /// terminal sessions too (until the token expires).
    ///
    /// Errors: [`CoreError::NotFound`] when the session was redacted after authentication.
    pub async fn get(
        &self,
        principal: &Principal,
        _input: (),
        ctx: &RequestCtx,
    ) -> Result<ClientSessionView, CoreError> {
        let session_id = principal.client_session()?;
        let aggregate = settle(&self.shared, principal.scope(), session_id, ctx).await?;
        Ok(self.view(principal, aggregate).await)
    }

    /// `POST /v1/client/session/start`: `created → in_progress` with audit
    /// `session.started`; a no-op when already `in_progress`.
    ///
    /// Errors: [`CoreError::InvalidState`] from any other status (including a session that
    /// lazy expiry just expired); [`CoreError::NotFound`].
    pub async fn start(
        &self,
        principal: &Principal,
        _input: (),
        ctx: &RequestCtx,
    ) -> Result<ClientSessionView, CoreError> {
        let session_id = principal.client_session()?;
        let scope = principal.scope();
        for _ in 0..MAX_ROUNDS {
            let mut tx = self.shared.store.begin(scope).await?;
            match sessions::start(&mut tx, session_id).await? {
                TransitionResult::Applied(_) => {
                    audit(
                        &mut tx,
                        AuditActor::Client(session_id),
                        AuditTarget::Session(session_id),
                        AuditMetadata::SessionStarted(NoMetadata {}),
                        ctx,
                    )
                    .await?;
                    let aggregate = sessions::get(&mut tx, session_id).await?;
                    tx.commit().await?;
                    info!(session_id = %session_id, "session started");
                    return Ok(self.view(principal, aggregate).await);
                }
                TransitionResult::NotFound => return Err(CoreError::NotFound),
                TransitionResult::NotApplied { .. } => {
                    tx.rollback().await?;
                    let aggregate = settle(&self.shared, scope, session_id, ctx).await?;
                    match next_step(aggregate.session.status, SessionEvent::Start)? {
                        Next::NoOp => return Ok(self.view(principal, aggregate).await),
                        Next::Retry => {}
                    }
                }
            }
        }
        Err(contention(session_id))
    }

    /// `POST /v1/client/session/complete`, exactly as docs/architecture.md §5.6 "Complete":
    ///
    /// 1. Lazy expiry and recovery; `processing` and `completed` are no-ops that return the
    ///    current view.
    /// 2. Plans every check of the pinned policy version with the engine resolved for the
    ///    project's environment, empty evidence (v0.1 has no evidence upload) and the
    ///    policy check's options. A bound engine that requires evidence is not dispatched:
    ///    the check stays `pending` (`check_missing`). An unbound check is dispatched and
    ///    errors with `engine_unavailable`.
    /// 3. T1: `in_progress → processing` (`submitted_at`, `processing_deadline`), the
    ///    dispatched checks become `running`, audit `session.submitted`.
    /// 4. The orchestrator and T2. T1, the orchestrator and T2 run in one detached task:
    ///    dropping this future (request timeout, client disconnect) does not abort them,
    ///    not even while T1 commits. No transaction or pooled connection is held while
    ///    engines run.
    /// 5. Returns the current view: normally `completed`, or still `processing` when
    ///    finalization did not happen (the client polls; recovery finalizes after the
    ///    deadline).
    ///
    /// Errors: [`CoreError::InvalidState`] from `created`, `canceled` or `expired`
    /// (including a session that lazy expiry just expired); [`CoreError::NotFound`].
    pub async fn complete(
        &self,
        principal: &Principal,
        _input: (),
        ctx: &RequestCtx,
    ) -> Result<ClientSessionView, CoreError> {
        let session_id = principal.client_session()?;
        let scope = principal.scope();
        for _ in 0..MAX_ROUNDS {
            let aggregate = settle(&self.shared, scope, session_id, ctx).await?;
            match next_step(aggregate.session.status, SessionEvent::Complete)? {
                Next::NoOp => return Ok(self.view(principal, aggregate).await),
                Next::Retry => {}
            }

            let plan = self.plan(principal, &aggregate);
            let job = CompletionJob {
                shared: Arc::clone(&self.shared),
                scope,
                session_id,
                policy: aggregate.policy,
                plan,
                ctx: *ctx,
            };
            // From T1 on, completion runs detached: once the task is spawned, dropping this
            // future cannot leave a committed T1 without its orchestrator run and T2.
            let task = tokio::spawn(submit_and_complete(job).instrument(tracing::Span::current()));
            match task.await {
                Ok(Ok(SubmitOutcome::Submitted)) => {}
                // Changed concurrently (submitted, canceled or expired elsewhere): settle and
                // classify again.
                Ok(Ok(SubmitOutcome::NotApplied)) => continue,
                Ok(Ok(SubmitOutcome::NotFound)) => return Err(CoreError::NotFound),
                Ok(Err(failure)) => return Err(failure),
                Err(join_error) => error!(
                    session_id = %session_id,
                    panicked = join_error.is_panic(),
                    "the completion task did not finish; the session stays processing until recovery"
                ),
            }
            let aggregate = settle(&self.shared, scope, session_id, ctx).await?;
            return Ok(self.view(principal, aggregate).await);
        }
        Err(contention(session_id))
    }

    /// The dispatch set: every pending check whose engine runs (bound engines that need
    /// evidence are left pending, since no evidence can be bound in v0.1).
    fn plan(&self, principal: &Principal, aggregate: &SessionAggregate) -> Vec<PlannedCheck> {
        let resolve = principal.resolve_context();
        aggregate
            .checks
            .iter()
            .filter(|check| check.status() == CheckStatus::Pending)
            .map(|check| PlannedCheck {
                check_id: check.id,
                key: check.key.clone(),
                kind: check.engine,
                engine: self.shared.resolver.resolve(check.engine, &resolve),
                evidence: Vec::new(),
                options: aggregate
                    .policy
                    .check(&check.key)
                    .filter(|spec| spec.engine == check.engine)
                    .map_or_else(
                        || CheckOptions::default_for(check.engine),
                        |spec| spec.options,
                    ),
            })
            .filter(|check| check.dispatch() == Dispatch::Run)
            .collect()
    }

    /// The client view: interactive checks with the availability of the engine bound for
    /// the project's environment. Availability is queried concurrently, with no transaction
    /// open, each bounded by a short timeout.
    async fn view(&self, principal: &Principal, aggregate: SessionAggregate) -> ClientSessionView {
        let resolve = principal.resolve_context();
        let interactive: Vec<_> = aggregate
            .checks
            .into_iter()
            .filter(|check| !check.engine.is_passive())
            .collect();
        let engines: Vec<_> = interactive
            .iter()
            .map(|check| self.shared.resolver.resolve(check.engine, &resolve))
            .collect();
        let availability = join_all(
            engines
                .iter()
                .map(|engine| availability_of(engine.as_ref())),
        )
        .await;
        let checks = interactive
            .into_iter()
            .zip(availability)
            .map(|(check, availability)| ClientCheckView {
                id: check.id,
                status: check.status(),
                key: check.key,
                engine: check.engine,
                availability,
            })
            .collect();
        ClientSessionView {
            status: aggregate.session.status,
            expires_at: aggregate.session.expires_at,
            return_url: aggregate.session.return_url,
            checks,
        }
    }
}
