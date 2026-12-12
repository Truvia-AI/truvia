//! Session lifecycle transitions (§5.6): conditional updates, concurrency, the database
//! clock's time guards, lazy expiry, submission, finalization, recovery and redaction.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::audit::{AuditActor, AuditMetadata, AuditTarget, NoMetadata};
use truvia_domain::check::{CheckErrorKind, CheckState, CheckStatus};
use truvia_domain::decision::{DecidedBy, DecisionOutcome, ReasonCode, evaluate};
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::{CheckId, RequestId};
use truvia_domain::policy::CheckSpecInput;
use truvia_domain::session::{SessionEvent, SessionStatus, Transition, transition};
use truvia_domain::tenancy::Environment;
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::decisions::{self, NewDecision};
use truvia_store::sessions::{
    self, DispatchedCheck, Finalization, FinalizeEvent, Submission, TransitionResult,
};
use truvia_store::testing;
use truvia_store::{StoreError, conflict};

use crate::common::{self, PROCESSING_TIMEOUT};

fn not_applied<T>(current: SessionStatus, expiry_due: bool) -> TransitionResult<T> {
    TransitionResult::NotApplied {
        current,
        expiry_due,
        recovery_due: false,
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_happy_path_and_no_ops(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Test).await;
    let created = &world.session.aggregate;
    assert_eq!(created.session.status, SessionStatus::Created);
    assert_eq!(created.checks.len(), 1);
    assert_eq!(created.checks[0].status(), CheckStatus::Pending);
    assert!(!created.session.expiry_due());

    // start: created -> in_progress; again: not applied, and the domain calls it a no-op.
    let started = common::start(&db.store, world.scope(), world.id()).await;
    assert_eq!(started.from_status, SessionStatus::Created);
    assert_eq!(started.session.status, SessionStatus::InProgress);
    assert!(started.session.started_at.is_some());
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let again = sessions::start(&mut tx, world.id()).await.unwrap();
    assert_eq!(again, not_applied(SessionStatus::InProgress, false));
    assert_eq!(
        transition(SessionStatus::InProgress, SessionEvent::Start),
        Ok(Transition::NoOp)
    );
    tx.rollback().await.unwrap();

    // submit (T1): in_progress -> processing, the dispatched check runs.
    let submitted = common::submit_all(&db.store, world.scope(), created).await;
    let session = &submitted.session;
    assert_eq!(session.status, SessionStatus::Processing);
    let submitted_at = session.submitted_at.unwrap();
    assert_eq!(
        session.processing_deadline,
        Some(submitted_at + PROCESSING_TIMEOUT)
    );
    assert_eq!(submitted.checks[0].status(), CheckStatus::Running);
    assert_eq!(submitted.checks[0].provider_id, Some(common::provider()));
    assert!(submitted.checks[0].started_at.is_some());
    assert!(!session.recovery_due());

    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let again = sessions::submit(
        &mut tx,
        world.id(),
        &Submission {
            processing_timeout: PROCESSING_TIMEOUT,
            dispatched: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        again.map(|_| ()),
        not_applied(SessionStatus::Processing, false)
    );
    // Cancel is invalid while processing.
    assert_eq!(
        sessions::cancel(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Processing, false)
    );
    tx.rollback().await.unwrap();

    // finalize (T2): processing -> completed with the decision.
    let finalization = common::passing_finalization(created, &submitted);
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let finalized = common::applied(
        sessions::finalize(&mut tx, world.id(), &finalization)
            .await
            .unwrap(),
    );
    tx.commit().await.unwrap();
    assert_eq!(finalized.session.status, SessionStatus::Completed);
    assert_eq!(
        finalized.session.current_decision_id,
        Some(finalized.decision.id)
    );
    assert!(finalized.session.completed_at.is_some());
    assert_eq!(finalized.decision.outcome, DecisionOutcome::Verified);
    assert_eq!(finalized.decision.policy_id, world.policy_id);
    assert_eq!(finalized.decision.policy_version, 1);
    assert_eq!(finalized.decision.decided_by, DecidedBy::System);
    assert_eq!(
        finalized.decision.evaluated_checks,
        finalization.evaluated_checks
    );
    assert_eq!(finalized.decision.reasons, finalization.draft.reasons);
    assert_eq!(finalized.checks[0].status(), CheckStatus::Completed);
    assert_eq!(
        finalized.checks[0].state,
        CheckState::Completed(common::pass_result(0.1))
    );

    // Reads return the aggregate with the current decision.
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let aggregate = sessions::get(&mut tx, world.id()).await.unwrap();
    assert_eq!(aggregate.session, {
        let mut expected = finalized.session.clone();
        expected.observed_at = aggregate.session.observed_at;
        expected
    });
    assert_eq!(aggregate.decision.as_ref(), Some(&finalized.decision));
    assert_eq!(aggregate.checks, finalized.checks);
    assert!(aggregate.is_required(&aggregate.checks[0]));
    assert_eq!(
        decisions::get_current(&mut tx, world.id()).await.unwrap(),
        Some(finalized.decision.clone())
    );
    assert_eq!(
        decisions::get(&mut tx, finalized.decision.id)
            .await
            .unwrap(),
        finalized.decision
    );
    // Terminal: start, cancel, expire do not apply.
    assert_eq!(
        sessions::start(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Completed, false)
    );
    assert_eq!(
        sessions::cancel(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Completed, false)
    );
    assert_eq!(
        sessions::expire(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Completed, false)
    );
    // A second initial decision is rejected by the unique index.
    assert_eq!(
        decisions::insert(
            &mut tx,
            &NewDecision {
                session_id: world.id(),
                draft: finalization.draft.clone(),
                evaluated_checks: Vec::new(),
                decided_by: DecidedBy::System,
                supersedes: None,
            },
        )
        .await,
        Err(StoreError::Conflict(conflict::SESSION_ALREADY_DECIDED))
    );
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_starts_and_submits_have_one_winner(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let (scope, id) = (world.scope(), world.id());

    // Two starts: the second waits for the first's row lock, then finds in_progress.
    let mut first = db.store.begin(scope).await.unwrap();
    common::applied(sessions::start(&mut first, id).await.unwrap());
    let store = db.store.clone();
    let second = tokio::spawn(async move {
        let mut tx = store.begin(scope).await.unwrap();
        let result = sessions::start(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        result
    });
    common::wait_for_lock_waiters(&db.admin, 1).await;
    first.commit().await.unwrap();
    assert_eq!(
        second.await.unwrap(),
        not_applied(SessionStatus::InProgress, false)
    );

    // Two submits (complete): one wins, the other finds processing.
    let submission = Submission {
        processing_timeout: PROCESSING_TIMEOUT,
        dispatched: vec![DispatchedCheck {
            check_id: world.session.aggregate.checks[0].id,
            provider_id: Some(common::provider()),
        }],
    };
    let mut first = db.store.begin(scope).await.unwrap();
    common::applied(sessions::submit(&mut first, id, &submission).await.unwrap());
    let store = db.store.clone();
    let second_submission = submission.clone();
    let second = tokio::spawn(async move {
        let mut tx = store.begin(scope).await.unwrap();
        let result = sessions::submit(&mut tx, id, &second_submission)
            .await
            .unwrap()
            .map(|_| ());
        tx.rollback().await.unwrap();
        result
    });
    common::wait_for_lock_waiters(&db.admin, 1).await;
    first.commit().await.unwrap();
    assert_eq!(
        second.await.unwrap(),
        not_applied(SessionStatus::Processing, false)
    );

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_finalizations_have_one_winner(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let (scope, id) = (world.scope(), world.id());
    common::start(&db.store, scope, id).await;
    let submitted = common::submit_all(&db.store, scope, &world.session.aggregate).await;
    let finalization = common::passing_finalization(&world.session.aggregate, &submitted);

    let mut first = db.store.begin(scope).await.unwrap();
    common::applied(
        sessions::finalize(&mut first, id, &finalization)
            .await
            .unwrap(),
    );
    let store = db.store.clone();
    let second_finalization = finalization.clone();
    let second = tokio::spawn(async move {
        let mut tx = store.begin(scope).await.unwrap();
        let result = sessions::finalize(&mut tx, id, &second_finalization)
            .await
            .unwrap()
            .map(|_| ());
        // Not applied: the caller rolls back.
        tx.rollback().await.unwrap();
        result
    });
    common::wait_for_lock_waiters(&db.admin, 1).await;
    first.commit().await.unwrap();
    assert_eq!(
        second.await.unwrap(),
        not_applied(SessionStatus::Completed, false)
    );
    let decisions = common::count(
        &db.admin,
        "SELECT count(*) FROM decisions WHERE session_id = $1",
        id.as_uuid(),
    )
    .await;
    assert_eq!(decisions, 1);

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn time_guards_use_the_database_clock(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Live).await;
    let scope = world.scope();

    // Not yet expired: expire does not apply.
    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        sessions::expire(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Created, false)
    );
    tx.rollback().await.unwrap();

    // Past expires_at (database clock): start and cancel do not apply and report expiry.
    testing::backdate_expires_at(&db.admin, world.id(), Duration::from_secs(1))
        .await
        .unwrap();
    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        sessions::start(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Created, true)
    );
    assert_eq!(
        sessions::cancel(&mut tx, world.id()).await.unwrap(),
        not_applied(SessionStatus::Created, true)
    );
    let session = sessions::get_session(&mut tx, world.id()).await.unwrap();
    assert!(session.expiry_due());
    // Lazy expiry: expired_at is the logical instant expires_at.
    let expired = common::applied(sessions::expire(&mut tx, world.id()).await.unwrap());
    tx.commit().await.unwrap();
    assert_eq!(expired.from_status, SessionStatus::Created);
    assert_eq!(expired.session.status, SessionStatus::Expired);
    assert_eq!(expired.session.expired_at, Some(session.expires_at));
    assert!(!expired.session.expiry_due());

    // An in_progress session past expiry cannot be submitted; it expires from in_progress.
    let other = testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    common::start(&db.store, scope, other.id()).await;
    testing::backdate_expires_at(&db.admin, other.id(), Duration::from_millis(10))
        .await
        .unwrap();
    let mut tx = db.store.begin(scope).await.unwrap();
    let submitted = sessions::submit(
        &mut tx,
        other.id(),
        &Submission {
            processing_timeout: PROCESSING_TIMEOUT,
            dispatched: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        submitted.map(|_| ()),
        not_applied(SessionStatus::InProgress, true)
    );
    let expired = common::applied(sessions::expire(&mut tx, other.id()).await.unwrap());
    tx.commit().await.unwrap();
    assert_eq!(expired.from_status, SessionStatus::InProgress);

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn set_based_expiry_covers_only_the_projects_due_sessions(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Live).await;
    let scope = world.scope();
    let due_created = world.session.id();
    let due_started =
        testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
            .await
            .unwrap()
            .id();
    common::start(&db.store, scope, due_started).await;
    let not_due =
        testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
            .await
            .unwrap()
            .id();
    // Due, but terminal already (canceled): untouched.
    let canceled =
        testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
            .await
            .unwrap()
            .id();
    let mut tx = db.store.begin(scope).await.unwrap();
    common::applied(sessions::cancel(&mut tx, canceled).await.unwrap());
    tx.commit().await.unwrap();
    // Due sessions of a sibling project and of another tenant: untouched.
    let sibling_project =
        testing::create_project(&db.store, world.project.tenant_id, Environment::Test)
            .await
            .unwrap();
    let sibling = common::session_world_in(&db.store, sibling_project).await;
    let foreign = common::session_world(&db.store, Environment::Live).await;
    for id in [
        due_created,
        due_started,
        canceled,
        sibling.id(),
        foreign.id(),
    ] {
        testing::backdate_expires_at(&db.admin, id, Duration::from_secs(5))
            .await
            .unwrap();
    }

    let mut tx = db.store.begin(scope).await.unwrap();
    let expired = sessions::expire_due(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut summary: Vec<_> = expired
        .iter()
        .map(|t| (t.session.id, t.from_status, t.session.status))
        .collect();
    summary.sort_by_key(|(id, _, _)| *id);
    let mut expected = vec![
        (due_created, SessionStatus::Created, SessionStatus::Expired),
        (
            due_started,
            SessionStatus::InProgress,
            SessionStatus::Expired,
        ),
    ];
    expected.sort_by_key(|(id, _, _)| *id);
    assert_eq!(summary, expected);
    for transition in &expired {
        assert_eq!(
            transition.session.expired_at,
            Some(transition.session.expires_at)
        );
    }

    // Nothing left to expire.
    let mut tx = db.store.begin(scope).await.unwrap();
    assert!(sessions::expire_due(&mut tx).await.unwrap().is_empty());
    assert_eq!(
        sessions::get_session(&mut tx, not_due)
            .await
            .unwrap()
            .status,
        SessionStatus::Created
    );
    assert_eq!(
        sessions::get_session(&mut tx, canceled)
            .await
            .unwrap()
            .status,
        SessionStatus::Canceled
    );
    tx.rollback().await.unwrap();
    for id in [sibling.id(), foreign.id()] {
        let status: String =
            sqlx::query_scalar("SELECT status FROM verification_sessions WHERE id = $1")
                .bind(id.as_uuid())
                .fetch_one(&db.admin)
                .await
                .unwrap();
        assert_eq!(status, "created");
    }

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_times_out_running_checks_and_finalizes(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    // Two required checks: only the first is dispatched.
    let spec = testing::policy_spec(vec![
        CheckSpecInput::new(EngineKind::FaceLiveness),
        CheckSpecInput::new(EngineKind::Document),
    ])
    .unwrap();
    let policy = testing::create_policy(&db.store, &project, &spec)
        .await
        .unwrap();
    let session = testing::create_session(&db.store, &project, policy.id, None, &hasher)
        .await
        .unwrap();
    let (scope, id) = (project.scope(), session.id());
    let liveness = session.aggregate.checks[0].clone();
    let document = session.aggregate.checks[1].clone();
    assert_eq!(liveness.key.as_str(), "face_liveness");
    assert_eq!(document.position, 1);

    common::start(&db.store, scope, id).await;
    let mut tx = db.store.begin(scope).await.unwrap();
    common::applied(
        sessions::submit(
            &mut tx,
            id,
            &Submission {
                processing_timeout: PROCESSING_TIMEOUT,
                dispatched: vec![DispatchedCheck {
                    check_id: liveness.id,
                    provider_id: Some(common::provider()),
                }],
            },
        )
        .await
        .unwrap(),
    );
    tx.commit().await.unwrap();

    // Before the deadline: recovery does not apply.
    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        sessions::begin_recovery(&mut tx, id)
            .await
            .unwrap()
            .map(|_| ()),
        not_applied(SessionStatus::Processing, false)
    );
    tx.rollback().await.unwrap();

    testing::backdate_processing_deadline(&db.admin, id, Duration::from_secs(1))
        .await
        .unwrap();
    let mut tx = db.store.begin(scope).await.unwrap();
    assert!(
        sessions::get_session(&mut tx, id)
            .await
            .unwrap()
            .recovery_due()
    );
    let aggregate = common::applied(sessions::begin_recovery(&mut tx, id).await.unwrap());
    // The running check timed out with its bound provider; the pending one stays pending.
    assert_eq!(
        aggregate.checks[0].state,
        CheckState::Errored(CheckErrorKind::Timeout)
    );
    assert_eq!(aggregate.checks[0].provider_id, Some(common::provider()));
    assert_eq!(aggregate.checks[1].state, CheckState::Pending);
    let evaluations = aggregate.evaluations();
    let draft = evaluate(&aggregate.policy, &evaluations);
    assert_eq!(draft.outcome, DecisionOutcome::UnableToVerify);
    let finalized = common::applied(
        sessions::finalize(
            &mut tx,
            id,
            &Finalization {
                event: FinalizeEvent::DeadlinePassed,
                results: Vec::new(),
                draft,
                evaluated_checks: evaluations,
                decided_by: DecidedBy::System,
            },
        )
        .await
        .unwrap(),
    );
    tx.commit().await.unwrap();
    assert_eq!(finalized.session.status, SessionStatus::Completed);
    let codes: Vec<ReasonCode> = finalized.decision.reasons.iter().map(|r| r.code).collect();
    assert!(codes.contains(&ReasonCode::CheckErrored), "{codes:?}");
    assert!(codes.contains(&ReasonCode::CheckMissing), "{codes:?}");

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_reports_unbound_running_checks_as_engine_unavailable(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let spec = testing::policy_spec(vec![
        CheckSpecInput::new(EngineKind::FaceLiveness),
        CheckSpecInput::new(EngineKind::Document),
    ])
    .unwrap();
    let policy = testing::create_policy(&db.store, &project, &spec)
        .await
        .unwrap();
    let session = testing::create_session(&db.store, &project, policy.id, None, &hasher)
        .await
        .unwrap();
    let (scope, id) = (project.scope(), session.id());
    let unbound = session.aggregate.checks[0].clone();
    let bound = session.aggregate.checks[1].clone();

    // T1 dispatched both, the first with no bound engine; T2 never committed.
    common::start(&db.store, scope, id).await;
    let mut tx = db.store.begin(scope).await.unwrap();
    common::applied(
        sessions::submit(
            &mut tx,
            id,
            &Submission {
                processing_timeout: PROCESSING_TIMEOUT,
                dispatched: vec![
                    DispatchedCheck {
                        check_id: unbound.id,
                        provider_id: None,
                    },
                    DispatchedCheck {
                        check_id: bound.id,
                        provider_id: Some(common::provider()),
                    },
                ],
            },
        )
        .await
        .unwrap(),
    );
    tx.commit().await.unwrap();
    testing::backdate_processing_deadline(&db.admin, id, Duration::from_secs(1))
        .await
        .unwrap();

    let mut tx = db.store.begin(scope).await.unwrap();
    let aggregate = common::applied(sessions::begin_recovery(&mut tx, id).await.unwrap());
    tx.commit().await.unwrap();
    // An unbound check never had an engine: its outcome was known at T1.
    assert_eq!(
        aggregate.checks[0].state,
        CheckState::Errored(CheckErrorKind::EngineUnavailable)
    );
    assert_eq!(aggregate.checks[0].provider_id, None);
    // A bound one timed out, keeping its provider.
    assert_eq!(
        aggregate.checks[1].state,
        CheckState::Errored(CheckErrorKind::Timeout)
    );
    assert_eq!(aggregate.checks[1].provider_id, Some(common::provider()));

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn submission_rejects_foreign_or_repeated_checks(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let other = common::session_world_in(&db.store, world.project).await;
    let (scope, id) = (world.scope(), world.id());
    common::start(&db.store, scope, id).await;

    // A check of another session: NotFound, and the rollback keeps the session in_progress.
    let mut tx = db.store.begin(scope).await.unwrap();
    let result = sessions::submit(
        &mut tx,
        id,
        &Submission {
            processing_timeout: PROCESSING_TIMEOUT,
            dispatched: vec![DispatchedCheck {
                check_id: other.session.aggregate.checks[0].id,
                provider_id: None,
            }],
        },
    )
    .await;
    assert_eq!(result.map(|r| r.map(|_| ())), Err(StoreError::NotFound));
    tx.rollback().await.unwrap();

    let mut tx = db.store.begin(scope).await.unwrap();
    let check = world.session.aggregate.checks[0].id;
    let result = sessions::submit(
        &mut tx,
        id,
        &Submission {
            processing_timeout: PROCESSING_TIMEOUT,
            dispatched: vec![
                DispatchedCheck {
                    check_id: check,
                    provider_id: None,
                },
                DispatchedCheck {
                    check_id: check,
                    provider_id: None,
                },
            ],
        },
    )
    .await;
    assert!(matches!(result, Err(StoreError::Internal(_))));
    let unknown = sessions::submit(
        &mut tx,
        id,
        &Submission {
            processing_timeout: PROCESSING_TIMEOUT,
            dispatched: vec![DispatchedCheck {
                check_id: CheckId::new(),
                provider_id: None,
            }],
        },
    )
    .await;
    assert_eq!(unknown.map(|r| r.map(|_| ())), Err(StoreError::NotFound));
    tx.rollback().await.unwrap();

    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        sessions::get_session(&mut tx, id).await.unwrap().status,
        SessionStatus::InProgress
    );
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn redaction_cancels_active_sessions_and_hides_them(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Live).await;
    let scope = world.scope();

    // An active session is canceled and becomes invisible at once.
    let mut tx = db.store.begin(scope).await.unwrap();
    let redacted = sessions::redact(&mut tx, world.id()).await.unwrap();
    assert_eq!(redacted.from_status, SessionStatus::Created);
    assert!(redacted.canceled);
    assert_eq!(redacted.session.status, SessionStatus::Canceled);
    assert!(redacted.session.canceled_at.is_some());
    assert_eq!(redacted.session.purge_after, redacted.session.observed_at);
    // Audit after the redaction works even though the session is now invisible.
    audit::insert(
        &mut tx,
        &NewAuditEvent {
            actor: AuditActor::ApiKey(truvia_domain::ids::ApiKeyId::new()),
            target: AuditTarget::Session(world.id()),
            request_id: Some(RequestId::new()),
            metadata: AuditMetadata::SessionRedactionRequested(NoMetadata {}),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        sessions::get(&mut tx, world.id()).await,
        Err(StoreError::NotFound)
    );
    tx.commit().await.unwrap();

    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        sessions::get(&mut tx, world.id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        sessions::redact(&mut tx, world.id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        sessions::start(&mut tx, world.id()).await.unwrap(),
        TransitionResult::NotFound
    );
    assert!(
        audit::list_for_target(&mut tx, AuditTarget::Session(world.id()))
            .await
            .unwrap()
            .is_empty()
    );
    tx.rollback().await.unwrap();

    // A completed session keeps its status.
    let done = testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    common::complete(&db.store, scope, &done.aggregate).await;
    let mut tx = db.store.begin(scope).await.unwrap();
    let redacted = sessions::redact(&mut tx, done.id()).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(redacted.from_status, SessionStatus::Completed);
    assert!(!redacted.canceled);
    assert_eq!(redacted.session.status, SessionStatus::Completed);

    // An expiry-due session is not canceled (the cancel guard), only hidden.
    let stale = testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    testing::backdate_expires_at(&db.admin, stale.id(), Duration::from_secs(1))
        .await
        .unwrap();
    let mut tx = db.store.begin(scope).await.unwrap();
    let redacted = sessions::redact(&mut tx, stale.id()).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!redacted.canceled);
    assert_eq!(redacted.session.status, SessionStatus::Created);

    db.close().await;
}
