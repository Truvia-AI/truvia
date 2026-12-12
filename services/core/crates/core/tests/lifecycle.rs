//! Lazy expiry and recovery (docs/architecture.md §5.6): every read and write path applies
//! what is due before answering, and persists it even when the request then fails.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_core::{CoreError, CreateSession, CreatedSession, ListSessions, PageParams, Principal};
use truvia_domain::check::{CheckErrorKind, CheckStatus};
use truvia_domain::decision::{DecisionOutcome, ReasonCode};
use truvia_domain::engine::{EngineKind, ProviderId};
use truvia_domain::ids::PolicyId;
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::ExternalRef;
use truvia_engines::VerificationEngine;
use truvia_engines::testing::MockEngine;
use truvia_store::sessions::{self, DispatchedCheck, Submission, TransitionResult};
use truvia_store::testing;

use common::{Options, World, ctx, liveness_spec};

const PAST: Duration = Duration::from_secs(1);

/// A two-check policy: `face_liveness` is dispatched, `challenge` stays pending.
fn two_check_spec() -> serde_json::Value {
    json!({"checks": [{"engine": "face_liveness"}, {"engine": "challenge"}]})
}

fn liveness_provider() -> ProviderId {
    ProviderId::parse("mock:face_liveness").unwrap()
}

/// A session that was started and submitted (its first check `running`) but never
/// finalized, as if the process died during T2. Returns the session and its client.
async fn stuck_in_processing(world: &World, policy: PolicyId) -> (CreatedSession, Principal) {
    stuck_in_processing_with(world, policy, Some(liveness_provider())).await
}

/// [`stuck_in_processing`] with the first check dispatched to `provider_id` (`None`: no
/// engine was bound, so T2 would have recorded `engine_unavailable`).
async fn stuck_in_processing_with(
    world: &World,
    policy: PolicyId,
    provider_id: Option<ProviderId>,
) -> (CreatedSession, Principal) {
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    let mut tx = world.db.store.begin(world.project.scope()).await.unwrap();
    let submitted = sessions::submit(
        &mut tx,
        created.session.id,
        &Submission {
            processing_timeout: Duration::from_secs(30),
            dispatched: vec![DispatchedCheck {
                check_id: created.session.checks[0].id,
                provider_id,
            }],
        },
    )
    .await
    .unwrap();
    assert!(matches!(submitted, TransitionResult::Applied(_)));
    tx.commit().await.unwrap();
    (created, client)
}

async fn backdate_deadline(world: &World, created: &CreatedSession) {
    testing::backdate_processing_deadline(&world.db.admin, created.session.id, PAST)
        .await
        .unwrap();
}

async fn backdate_expiry(world: &World, created: &CreatedSession) {
    testing::backdate_expires_at(&world.db.admin, created.session.id, PAST)
        .await
        .unwrap();
}

/// Asserts the recovery outcome of a [`stuck_in_processing`] two-check session.
async fn assert_recovered(world: &World, created: &CreatedSession) {
    let id = created.session.id;
    assert_eq!(world.stored_status(id).await, "completed");
    assert_eq!(world.decisions(id).await, 1);
    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    let running = &view.checks[0];
    assert_eq!(running.status, CheckStatus::Errored);
    let error = running.error.as_ref().unwrap();
    assert_eq!(error.code, CheckErrorKind::Timeout);
    assert_eq!(error.provider, Some(liveness_provider()));
    assert_eq!(
        view.checks[1].status,
        CheckStatus::Pending,
        "pending stays pending"
    );
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    let codes: Vec<_> = decision.reasons.iter().map(|r| r.code).collect();
    assert_eq!(codes, [ReasonCode::CheckErrored, ReasonCode::CheckMissing]);
    let audit = world.audit(id).await;
    let (action, actor, metadata) = audit.last().unwrap();
    assert_eq!(
        (action.as_str(), actor.as_str()),
        ("session.completed", "system")
    );
    assert_eq!(
        metadata,
        &json!({"decision_id": decision.id.to_string(), "outcome": "unable_to_verify"})
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.completed"]
    );
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_finalizes_processing_sessions_past_their_deadline(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(two_check_spec()).await;
    let (created, _) = stuck_in_processing(&world, policy).await;
    let id = created.session.id;

    // Before the deadline nothing happens.
    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Processing);
    assert_eq!(view.checks[0].status, CheckStatus::Running);
    assert!(view.decision.is_none());

    backdate_deadline(&world, &created).await;
    assert_eq!(
        world.stored_status(id).await,
        "processing",
        "nothing runs by itself"
    );
    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert!(view.decision.is_some());
    assert_recovered(&world, &created).await;
    // Idempotent: reading again records nothing new.
    world.get(id).await.unwrap();
    assert_eq!(world.decisions(id).await, 1);
    assert_eq!(
        world.audit_actions(id).await,
        ["session.created", "session.started", "session.completed"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_reports_an_unbound_check_as_engine_unavailable(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world
        .policy(json!({
            "checks": [{"engine": "face_liveness"}],
            "decision": {"on_engine_unavailable": "review"}
        }))
        .await;
    let (created, _) = stuck_in_processing_with(&world, policy, None).await;
    backdate_deadline(&world, &created).await;

    let view = world.get(created.session.id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    let error = view.checks[0].error.as_ref().unwrap();
    assert_eq!(error.code, CheckErrorKind::EngineUnavailable);
    assert_eq!(error.provider, None);
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::ReviewRequired);
    assert_eq!(decision.reasons[0].code, ReasonCode::EngineUnavailable);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn recovery_runs_on_every_path(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(two_check_spec()).await;

    let (created, client) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    let view = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert_recovered(&world, &created).await;

    let (created, client) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    let view = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert_recovered(&world, &created).await;

    let (created, client) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    assert_eq!(
        world.core.client.start(&client, (), &ctx()).await,
        Err(CoreError::InvalidState {
            current: SessionStatus::Completed
        })
    );
    assert_recovered(&world, &created).await;

    let (created, _) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    assert_eq!(
        world
            .core
            .sessions
            .cancel(&world.principal, created.session.id, &ctx())
            .await,
        Err(CoreError::InvalidState {
            current: SessionStatus::Completed
        })
    );
    assert_recovered(&world, &created).await;

    let (created, _) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    let listed = world
        .core
        .sessions
        .list(&world.principal, ListSessions::default(), &ctx())
        .await
        .unwrap();
    let item = listed
        .items
        .iter()
        .find(|s| s.id == created.session.id)
        .unwrap();
    assert_eq!(item.status, SessionStatus::Completed);
    assert!(item.decision.is_some());
    assert_recovered(&world, &created).await;

    let (created, _) = stuck_in_processing(&world, policy).await;
    backdate_deadline(&world, &created).await;
    world
        .core
        .sessions
        .redact(&world.principal, created.session.id, &ctx())
        .await
        .unwrap();
    assert_eq!(world.stored_status(created.session.id).await, "completed");
    assert_eq!(world.decisions(created.session.id).await, 1);
    assert_eq!(
        world.audit_actions(created.session.id).await,
        [
            "session.created",
            "session.started",
            "session.completed",
            "session.redaction_requested"
        ]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn late_check_results_lose_to_recovery(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_millis(1500)));
    let options = Options {
        engine_timeout: Duration::from_secs(5),
        ..Options::engines(vec![Arc::clone(&engine) as Arc<dyn VerificationEngine>])
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();

    // The completing request runs detached; while the engine is still working, the
    // deadline passes and a read recovers the session.
    let core = world.core.clone();
    let completing = tokio::spawn(async move { core.client.complete(&client, (), &ctx()).await });
    while engine.request_count() == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    backdate_deadline(&world, &created).await;
    let recovered = world.get(id).await.unwrap();
    assert_eq!(recovered.status, SessionStatus::Completed);
    assert_eq!(
        recovered.checks[0].error.as_ref().unwrap().code,
        CheckErrorKind::Timeout
    );

    // T2 then finds the session finalized and rolls back: the pass is discarded.
    let view = completing.await.unwrap().unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert_eq!(engine.request_count(), 1);
    assert_eq!(world.decisions(id).await, 1);
    let after = world.get(id).await.unwrap();
    assert_eq!(after, recovered, "the late result changed nothing");
    assert_eq!(
        after.decision.unwrap().reasons[0].code,
        ReasonCode::CheckErrored
    );
    assert_eq!(
        world.audit_actions(id).await,
        [
            "session.created",
            "session.started",
            "session.submitted",
            "session.completed"
        ]
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.completed"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_reads_recover_a_session_exactly_once(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(two_check_spec()).await;
    let (created, client) = stuck_in_processing(&world, policy).await;
    let id = created.session.id;
    backdate_deadline(&world, &created).await;

    // Every read and write path races to recover the same session.
    let core = &world.core;
    let api = &world.principal;
    let statuses = futures::future::join_all((0..12).map(|i| async move {
        let ctx = ctx();
        match i % 4 {
            0 => core.sessions.get(api, id, &ctx).await.map(|s| s.status),
            1 => core.client.get(&client, (), &ctx).await.map(|s| s.status),
            2 => core
                .client
                .complete(&client, (), &ctx)
                .await
                .map(|s| s.status),
            _ => core
                .sessions
                .list(api, ListSessions::default(), &ctx)
                .await
                .map(|page| page.items[0].status),
        }
    }))
    .await;
    for status in statuses {
        assert_eq!(status, Ok(SessionStatus::Completed));
    }
    assert_recovered(&world, &created).await;
    assert_eq!(
        world.audit_actions(id).await,
        ["session.created", "session.started", "session.completed"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_reads_expire_a_session_exactly_once(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    let client = world.client(&created).await;
    backdate_expiry(&world, &created).await;

    let core = &world.core;
    let api = &world.principal;
    let expired = CoreError::InvalidState {
        current: SessionStatus::Expired,
    };
    let results = futures::future::join_all((0..12).map(|i| async move {
        let ctx = ctx();
        match i % 6 {
            0 => core.sessions.get(api, id, &ctx).await.map(|s| s.status),
            1 => core
                .sessions
                .list(api, ListSessions::default(), &ctx)
                .await
                .map(|page| page.items[0].status),
            2 => core.sessions.cancel(api, id, &ctx).await.map(|s| s.status),
            3 => core.client.get(&client, (), &ctx).await.map(|s| s.status),
            4 => core.client.start(&client, (), &ctx).await.map(|s| s.status),
            _ => core
                .client
                .complete(&client, (), &ctx)
                .await
                .map(|s| s.status),
        }
    }))
    .await;
    for (i, result) in results.into_iter().enumerate() {
        if matches!(i % 6, 2 | 4 | 5) {
            assert_eq!(result, Err(expired.clone()), "write {i}");
        } else {
            assert_eq!(result, Ok(SessionStatus::Expired), "read {i}");
        }
    }
    assert_eq!(world.stored_status(id).await, "expired");
    assert_eq!(
        world.audit_actions(id).await,
        ["session.created", "session.expired"]
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.expired"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn processing_sessions_do_not_expire(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(two_check_spec()).await;
    let (created, _) = stuck_in_processing(&world, policy).await;
    backdate_expiry(&world, &created).await;
    let view = world.get(created.session.id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Processing);
    assert!(view.expired_at.is_none());
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn reads_expire_due_sessions(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;

    // Business API read.
    let created = world.session(policy).await;
    let id = created.session.id;
    backdate_expiry(&world, &created).await;
    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Expired);
    assert_eq!(
        view.expired_at,
        Some(view.expires_at),
        "expired at the logical instant"
    );
    let audit = world.audit(id).await;
    assert_eq!(audit.len(), 2);
    assert_eq!(
        (audit[1].0.as_str(), audit[1].1.as_str(), &audit[1].2),
        (
            "session.expired",
            "system",
            &json!({"from_status": "created"})
        )
    );
    let outbox = world.outbox(id).await;
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].0, "verification_session.expired");
    assert_eq!(outbox[0].1["status"], json!("expired"));
    // Reading again changes nothing.
    assert_eq!(world.get(id).await.unwrap(), view);
    assert_eq!(world.audit(id).await.len(), 2);

    // Client read (the principal was authenticated before expiry).
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    backdate_expiry(&world, &created).await;
    let view = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(view.status, SessionStatus::Expired);
    assert_eq!(
        world.audit(created.session.id).await.last().unwrap().2,
        json!({"from_status": "in_progress"})
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn list_expires_due_sessions_set_based(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;

    // Expired off the page: the due sessions are older than the one-item page.
    let due = world.session(policy).await;
    let also_due = world.session(policy).await;
    let fresh = world.session(policy).await;
    backdate_expiry(&world, &due).await;
    backdate_expiry(&world, &also_due).await;
    let one = ListSessions {
        page: PageParams {
            limit: Some(1),
            cursor: None,
        },
        external_ref: None,
    };
    let listed = world
        .core
        .sessions
        .list(&world.principal, one, &ctx())
        .await
        .unwrap();
    let page: Vec<_> = listed.items.iter().map(|s| (s.id, s.status)).collect();
    assert_eq!(page, [(fresh.session.id, SessionStatus::Created)]);
    assert_expired_by_the_set_based_pass(&world, &[&due, &also_due]).await;
    assert!(world.outbox(fresh.session.id).await.is_empty());

    // Expired outside the filter: an external_ref filter does not narrow the pass.
    let due = world.session(policy).await;
    let also_due = world.session(policy).await;
    let filtered = world
        .create_session(CreateSession {
            policy_id: Some(policy.to_string()),
            external_ref: Some("user_filtered".to_owned()),
            ..CreateSession::default()
        })
        .await
        .unwrap();
    backdate_expiry(&world, &due).await;
    backdate_expiry(&world, &also_due).await;
    let by_ref = ListSessions {
        page: PageParams::default(),
        external_ref: Some(ExternalRef::parse("user_filtered").unwrap()),
    };
    let listed = world
        .core
        .sessions
        .list(&world.principal, by_ref, &ctx())
        .await
        .unwrap();
    let page: Vec<_> = listed.items.iter().map(|s| (s.id, s.status)).collect();
    assert_eq!(page, [(filtered.session.id, SessionStatus::Created)]);
    assert_expired_by_the_set_based_pass(&world, &[&due, &also_due]).await;
    assert!(world.outbox(filtered.session.id).await.is_empty());

    // The default page shows every session with its settled status.
    let listed = world
        .core
        .sessions
        .list(&world.principal, ListSessions::default(), &ctx())
        .await
        .unwrap();
    let statuses: Vec<_> = listed.items.iter().map(|s| s.status).collect();
    assert_eq!(
        statuses,
        [
            SessionStatus::Created,
            SessionStatus::Expired,
            SessionStatus::Expired,
            SessionStatus::Created,
            SessionStatus::Expired,
            SessionStatus::Expired,
        ]
    );
    world.close().await;
}

/// Asserts each session is stored `expired` with exactly one `session.expired` audit row and
/// one `verification_session.expired` outbox row.
async fn assert_expired_by_the_set_based_pass(world: &World, sessions: &[&CreatedSession]) {
    for created in sessions {
        let id = created.session.id;
        assert_eq!(world.stored_status(id).await, "expired");
        assert_eq!(
            world.audit_actions(id).await,
            ["session.created", "session.expired"]
        );
        assert_eq!(
            world.outbox_types(id).await,
            ["verification_session.expired"]
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn list_never_returns_a_session_past_expires_at_as_active(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let due = world.session(policy).await;
    let soon = world.session(policy).await;
    backdate_expiry(&world, &due).await;
    // The set-based expiry transaction (which expires `due`) takes 1 s to commit, and `soon`
    // reaches expires_at 400 ms from now: after that transaction read the clock, before the
    // page is read.
    world
        .slow_commits_of("slow_expiry", "session.expired", 1000)
        .await;
    sqlx::query(
        "UPDATE verification_sessions SET expires_at = now() + interval '400 milliseconds'
          WHERE id = $1",
    )
    .bind(soon.session.id.as_uuid())
    .execute(&world.db.admin)
    .await
    .unwrap();

    let listed = world
        .core
        .sessions
        .list(&world.principal, ListSessions::default(), &ctx())
        .await
        .unwrap();
    let item = listed
        .items
        .iter()
        .find(|s| s.id == soon.session.id)
        .unwrap();
    // "Any read of a created/in_progress session with now ≥ expires_at first persists
    // expired" (§5.6), list reads included.
    assert_eq!(item.status, SessionStatus::Expired, "listed as active");
    assert_eq!(item.expired_at, Some(item.expires_at));
    assert_eq!(world.stored_status(soon.session.id).await, "expired");
    assert_eq!(
        world.audit_actions(soon.session.id).await,
        ["session.created", "session.expired"]
    );
    assert_eq!(
        world.outbox_types(soon.session.id).await,
        ["verification_session.expired"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn expiry_persists_when_the_write_conflicts(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let expired = CoreError::InvalidState {
        current: SessionStatus::Expired,
    };

    // start
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    backdate_expiry(&world, &created).await;
    assert_eq!(
        world
            .core
            .client
            .start(&client, (), &ctx())
            .await
            .unwrap_err(),
        expired
    );
    assert_eq!(world.stored_status(created.session.id).await, "expired");
    assert_eq!(
        world.audit(created.session.id).await.last().unwrap().2,
        json!({"from_status": "created"})
    );

    // complete
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    backdate_expiry(&world, &created).await;
    assert_eq!(
        world
            .core
            .client
            .complete(&client, (), &ctx())
            .await
            .unwrap_err(),
        expired
    );
    assert_eq!(world.stored_status(created.session.id).await, "expired");
    assert_eq!(
        world.audit_actions(created.session.id).await,
        ["session.created", "session.started", "session.expired"]
    );
    assert_eq!(
        world.outbox_types(created.session.id).await,
        ["verification_session.expired"]
    );

    // cancel
    let created = world.session(policy).await;
    backdate_expiry(&world, &created).await;
    assert_eq!(
        world
            .core
            .sessions
            .cancel(&world.principal, created.session.id, &ctx())
            .await
            .unwrap_err(),
        expired
    );
    assert_eq!(world.stored_status(created.session.id).await, "expired");
    assert_eq!(
        world.audit_actions(created.session.id).await,
        ["session.created", "session.expired"]
    );
    assert_eq!(
        world.outbox_types(created.session.id).await,
        ["verification_session.expired"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn redacting_an_expired_session_does_not_cancel_it(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    backdate_expiry(&world, &created).await;
    world
        .core
        .sessions
        .redact(&world.principal, id, &ctx())
        .await
        .unwrap();
    assert_eq!(world.stored_status(id).await, "expired");
    assert_eq!(
        world.audit_actions(id).await,
        [
            "session.created",
            "session.expired",
            "session.redaction_requested"
        ]
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.expired"]
    );
    assert_eq!(world.get(id).await, Err(CoreError::NotFound));
    world.close().await;
}
