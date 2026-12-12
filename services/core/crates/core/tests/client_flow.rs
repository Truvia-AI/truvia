//! The hosted-page flow (docs/architecture.md §5.6 "Complete", docs/api/v1.md "Hosted-page
//! (client) API") with mock engines: start, complete, the decision and the client view.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::types::Uuid;
use truvia_core::{
    Actor, Availability, ClientCheckView, ClientSessionView, CoreError, CreateSession,
    CreatedSession, PolicyRef, PublishPolicyVersion, SessionView,
};
use truvia_domain::check::{CheckErrorKind, CheckOutcome, CheckStatus};
use truvia_domain::decision::{DecidedBy, DecisionOutcome, EVALUATOR_VERSION, ReasonCode};
use truvia_domain::engine::{AssuranceLevel, EngineKind, ProviderId};
use truvia_domain::policy::CheckOptions;
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_engines::testing::MockEngine;
use truvia_engines::{EngineAssessment, EngineError, ImplementationRef, VerificationEngine};

use common::{Options, World, ctx, liveness_spec, mock};

/// A world whose resolver binds `engines` in every environment.
async fn world_with(connect_opts: &PgConnectOptions, engines: Vec<Arc<MockEngine>>) -> World {
    let engines = engines
        .into_iter()
        .map(|engine| engine as Arc<dyn VerificationEngine>)
        .collect();
    World::with(connect_opts, Environment::Test, Options::engines(engines)).await
}

/// Creates a liveness session, starts and completes it through the client API, and returns
/// the business view.
async fn run_flow(world: &World) -> (CreatedSession, ClientSessionView, SessionView) {
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    let started = world.core.client.start(&client, (), &ctx()).await.unwrap();
    assert_eq!(started.status, SessionStatus::InProgress);
    let completed = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    let view = world.get(created.session.id).await.unwrap();
    (created, completed, view)
}

fn provider(kind: EngineKind) -> ProviderId {
    ProviderId::parse(&format!("mock:{kind}")).unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_passing_engine_verifies_the_session(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = mock(EngineKind::FaceLiveness);
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let id = created.session.id;
    let client = world.client(&created).await;

    let before = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(before.status, SessionStatus::Created);
    assert_eq!(before.checks.len(), 1);
    assert_eq!(before.checks[0].status, CheckStatus::Pending);
    assert_eq!(before.checks[0].availability, Availability::Available);

    world.core.client.start(&client, (), &ctx()).await.unwrap();
    let complete_ctx = ctx();
    let completed = world
        .core
        .client
        .complete(&client, (), &complete_ctx)
        .await
        .unwrap();
    assert_eq!(completed.status, SessionStatus::Completed);
    assert_eq!(completed.checks[0].status, CheckStatus::Completed);

    // The engine got one request: the check, no evidence (v0.1), the policy check's options
    // and the completing request's id.
    let requests = engine.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].check_id(), created.session.checks[0].id);
    assert!(requests[0].evidence().is_empty());
    assert_eq!(
        requests[0].options(),
        CheckOptions::default_for(EngineKind::FaceLiveness)
    );
    assert_eq!(requests[0].request_id(), complete_ctx.request_id);

    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert!(view.started_at.is_some() && view.submitted_at.is_some());
    assert!(view.completed_at.is_some());
    let decision = view.decision.as_ref().unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::Verified);
    assert_eq!(decision.assurance, AssuranceLevel::Substantial);
    assert_eq!(decision.reasons.len(), 1);
    assert_eq!(decision.reasons[0].code, ReasonCode::RequiredChecksPassed);
    assert_eq!(decision.risk, None);
    assert_eq!(decision.decided_by, DecidedBy::System);
    assert_eq!(decision.evaluator_version, EVALUATOR_VERSION);
    assert_eq!(decision.policy.id, policy);
    assert_eq!(decision.policy.version, 1);
    let check = &view.checks[0];
    assert_eq!(check.status, CheckStatus::Completed);
    assert!(check.error.is_none());
    let result = check.result.as_ref().unwrap();
    assert_eq!(result.outcome, CheckOutcome::Pass);
    assert_eq!(result.assurance, AssuranceLevel::Substantial);
    assert_eq!(result.provider.id(), &provider(EngineKind::FaceLiveness));

    let audit = world.audit(id).await;
    let actions: Vec<_> = audit
        .iter()
        .map(|(action, actor, _)| (action.as_str(), actor.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("session.created", "api_key"),
            ("session.started", "client"),
            ("session.submitted", "client"),
            ("session.completed", "system"),
        ]
    );
    assert_eq!(
        audit[3].2,
        json!({"decision_id": decision.id.to_string(), "outcome": "verified"})
    );
    let outbox = world.outbox(id).await;
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].0, "verification_session.completed");
    assert_eq!(
        outbox[0].1,
        json!({
            "session_id": id.to_string(),
            "project_id": world.project.project_id.to_string(),
            "status": "completed"
        })
    );
    assert_eq!(world.decisions(id).await, 1);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_failing_engine_rejects_the_session(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_assessment(
        EngineAssessment {
            outcome: CheckOutcome::Fail,
            risk_score: Some(0.9),
            confidence: Some(0.8),
            assurance: AssuranceLevel::None,
            signals: Vec::new(),
            implementation: ImplementationRef::new("mock:face_liveness", "2.0.0"),
        },
    ));
    let world = world_with(&connect_opts, vec![engine]).await;
    let (created, completed, view) = run_flow(&world).await;
    assert_eq!(completed.status, SessionStatus::Completed);
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::Rejected);
    assert_eq!(decision.assurance, AssuranceLevel::None);
    let check_id = created.session.checks[0].id;
    let first = &decision.reasons[0];
    assert_eq!(first.code, ReasonCode::CheckFailed);
    assert_eq!(first.check_id, Some(check_id));
    assert_eq!(first.key.as_ref().unwrap().as_str(), "face_liveness");
    assert_eq!(first.engine, Some(EngineKind::FaceLiveness));
    assert!(decision.risk.is_some());
    let result = view.checks[0].result.as_ref().unwrap();
    assert_eq!(result.outcome, CheckOutcome::Fail);
    assert_eq!(result.provider.version(), "2.0.0");
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_unbound_engine_is_unable_to_verify(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    let before = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(before.checks[0].availability, Availability::Unavailable);
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    let completed = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(completed.status, SessionStatus::Completed);
    assert_eq!(completed.checks[0].status, CheckStatus::Errored);

    let view = world.get(created.session.id).await.unwrap();
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    assert_eq!(decision.reasons[0].code, ReasonCode::EngineUnavailable);
    assert_eq!(
        decision.reasons[0].check_id,
        Some(created.session.checks[0].id)
    );
    let check = &view.checks[0];
    assert_eq!(check.status, CheckStatus::Errored);
    let error = check.error.as_ref().unwrap();
    assert_eq!(error.code, CheckErrorKind::EngineUnavailable);
    assert_eq!(error.provider, None, "no provider is bound");
    assert!(check.result.is_none());
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_engine_reporting_itself_unavailable_names_its_provider(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_error(EngineError::Unavailable));
    let world = world_with(&connect_opts, vec![engine]).await;
    let (_, _, view) = run_flow(&world).await;
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    assert_eq!(decision.reasons[0].code, ReasonCode::EngineUnavailable);
    let error = view.checks[0].error.as_ref().unwrap();
    assert_eq!(error.code, CheckErrorKind::EngineUnavailable);
    assert_eq!(error.provider, Some(provider(EngineKind::FaceLiveness)));
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_engine_that_requires_evidence_is_not_dispatched(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_requires_evidence(true));
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let (created, completed, view) = run_flow(&world).await;
    assert_eq!(engine.request_count(), 0, "never called without evidence");
    assert_eq!(completed.status, SessionStatus::Completed);
    assert_eq!(completed.checks[0].status, CheckStatus::Pending);
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    assert_eq!(decision.reasons[0].code, ReasonCode::CheckMissing);
    assert_eq!(
        decision.reasons[0].check_id,
        Some(created.session.checks[0].id)
    );
    let check = &view.checks[0];
    assert_eq!(check.status, CheckStatus::Pending);
    assert!(check.error.is_none() && check.result.is_none());
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn every_policy_check_reaches_the_evaluator_in_its_own_state(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    // Ran and passed; bound but needs evidence (not dispatched); unbound (errored).
    let liveness = mock(EngineKind::FaceLiveness);
    let document = Arc::new(MockEngine::new(EngineKind::Document).with_requires_evidence(true));
    let world = world_with(
        &connect_opts,
        vec![Arc::clone(&liveness), Arc::clone(&document)],
    )
    .await;
    let policy = world
        .policy(json!({"checks": [
            {"engine": "face_liveness"},
            {"engine": "document"},
            {"engine": "challenge", "required": false}
        ]}))
        .await;
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    let completed = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(completed.status, SessionStatus::Completed);
    assert_eq!((liveness.request_count(), document.request_count()), (1, 0));

    let view = world.get(created.session.id).await.unwrap();
    let statuses: Vec<_> = view.checks.iter().map(|check| check.status).collect();
    assert_eq!(
        statuses,
        [
            CheckStatus::Completed,
            CheckStatus::Pending,
            CheckStatus::Errored
        ]
    );
    assert_eq!(
        view.checks[2]
            .error
            .as_ref()
            .map(|error| (error.code, error.provider.clone())),
        Some((CheckErrorKind::EngineUnavailable, None))
    );
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    let reasons: Vec<_> = decision
        .reasons
        .iter()
        .map(|reason| (reason.code, reason.check_id))
        .collect();
    assert_eq!(
        reasons,
        [(ReasonCode::CheckMissing, Some(view.checks[1].id))],
        "the advisory engine_unavailable has no effect"
    );

    // The decision's snapshot holds one evaluation per policy check, in policy order.
    let snapshot: serde_json::Value =
        sqlx::query_scalar("SELECT evaluated_checks FROM decisions WHERE session_id = $1")
            .bind(created.session.id.as_uuid())
            .fetch_one(&world.db.admin)
            .await
            .unwrap();
    let evaluated = snapshot.as_array().unwrap();
    let summary: Vec<_> = evaluated
        .iter()
        .map(|evaluation| {
            (
                evaluation["check_id"].as_str().unwrap().to_owned(),
                evaluation["state"]["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = view
        .checks
        .iter()
        .zip(["completed", "pending", "errored"])
        .map(|(check, status)| (check.id.to_string(), status.to_owned()))
        .collect();
    assert_eq!(summary, expected);
    assert_eq!(evaluated[2]["state"]["error"], "engine_unavailable");
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn an_engine_slower_than_the_engine_timeout_times_out(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_secs(5)));
    let options = Options {
        engine_timeout: Duration::from_millis(200),
        ..Options::engines(vec![Arc::clone(&engine) as Arc<dyn VerificationEngine>])
    };
    let world = World::with(&connect_opts, Environment::Test, options).await;
    let started = std::time::Instant::now();
    let (_, completed, view) = run_flow(&world).await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "cut off by the engine timeout"
    );
    assert_eq!(engine.request_count(), 1);
    assert_eq!(completed.status, SessionStatus::Completed);
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::UnableToVerify);
    assert_eq!(decision.reasons[0].code, ReasonCode::CheckErrored);
    let error = view.checks[0].error.as_ref().unwrap();
    assert_eq!(error.code, CheckErrorKind::Timeout);
    assert_eq!(error.provider, Some(provider(EngineKind::FaceLiveness)));
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_client_view_has_interactive_checks_and_no_decision_data(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let liveness = mock(EngineKind::FaceLiveness);
    let bot = mock(EngineKind::BotDevice);
    let world = world_with(&connect_opts, vec![liveness, Arc::clone(&bot)]).await;
    let policy = world
        .policy(json!({"checks": [
            {"engine": "bot_device", "required": false},
            {"engine": "face_liveness"},
            {"engine": "challenge", "required": false}
        ]}))
        .await;
    let created = world
        .create_session(CreateSession {
            policy_id: Some(policy.to_string()),
            external_ref: Some("user-4471".into()),
            return_url: Some("http://localhost:3000/done".into()),
            metadata: Some(json!({"tier": "gold"})),
        })
        .await
        .unwrap();
    let client = world.client(&created).await;

    for step in ["created", "started", "completed"] {
        let view = match step {
            "created" => world.core.client.get(&client, (), &ctx()).await,
            "started" => world.core.client.start(&client, (), &ctx()).await,
            _ => world.core.client.complete(&client, (), &ctx()).await,
        }
        .unwrap();
        // Exhaustive destructuring: the client view has exactly these fields, so it cannot
        // carry a decision, outcome, risk, result, signal, reason, metadata or external_ref.
        let ClientSessionView {
            status,
            expires_at,
            return_url,
            checks,
        } = view;
        assert_eq!(expires_at, created.session.expires_at);
        assert_eq!(return_url.unwrap().as_str(), "http://localhost:3000/done");
        let checks: Vec<_> = checks
            .into_iter()
            .map(
                |ClientCheckView {
                     id,
                     key,
                     engine,
                     status,
                     availability,
                 }| {
                    assert!(created.session.checks.iter().any(|c| c.id == id));
                    (key.as_str().to_owned(), engine, status, availability)
                },
            )
            .collect();
        let expected_status = match step {
            "created" => (
                SessionStatus::Created,
                CheckStatus::Pending,
                CheckStatus::Pending,
            ),
            "started" => (
                SessionStatus::InProgress,
                CheckStatus::Pending,
                CheckStatus::Pending,
            ),
            _ => (
                SessionStatus::Completed,
                CheckStatus::Completed,
                CheckStatus::Errored,
            ),
        };
        assert_eq!(status, expected_status.0, "{step}");
        assert_eq!(
            checks,
            [
                (
                    "face_liveness".to_owned(),
                    EngineKind::FaceLiveness,
                    expected_status.1,
                    Availability::Available
                ),
                (
                    "challenge".to_owned(),
                    EngineKind::Challenge,
                    expected_status.2,
                    Availability::Unavailable
                ),
            ],
            "the passive bot_device check is omitted ({step})"
        );
    }
    // The passive check still ran and counts for the business view.
    assert_eq!(bot.request_count(), 1);
    let view = world.get(created.session.id).await.unwrap();
    assert_eq!(view.checks.len(), 3);
    assert_eq!(view.checks[0].engine, EngineKind::BotDevice);
    assert_eq!(view.checks[0].status, CheckStatus::Completed);
    assert_eq!(view.decision.unwrap().outcome, DecisionOutcome::Verified);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn availability_follows_the_engine(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = Arc::new(
        MockEngine::new(EngineKind::FaceLiveness).with_availability(Availability::Unavailable),
    );
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let client = world.client(&created).await;
    let view = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(view.checks[0].availability, Availability::Unavailable);
    engine.set_availability(Availability::Available);
    let view = world.core.client.get(&client, (), &ctx()).await.unwrap();
    assert_eq!(view.checks[0].availability, Availability::Available);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn start_twice_is_a_no_op(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let world = World::new(&connect_opts).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let client = world.client(&created).await;
    let first = world.core.client.start(&client, (), &ctx()).await.unwrap();
    let second = world.core.client.start(&client, (), &ctx()).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(second.status, SessionStatus::InProgress);
    assert_eq!(
        world.audit_actions(created.session.id).await,
        ["session.created", "session.started"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn complete_twice_records_one_decision(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = mock(EngineKind::FaceLiveness);
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let (created, first, view) = run_flow(&world).await;
    let client = world.client(&created).await;
    let second = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(world.get(created.session.id).await.unwrap(), view);
    assert_eq!(world.decisions(created.session.id).await, 1);
    assert_eq!(engine.request_count(), 1);
    assert_eq!(
        world.audit_actions(created.session.id).await,
        [
            "session.created",
            "session.started",
            "session.submitted",
            "session.completed"
        ]
    );
    // Starting a completed session is a conflict.
    assert_eq!(
        world.core.client.start(&client, (), &ctx()).await,
        Err(CoreError::InvalidState {
            current: SessionStatus::Completed
        })
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_dropped_request_does_not_abort_completion(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_millis(500)));
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();

    // The request is dropped (as on a client disconnect or a request timeout) while the
    // engine is working.
    let complete_ctx = ctx();
    let mut request = Box::pin(world.core.client.complete(&client, (), &complete_ctx));
    while engine.request_count() == 0 {
        tokio::select! {
            result = &mut request => panic!("finished before the engine answered: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
    drop(request);
    assert_eq!(world.stored_status(id).await, "processing");

    // The detached task still finalizes the session.
    let mut status = world.stored_status(id).await;
    for _ in 0..200 {
        if status != "processing" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        status = world.stored_status(id).await;
    }
    assert_eq!(status, "completed");
    assert_eq!(world.decisions(id).await, 1);
    let view = world.get(id).await.unwrap();
    assert_eq!(view.decision.unwrap().outcome, DecisionOutcome::Verified);
    assert_eq!(view.checks[0].status, CheckStatus::Completed);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn a_request_dropped_while_submitting_still_completes(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = mock(EngineKind::FaceLiveness);
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();

    // T1's COMMIT takes 2 s. The request is dropped (client disconnect, request timeout)
    // while it is committing; the database still commits it.
    world
        .slow_commits_of("slow_submission", "session.submitted", 2000)
        .await;
    let complete_ctx = ctx();
    let dropped = tokio::time::timeout(
        Duration::from_secs(1),
        world.core.client.complete(&client, (), &complete_ctx),
    )
    .await;
    assert!(dropped.is_err(), "the request was dropped while committing");

    // Request cancellation must not abort completion (§5.6): the checks still run and the
    // decision is recorded, instead of the session waiting in `processing` for recovery.
    assert_eq!(world.settled_status(id).await, "completed");
    assert_eq!(engine.request_count(), 1);
    assert_eq!(world.decisions(id).await, 1);
    let view = world.get(id).await.unwrap();
    assert_eq!(view.decision.unwrap().outcome, DecisionOutcome::Verified);
    assert_eq!(view.checks[0].status, CheckStatus::Completed);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn completion_evaluates_the_pinned_policy_version(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = world_with(&connect_opts, vec![mock(EngineKind::FaceLiveness)]).await;
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    // Version 2 adds a required check no engine can pass; the session stays on version 1.
    world
        .core
        .policies
        .publish_version(
            &world.principal,
            PublishPolicyVersion {
                policy_id: policy,
                spec: Some(
                    json!({"checks": [{"engine": "face_liveness"}, {"engine": "challenge"}]}),
                ),
            },
            &ctx(),
        )
        .await
        .unwrap();

    let completed = world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(completed.status, SessionStatus::Completed);
    let view = world.get(created.session.id).await.unwrap();
    assert_eq!(view.checks.len(), 1);
    let decision = view.decision.unwrap();
    assert_eq!(decision.outcome, DecisionOutcome::Verified);
    assert_eq!(
        decision.policy,
        PolicyRef {
            id: policy,
            version: 1
        }
    );
    assert_eq!(decision.evaluator_version, EVALUATOR_VERSION);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn redacting_while_the_checks_run_discards_their_results(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_millis(400)));
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let id = created.session.id;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();

    let complete_ctx = ctx();
    let mut request = Box::pin(world.core.client.complete(&client, (), &complete_ctx));
    while engine.request_count() == 0 {
        tokio::select! {
            result = &mut request => panic!("finished before the engine answered: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
    // The business API redacts the session while its checks run.
    world
        .core
        .sessions
        .redact(&world.principal, id, &ctx())
        .await
        .unwrap();

    // T2 finds no visible session and rolls back: no result, decision or completion rows.
    assert_eq!(request.await.unwrap_err(), CoreError::NotFound);
    assert_eq!(world.decisions(id).await, 0);
    assert_eq!(
        world.audit_actions(id).await,
        [
            "session.created",
            "session.started",
            "session.submitted",
            "session.redaction_requested"
        ]
    );
    assert!(world.outbox_types(id).await.is_empty());
    let unrecorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session_checks WHERE session_id = $1 AND status <> 'running'",
    )
    .bind(id.as_uuid())
    .fetch_one(&world.db.admin)
    .await
    .unwrap();
    assert_eq!(unrecorded, 0, "the late result was not recorded");
    assert_eq!(world.get(id).await.unwrap_err(), CoreError::NotFound);
    assert_eq!(
        world
            .core
            .client
            .get(&client, (), &ctx())
            .await
            .unwrap_err(),
        CoreError::NotFound
    );
    let token = created.client.token().expose_secret().to_owned();
    assert_eq!(
        world
            .core
            .auth
            .authenticate_client_token(&token, &ctx())
            .await
            .unwrap_err(),
        CoreError::Unauthenticated
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_completes_record_exactly_one_decision(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    // Slow enough that the other requests arrive while the first one is processing.
    let engine =
        Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_millis(300)));
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let client = world.client(&created).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();

    let ctxs = [ctx(), ctx(), ctx()];
    let (a, b, c) = tokio::join!(
        world.core.client.complete(&client, (), &ctxs[0]),
        world.core.client.complete(&client, (), &ctxs[1]),
        world.core.client.complete(&client, (), &ctxs[2]),
    );
    for view in [a, b, c] {
        let status = view.unwrap().status;
        assert!(
            matches!(status, SessionStatus::Processing | SessionStatus::Completed),
            "{status}"
        );
    }
    assert_eq!(engine.request_count(), 1, "the checks ran once");
    let id = created.session.id;
    assert_eq!(world.decisions(id).await, 1);
    let view = world.get(id).await.unwrap();
    assert_eq!(view.status, SessionStatus::Completed);
    assert_eq!(view.decision.unwrap().outcome, DecisionOutcome::Verified);
    let actions = world.audit_actions(id).await;
    assert_eq!(
        actions.iter().filter(|a| *a == "session.submitted").count(),
        1
    );
    assert_eq!(
        actions.iter().filter(|a| *a == "session.completed").count(),
        1
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.completed"]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn complete_requires_a_started_session(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let engine = mock(EngineKind::FaceLiveness);
    let world = world_with(&connect_opts, vec![Arc::clone(&engine)]).await;
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let client = world.client(&created).await;
    assert_eq!(
        world.core.client.complete(&client, (), &ctx()).await,
        Err(CoreError::InvalidState {
            current: SessionStatus::Created
        })
    );

    let canceled = world.session(policy).await;
    let canceled_client = world.client(&canceled).await;
    world
        .core
        .sessions
        .cancel(&world.principal, canceled.session.id, &ctx())
        .await
        .unwrap();
    for result in [
        world.core.client.start(&canceled_client, (), &ctx()).await,
        world
            .core
            .client
            .complete(&canceled_client, (), &ctx())
            .await,
    ] {
        assert_eq!(
            result,
            Err(CoreError::InvalidState {
                current: SessionStatus::Canceled
            })
        );
    }
    // The client can still read its terminal session.
    let view = world
        .core
        .client
        .get(&canceled_client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(view.status, SessionStatus::Canceled);
    assert_eq!(engine.request_count(), 0);
    world.close().await;
}

/// The audit rows of a session: `(action, actor_type, actor_id, request_id, metadata)`.
async fn audit_rows(
    world: &World,
    session: &CreatedSession,
) -> Vec<(
    String,
    String,
    Option<Uuid>,
    Option<Uuid>,
    serde_json::Value,
)> {
    sqlx::query_as(
        "SELECT action, actor_type, actor_id, request_id, metadata FROM audit_events
          WHERE target_type = 'session' AND target_id = $1 ORDER BY occurred_at, id",
    )
    .bind(session.session.id.as_uuid())
    .fetch_all(&world.db.admin)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn audit_and_outbox_rows_name_the_acting_principal_and_request(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = world_with(&connect_opts, vec![mock(EngineKind::FaceLiveness)]).await;
    let Actor::ApiKey(key_id) = world.principal.actor else {
        panic!("the world's principal is an API key");
    };
    let key = Some(key_id.as_uuid());
    let policy = world.policy(liveness_spec()).await;
    let [create, start, complete, cancel] = [ctx(), ctx(), ctx(), ctx()];
    let input = || CreateSession {
        policy_id: Some(policy.to_string()),
        external_ref: Some("subject-1".into()),
        ..CreateSession::default()
    };
    let api = &world.principal;
    let completed = world
        .core
        .sessions
        .create(api, input(), &create)
        .await
        .unwrap();
    let client = world.client(&completed).await;
    world.core.client.start(&client, (), &start).await.unwrap();
    world
        .core
        .client
        .complete(&client, (), &complete)
        .await
        .unwrap();
    let decision = world
        .get(completed.session.id)
        .await
        .unwrap()
        .decision
        .unwrap();
    let canceled = world
        .core
        .sessions
        .create(api, input(), &create)
        .await
        .unwrap();
    world
        .core
        .sessions
        .cancel(api, canceled.session.id, &cancel)
        .await
        .unwrap();

    let session = Some(completed.session.id.as_uuid());
    let id = |ctx: &truvia_core::RequestCtx| Some(ctx.request_id.as_uuid());
    assert_eq!(
        audit_rows(&world, &completed).await,
        vec![
            (
                "session.created".to_owned(),
                "api_key".to_owned(),
                key,
                id(&create),
                json!({"policy_id": policy.to_string(), "policy_version": 1})
            ),
            (
                "session.started".to_owned(),
                "client".to_owned(),
                session,
                id(&start),
                json!({})
            ),
            (
                "session.submitted".to_owned(),
                "client".to_owned(),
                session,
                id(&complete),
                json!({})
            ),
            (
                "session.completed".to_owned(),
                "system".to_owned(),
                None,
                id(&complete),
                json!({"decision_id": decision.id.to_string(), "outcome": "verified"})
            ),
        ]
    );
    assert_eq!(
        audit_rows(&world, &canceled).await[1],
        (
            "session.canceled".to_owned(),
            "api_key".to_owned(),
            key,
            id(&cancel),
            json!({"from_status": "created"})
        )
    );
    for (session, status) in [(&completed, "completed"), (&canceled, "canceled")] {
        let rows: Vec<(Uuid, Uuid, String, serde_json::Value)> = sqlx::query_as(
            "SELECT tenant_id, project_id, event_type, payload FROM outbox_events
              WHERE session_id = $1",
        )
        .bind(session.session.id.as_uuid())
        .fetch_all(&world.db.admin)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![(
                world.project.tenant_id.as_uuid(),
                world.project.project_id.as_uuid(),
                format!("verification_session.{status}"),
                json!({
                    "session_id": session.session.id.to_string(),
                    "project_id": world.project.project_id.to_string(),
                    "status": status
                })
            )]
        );
    }
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_client_api_rejects_api_key_principals(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    for result in [
        world.core.client.get(&world.principal, (), &ctx()).await,
        world.core.client.start(&world.principal, (), &ctx()).await,
        world
            .core
            .client
            .complete(&world.principal, (), &ctx())
            .await,
    ] {
        assert_eq!(result, Err(CoreError::Unauthenticated));
    }
    world.close().await;
}
