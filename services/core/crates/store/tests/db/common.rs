//! Shared helpers for the database tests.

use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use truvia_domain::check::{CheckOutcome, CheckResult};
use truvia_domain::decision::{DecidedBy, evaluate};
use truvia_domain::engine::{AssuranceLevel, Confidence, ProviderId, ProviderRef, RiskScore};
use truvia_domain::ids::{PolicyId, SessionId};
use truvia_domain::tenancy::Environment;
use truvia_store::checks::CheckUpdate;
use truvia_store::sessions::{
    self, DispatchedCheck, Finalization, FinalizeEvent, Finalized, SessionAggregate,
    SessionTransition, Submission, Submitted, TransitionResult,
};
use truvia_store::testing::{self, ProjectFixture, SessionFixture, TestDb};
use truvia_store::{Scope, Store};

/// The processing timeout used by the tests.
pub const PROCESSING_TIMEOUT: Duration = Duration::from_secs(30);

/// Connects the superuser and `truvia_app` pools of the test database.
pub async fn setup(connect_opts: &PgConnectOptions) -> TestDb {
    TestDb::new(connect_opts).await.unwrap()
}

/// A raw transaction on `pool` scoped exactly like a `TenantTx`, for statements that no
/// repository runs (grant and row-level-security probes).
pub async fn raw_scoped(pool: &PgPool, scope: Scope) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE truvia_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT set_config('app.tenant_id', $1, true), set_config('app.project_id', $2, true)",
    )
    .bind(scope.tenant_id.as_uuid().to_string())
    .bind(
        scope
            .project_id
            .map(|project_id| project_id.as_uuid().to_string())
            .unwrap_or_default(),
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx
}

/// The SQLSTATE of a database error.
pub fn sqlstate(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .map(|code| code.into_owned())
        .unwrap_or_default()
}

/// The provider the tests pretend ran.
pub fn provider() -> ProviderId {
    ProviderId::parse("inference:face-liveness").unwrap()
}

/// A passing result with `score`.
pub fn pass_result(score: f64) -> CheckResult {
    result(CheckOutcome::Pass, score)
}

/// A result with `outcome` and `score`.
pub fn result(outcome: CheckOutcome, score: f64) -> CheckResult {
    CheckResult {
        outcome,
        risk_score: Some(RiskScore::new(score).unwrap()),
        confidence: Some(Confidence::new(0.9).unwrap()),
        assurance: AssuranceLevel::Substantial,
        signals: Vec::new(),
        provider: ProviderRef::new(provider(), "1.2.3").unwrap(),
        completed_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    }
}

/// A tenant, a project, a liveness policy and one session.
pub struct SessionWorld {
    pub project: ProjectFixture,
    pub policy_id: PolicyId,
    pub session: SessionFixture,
}

impl SessionWorld {
    pub fn scope(&self) -> Scope {
        self.project.scope()
    }

    pub fn id(&self) -> SessionId {
        self.session.id()
    }
}

/// Creates a [`SessionWorld`] in a new tenant.
pub async fn session_world(store: &Store, environment: Environment) -> SessionWorld {
    let project = testing::create_tenant_project(store, environment)
        .await
        .unwrap();
    session_world_in(store, project).await
}

/// Creates a liveness policy and a session in an existing project.
pub async fn session_world_in(store: &Store, project: ProjectFixture) -> SessionWorld {
    let hasher = testing::test_hasher().unwrap();
    let spec = testing::liveness_spec().unwrap();
    let policy = testing::create_policy(store, &project, &spec)
        .await
        .unwrap();
    let session = testing::create_session(store, &project, policy.id, None, &hasher)
        .await
        .unwrap();
    SessionWorld {
        project,
        policy_id: policy.id,
        session,
    }
}

/// Expects an applied transition.
pub fn applied<T: std::fmt::Debug>(result: TransitionResult<T>) -> T {
    match result {
        TransitionResult::Applied(value) => value,
        other => panic!("expected Applied, got {other:?}"),
    }
}

/// Starts a session (committed).
pub async fn start(store: &Store, scope: Scope, id: SessionId) -> SessionTransition {
    let mut tx = store.begin(scope).await.unwrap();
    let started = applied(sessions::start(&mut tx, id).await.unwrap());
    tx.commit().await.unwrap();
    started
}

/// Submits a session dispatching every check to [`provider`] (committed).
pub async fn submit_all(store: &Store, scope: Scope, aggregate: &SessionAggregate) -> Submitted {
    let mut tx = store.begin(scope).await.unwrap();
    let submitted = applied(
        sessions::submit(
            &mut tx,
            aggregate.session.id,
            &Submission {
                processing_timeout: PROCESSING_TIMEOUT,
                dispatched: aggregate
                    .checks
                    .iter()
                    .map(|check| DispatchedCheck {
                        check_id: check.id,
                        provider_id: Some(provider()),
                    })
                    .collect(),
            },
        )
        .await
        .unwrap(),
    );
    tx.commit().await.unwrap();
    submitted
}

/// The T2 finalization of a submitted session in which every check passed.
pub fn passing_finalization(aggregate: &SessionAggregate, submitted: &Submitted) -> Finalization {
    let results: Vec<CheckUpdate> = submitted
        .checks
        .iter()
        .map(|check| CheckUpdate::Completed {
            check_id: check.id,
            result: pass_result(0.1),
        })
        .collect();
    let evaluations: Vec<_> = submitted
        .checks
        .iter()
        .map(|check| {
            let mut evaluation = check.evaluation();
            evaluation.state = truvia_domain::check::CheckState::Completed(pass_result(0.1));
            evaluation
        })
        .collect();
    Finalization {
        event: FinalizeEvent::RecordDecision,
        results,
        draft: evaluate(&aggregate.policy, &evaluations),
        evaluated_checks: evaluations,
        decided_by: DecidedBy::System,
    }
}

/// Starts, submits and finalizes a session with passing results (each step committed).
pub async fn complete(store: &Store, scope: Scope, aggregate: &SessionAggregate) -> Finalized {
    start(store, scope, aggregate.session.id).await;
    let submitted = submit_all(store, scope, aggregate).await;
    let finalization = passing_finalization(aggregate, &submitted);
    let mut tx = store.begin(scope).await.unwrap();
    let finalized = applied(
        sessions::finalize(&mut tx, aggregate.session.id, &finalization)
            .await
            .unwrap(),
    );
    tx.commit().await.unwrap();
    finalized
}

/// Waits until at least `count` backends of the test database wait for a lock.
pub async fn wait_for_lock_waiters(admin: &PgPool, count: i64) {
    for _ in 0..1_000 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*)
               FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(admin)
        .await
        .unwrap();
        if waiting >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no backend started waiting for a lock");
}

/// Counts rows with a static query taking one uuid parameter (superuser pool).
pub async fn count(admin: &PgPool, sql: &'static str, id: uuid::Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(admin)
        .await
        .unwrap()
}
