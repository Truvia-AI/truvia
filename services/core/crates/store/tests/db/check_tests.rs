//! Write-once check results (§5.7): the explicit status filter, and underneath it the
//! restrictive row-level-security update policy.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::check::{CheckErrorKind, CheckOutcome, CheckState, CheckStatus};
use truvia_domain::ids::CheckId;
use truvia_domain::tenancy::Environment;
use truvia_store::checks::{self, CheckUpdate};
use truvia_store::{StoreError, conflict};

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn check_results_are_write_once(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let (scope, id) = (world.scope(), world.id());
    common::start(&db.store, scope, id).await;
    let submitted = common::submit_all(&db.store, scope, &world.session.aggregate).await;
    let check = submitted.checks[0].id;

    let mut tx = db.store.begin(scope).await.unwrap();
    let recorded =
        checks::record_result(&mut tx, id, check, &common::result(CheckOutcome::Fail, 0.7))
            .await
            .unwrap();
    assert_eq!(recorded.status(), CheckStatus::Completed);
    assert_eq!(
        recorded.state,
        CheckState::Completed(common::result(CheckOutcome::Fail, 0.7))
    );
    assert_eq!(recorded.provider_id, Some(common::provider()));
    assert!(recorded.completed_at.is_some());
    tx.commit().await.unwrap();

    // Neither a second result nor an error can overwrite it.
    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        checks::record_result(&mut tx, id, check, &common::pass_result(0.0)).await,
        Err(StoreError::Conflict(conflict::CHECK_ALREADY_FINISHED))
    );
    assert_eq!(
        checks::record(
            &mut tx,
            id,
            &CheckUpdate::Errored {
                check_id: check,
                error: CheckErrorKind::Timeout,
                provider_id: None,
            },
        )
        .await,
        Err(StoreError::Conflict(conflict::CHECK_ALREADY_FINISHED))
    );
    // Unknown checks are NotFound.
    assert_eq!(
        checks::record_result(&mut tx, id, CheckId::new(), &common::pass_result(0.0)).await,
        Err(StoreError::NotFound)
    );
    tx.rollback().await.unwrap();

    // Even without the repository's status filter, RLS hides a finished check from UPDATE.
    let mut raw = common::raw_scoped(&db.app, scope).await;
    let updated = sqlx::query(
        "UPDATE session_checks
            SET status = 'running', result = NULL, completed_at = NULL
          WHERE id = $1",
    )
    .bind(check.as_uuid())
    .execute(&mut *raw)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 0);
    // The row is still readable.
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM session_checks WHERE id = $1")
        .bind(check.as_uuid())
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    raw.rollback().await.unwrap();

    let mut tx = db.store.begin(scope).await.unwrap();
    let listed = checks::list_for_session(&mut tx, id).await.unwrap();
    assert_eq!(listed, vec![recorded]);
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn errors_keep_the_provider_bound_at_dispatch(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Test).await;
    let (scope, id) = (world.scope(), world.id());
    common::start(&db.store, scope, id).await;
    let submitted = common::submit_all(&db.store, scope, &world.session.aggregate).await;
    let check = submitted.checks[0].id;

    let mut tx = db.store.begin(scope).await.unwrap();
    let errored = checks::record_error(&mut tx, id, check, CheckErrorKind::EngineError, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        errored.state,
        CheckState::Errored(CheckErrorKind::EngineError)
    );
    assert_eq!(errored.provider_id, Some(common::provider()));

    // A pending check errored without a provider keeps none.
    let other = common::session_world_in(&db.store, world.project).await;
    let mut tx = db.store.begin(scope).await.unwrap();
    let errored = checks::record_error(
        &mut tx,
        other.id(),
        other.session.aggregate.checks[0].id,
        CheckErrorKind::EngineUnavailable,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(errored.provider_id, None);
    assert_eq!(
        errored.state,
        CheckState::Errored(CheckErrorKind::EngineUnavailable)
    );

    db.close().await;
}
