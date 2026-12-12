//! The retention purge (`purge_expired_sessions`, §10).

use std::time::Duration;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::audit::{AuditActor, AuditMetadata, AuditTarget, NoMetadata};
use truvia_domain::events::EventType;
use truvia_domain::ids::{RequestId, SessionId, TenantId};
use truvia_domain::tenancy::Environment;
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::outbox::{self, NewOutboxEvent};
use truvia_store::testing::{self, TestDb};
use truvia_store::{Store, StoreError};

use crate::common::{self, SessionWorld};

/// Completes a session and writes its audit and outbox rows, like the Core would.
async fn completed_with_events(store: &Store, world: &SessionWorld) {
    let finalized = common::complete(store, world.scope(), &world.session.aggregate).await;
    let mut tx = store.begin(world.scope()).await.unwrap();
    audit::insert(
        &mut tx,
        &NewAuditEvent {
            actor: AuditActor::Client(world.id()),
            target: AuditTarget::Session(world.id()),
            request_id: Some(RequestId::new()),
            metadata: AuditMetadata::SessionStarted(NoMetadata {}),
        },
    )
    .await
    .unwrap();
    let event = NewOutboxEvent::for_session(&finalized.session).unwrap();
    assert_eq!(event.event_type, EventType::SessionCompleted);
    outbox::insert(&mut tx, &event).await.unwrap();
    tx.commit().await.unwrap();
}

/// Row counts of a session aggregate: (sessions, checks, decisions, audit, outbox).
async fn aggregate_rows(db: &TestDb, id: SessionId) -> (i64, i64, i64, i64, i64) {
    let id = id.as_uuid();
    (
        common::count(
            &db.admin,
            "SELECT count(*) FROM verification_sessions WHERE id = $1",
            id,
        )
        .await,
        common::count(
            &db.admin,
            "SELECT count(*) FROM session_checks WHERE session_id = $1",
            id,
        )
        .await,
        common::count(
            &db.admin,
            "SELECT count(*) FROM decisions WHERE session_id = $1",
            id,
        )
        .await,
        common::count(
            &db.admin,
            "SELECT count(*) FROM audit_events WHERE target_type = 'session' AND target_id = $1",
            id,
        )
        .await,
        common::count(
            &db.admin,
            "SELECT count(*) FROM outbox_events WHERE session_id = $1",
            id,
        )
        .await,
    )
}

/// The `retention.purged` events of a tenant: (actor_type, target_id, metadata).
async fn purge_events(
    db: &TestDb,
    tenant: TenantId,
) -> Vec<(String, uuid::Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT actor_type, target_id, metadata FROM audit_events
          WHERE tenant_id = $1 AND action = 'retention.purged' AND target_type = 'tenant'
            AND actor_id IS NULL AND request_id IS NULL
          ORDER BY occurred_at, id",
    )
    .bind(tenant.as_uuid())
    .fetch_all(&db.admin)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn purge_deletes_due_aggregates_and_records_one_event_per_tenant(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let a = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let b = testing::create_tenant_project(&db.store, Environment::Test)
        .await
        .unwrap();
    let a_due_1 = common::session_world_in(&db.store, a).await;
    let a_due_2 = common::session_world_in(&db.store, a).await;
    let a_kept = common::session_world_in(&db.store, a).await;
    let b_due = common::session_world_in(&db.store, b).await;
    for world in [&a_due_1, &a_due_2, &a_kept, &b_due] {
        completed_with_events(&db.store, world).await;
    }
    // A non-session (tenant-level) audit event of tenant A survives the purge.
    let mut tx = db.store.begin(a.tenant_scope()).await.unwrap();
    audit::insert(
        &mut tx,
        &NewAuditEvent {
            actor: AuditActor::Admin,
            target: AuditTarget::Project(a.project_id),
            request_id: None,
            metadata: AuditMetadata::ProjectCreated(NoMetadata {}),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    for world in [&a_due_1, &a_due_2, &b_due] {
        assert_eq!(aggregate_rows(&db, world.id()).await, (1, 1, 1, 1, 1));
        testing::backdate_purge_after(&db.admin, world.id(), Duration::from_secs(1))
            .await
            .unwrap();
    }

    assert_eq!(db.store.purge_expired_sessions(100).await, Ok(3));

    for world in [&a_due_1, &a_due_2, &b_due] {
        assert_eq!(aggregate_rows(&db, world.id()).await, (0, 0, 0, 0, 0));
    }
    assert_eq!(aggregate_rows(&db, a_kept.id()).await, (1, 1, 1, 1, 1));
    // The kept session's policy and the tenant's own audit event are untouched.
    let project_events = common::count(
        &db.admin,
        "SELECT count(*) FROM audit_events WHERE target_type = 'project' AND target_id = $1",
        a.project_id.as_uuid(),
    )
    .await;
    assert_eq!(project_events, 1);

    assert_eq!(
        purge_events(&db, a.tenant_id).await,
        vec![(
            "system".to_owned(),
            a.tenant_id.as_uuid(),
            json!({ "sessions": 2 })
        )]
    );
    assert_eq!(
        purge_events(&db, b.tenant_id).await,
        vec![(
            "system".to_owned(),
            b.tenant_id.as_uuid(),
            json!({ "sessions": 1 })
        )]
    );
    // The purge events decode as typed audit metadata.
    let mut tx = db.store.begin(a.tenant_scope()).await.unwrap();
    let events = audit::list_for_target(
        &mut tx,
        truvia_domain::audit::AuditTarget::Tenant(a.tenant_id),
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, AuditActor::System);
    assert!(matches!(
        events[0].metadata,
        AuditMetadata::RetentionPurged(truvia_domain::audit::RetentionPurgedMetadata {
            sessions: 2
        })
    ));

    // Nothing left to do: no new events.
    assert_eq!(db.store.purge_expired_sessions(100).await, Ok(0));
    assert_eq!(purge_events(&db, a.tenant_id).await.len(), 1);

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn purge_works_in_batches_and_includes_redacted_sessions(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let mut worlds = Vec::new();
    for _ in 0..3 {
        worlds.push(common::session_world_in(&db.store, project).await);
    }
    // Redaction makes a session due immediately.
    for world in &worlds {
        let mut tx = db.store.begin(world.scope()).await.unwrap();
        truvia_store::sessions::redact(&mut tx, world.id())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    assert_eq!(db.store.purge_expired_sessions(2).await, Ok(2));
    assert_eq!(db.store.purge_expired_sessions(2).await, Ok(1));
    assert_eq!(db.store.purge_expired_sessions(2).await, Ok(0));
    assert_eq!(
        purge_events(&db, project.tenant_id)
            .await
            .into_iter()
            .map(|(_, _, metadata)| metadata)
            .collect::<Vec<_>>(),
        vec![json!({ "sessions": 2 }), json!({ "sessions": 1 })]
    );

    // A batch below 1 is a misuse, rejected before reaching the database.
    assert!(matches!(
        db.store.purge_expired_sessions(0).await,
        Err(StoreError::Internal(_))
    ));

    db.close().await;
}
