//! Audit events with typed metadata, and thin outbox events.

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::audit::{
    ApiKeyCreatedMetadata, AuditActor, AuditMetadata, AuditTarget, NoMetadata,
    PolicyVersionCreatedMetadata, SessionCompletedMetadata, SessionEndedMetadata,
};
use truvia_domain::decision::DecisionOutcome;
use truvia_domain::events::EventType;
use truvia_domain::ids::RequestId;
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::outbox::{self, NewOutboxEvent};
use truvia_store::sessions;
use truvia_store::testing;

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn audit_events_round_trip_with_typed_metadata(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Live).await;
    let key = testing::create_api_key(&db.store, &world.project, &hasher)
        .await
        .unwrap();
    let finalized = common::complete(&db.store, world.scope(), &world.session.aggregate).await;
    let request_id = RequestId::new();

    let events = [
        NewAuditEvent {
            actor: AuditActor::Admin,
            target: AuditTarget::ApiKey(key.id()),
            request_id: None,
            metadata: AuditMetadata::ApiKeyCreated(ApiKeyCreatedMetadata {
                api_key_id: key.id(),
            }),
        },
        NewAuditEvent {
            actor: AuditActor::ApiKey(key.id()),
            target: AuditTarget::Policy(world.policy_id),
            request_id: Some(request_id),
            metadata: AuditMetadata::PolicyVersionCreated(PolicyVersionCreatedMetadata {
                policy_id: world.policy_id,
                version: 2,
            }),
        },
        NewAuditEvent {
            actor: AuditActor::Client(world.id()),
            target: AuditTarget::Session(world.id()),
            request_id: Some(request_id),
            metadata: AuditMetadata::SessionSubmitted(NoMetadata {}),
        },
        NewAuditEvent {
            actor: AuditActor::System,
            target: AuditTarget::Session(world.id()),
            request_id: None,
            metadata: AuditMetadata::SessionCompleted(SessionCompletedMetadata {
                decision_id: finalized.decision.id,
                outcome: DecisionOutcome::Verified,
            }),
        },
    ];
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let mut written = Vec::new();
    for event in &events {
        let stored = audit::insert(&mut tx, event).await.unwrap();
        assert_eq!(stored.tenant_id, world.project.tenant_id);
        assert_eq!(stored.project_id, Some(world.project.project_id));
        assert_eq!(stored.actor, event.actor);
        assert_eq!(stored.target, event.target);
        assert_eq!(stored.request_id, event.request_id);
        assert_eq!(stored.metadata, event.metadata);
        written.push(stored);
    }
    let for_session = audit::list_for_target(&mut tx, AuditTarget::Session(world.id()))
        .await
        .unwrap();
    assert_eq!(for_session, written[2..4]);
    tx.commit().await.unwrap();

    // Columns per §5.9: actor_id is the key or session id, null for system and admin; the
    // metadata column holds the per-action object alone.
    let rows: Vec<(String, Option<uuid::Uuid>, String, serde_json::Value)> = sqlx::query_as(
        "SELECT actor_type, actor_id, action, metadata FROM audit_events
          WHERE tenant_id = $1 ORDER BY occurred_at, id",
    )
    .bind(world.project.tenant_id.as_uuid())
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (
                "admin".to_owned(),
                None,
                "api_key.created".to_owned(),
                json!({ "api_key_id": key.id().to_string() }),
            ),
            (
                "api_key".to_owned(),
                Some(key.id().as_uuid()),
                "policy.version_created".to_owned(),
                json!({ "policy_id": world.policy_id.to_string(), "version": 2 }),
            ),
            (
                "client".to_owned(),
                Some(world.id().as_uuid()),
                "session.submitted".to_owned(),
                json!({}),
            ),
            (
                "system".to_owned(),
                None,
                "session.completed".to_owned(),
                json!({
                    "decision_id": finalized.decision.id.to_string(),
                    "outcome": "verified"
                }),
            ),
        ]
    );

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn audit_events_are_written_in_the_scope_of_their_target(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let tenant_level = NewAuditEvent {
        actor: AuditActor::Admin,
        target: AuditTarget::Project(world.project.project_id),
        request_id: None,
        metadata: AuditMetadata::ProjectCreated(NoMetadata {}),
    };
    let project_level = NewAuditEvent {
        actor: AuditActor::System,
        target: AuditTarget::Session(world.id()),
        request_id: None,
        metadata: AuditMetadata::SessionStarted(NoMetadata {}),
    };

    // A tenant-level event in a tenant scope has no project.
    let mut tx = db.store.begin(world.project.tenant_scope()).await.unwrap();
    let stored = audit::insert(&mut tx, &tenant_level).await.unwrap();
    assert_eq!(stored.project_id, None);
    // A project-owned target needs a project scope: a typed misuse, not a database error.
    assert_eq!(
        audit::insert(&mut tx, &project_level).await,
        Err(truvia_store::StoreError::Internal(
            "store misuse: audit events about project-owned targets need a project-scoped TenantTx"
                .into()
        ))
    );
    // The same transaction can narrow to the project (bootstrap), but only once.
    tx.enter_project(world.project.project_id).await.unwrap();
    let stored = audit::insert(&mut tx, &project_level).await.unwrap();
    assert_eq!(stored.project_id, Some(world.project.project_id));
    assert_eq!(
        tx.enter_project(world.project.project_id).await,
        Err(truvia_store::StoreError::Internal(
            "store misuse: enter_project needs a tenant-scoped TenantTx".into()
        ))
    );
    tx.commit().await.unwrap();

    // And a tenant-level event cannot be written in a project scope.
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    assert_eq!(
        audit::insert(&mut tx, &tenant_level).await,
        Err(truvia_store::StoreError::Internal(
            "store misuse: tenant-level audit events need a tenant-scoped TenantTx".into()
        ))
    );
    let stored = audit::insert(&mut tx, &project_level).await.unwrap();
    assert_eq!(stored.project_id, Some(world.project.project_id));
    tx.commit().await.unwrap();

    // The schema enforces the same rule for writers that bypass the store.
    let error = sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, actor_type, action, target_type, target_id)
         VALUES (gen_random_uuid(), $1, 'system', 'session.started', 'session', $2)",
    )
    .bind(world.project.tenant_id.as_uuid())
    .bind(world.id().as_uuid())
    .execute(&db.admin)
    .await
    .unwrap_err();
    assert_eq!(common::sqlstate(&error), "23514");

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn outbox_events_carry_the_thin_payload(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Test).await;

    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let canceled = common::applied(sessions::cancel(&mut tx, world.id()).await.unwrap());
    let event = NewOutboxEvent::for_session(&canceled.session).unwrap();
    assert_eq!(event.event_type, EventType::SessionCanceled);
    let event_id = outbox::insert(&mut tx, &event).await.unwrap();
    audit::insert(
        &mut tx,
        &NewAuditEvent {
            actor: AuditActor::System,
            target: AuditTarget::Session(world.id()),
            request_id: None,
            metadata: AuditMetadata::SessionCanceled(SessionEndedMetadata {
                from_status: canceled.from_status,
            }),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // Statuses without an event.
    assert!(NewOutboxEvent::for_session(&world.session.aggregate.session).is_none());

    let (id, tenant_id, project_id, session_id, event_type, payload, attempts, published): (
        uuid::Uuid,
        uuid::Uuid,
        uuid::Uuid,
        uuid::Uuid,
        String,
        serde_json::Value,
        i32,
        Option<time::OffsetDateTime>,
    ) = sqlx::query_as(
        "SELECT id, tenant_id, project_id, session_id, event_type, payload, attempts,
                published_at
           FROM outbox_events",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    assert_eq!(id, event_id.as_uuid());
    assert_eq!(tenant_id, world.project.tenant_id.as_uuid());
    assert_eq!(project_id, world.project.project_id.as_uuid());
    assert_eq!(session_id, world.id().as_uuid());
    assert_eq!(event_type, "verification_session.canceled");
    assert_eq!(
        payload,
        json!({
            "session_id": world.id().to_string(),
            "project_id": world.project.project_id.to_string(),
            "status": SessionStatus::Canceled.as_str(),
        })
    );
    assert_eq!((attempts, published), (0, None));

    db.close().await;
}
