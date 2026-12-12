//! `StoreError` mapping: conflicts, foreign keys, availability, and internal errors that
//! carry only a SQLSTATE and a constraint name.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::audit::{AuditActor, AuditMetadata, AuditTarget, NoMetadata};
use truvia_domain::events::{EventPayload, EventType};
use truvia_domain::ids::{ProjectId, SessionId, TenantId};
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::Name;
use truvia_store::api_keys::{self, NewApiKey};
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::outbox::{self, NewOutboxEvent};
use truvia_store::projects::{self, NewProject};
use truvia_store::testing;
use truvia_store::{Scope, Store, StoreError, conflict, sessions, tenants};

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn unique_violations_map_to_stable_conflict_codes(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let key = testing::create_api_key(&db.store, &project, &hasher)
        .await
        .unwrap();

    let mut tx = db.store.begin(project.tenant_scope()).await.unwrap();
    assert_eq!(
        tenants::insert(&mut tx, &Name::parse("Again").unwrap()).await,
        Err(StoreError::Conflict(conflict::TENANT_EXISTS))
    );
    tx.rollback().await.unwrap();

    let mut tx = db.store.begin(project.tenant_scope()).await.unwrap();
    assert_eq!(
        projects::insert(
            &mut tx,
            &NewProject {
                id: project.project_id,
                name: Name::parse("Again").unwrap(),
                environment: Environment::Live,
            },
        )
        .await,
        Err(StoreError::Conflict(conflict::PROJECT_EXISTS))
    );
    tx.rollback().await.unwrap();

    // The duplicate hash is in PostgreSQL's error detail; only the code comes out.
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let error = api_keys::insert(
        &mut tx,
        &NewApiKey {
            name: Name::parse("Duplicate").unwrap(),
            key_hash: key.hash,
            display_prefix: key.key.display_prefix().to_owned(),
            expires_at: None,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error, StoreError::Conflict(conflict::API_KEY_HASH_EXISTS));
    assert_eq!(error.to_string(), "conflict: api_key_hash_exists");
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn foreign_key_violations_map_to_not_found(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    // A project for a tenant that does not exist.
    let mut tx = db
        .store
        .begin(Scope::tenant(TenantId::new()))
        .await
        .unwrap();
    assert_eq!(
        projects::insert(
            &mut tx,
            &NewProject {
                id: ProjectId::new(),
                name: Name::parse("Orphan").unwrap(),
                environment: Environment::Test,
            },
        )
        .await,
        Err(StoreError::NotFound)
    );
    tx.rollback().await.unwrap();

    // An outbox row for a session that does not exist.
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    assert_eq!(
        outbox::insert(
            &mut tx,
            &NewOutboxEvent {
                event_type: EventType::SessionExpired,
                payload: EventPayload {
                    session_id: SessionId::new(),
                    project_id: project.project_id,
                    status: SessionStatus::Expired,
                },
            },
        )
        .await,
        Err(StoreError::NotFound)
    );
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn internal_errors_carry_no_values(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    let other_session = SessionId::new();

    // A CHECK violation: a client may only act on its own session.
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    let error = audit::insert(
        &mut tx,
        &NewAuditEvent {
            actor: AuditActor::Client(world.id()),
            target: AuditTarget::Session(other_session),
            request_id: None,
            metadata: AuditMetadata::SessionStarted(NoMetadata {}),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        StoreError::Internal("sqlstate 23514 (constraint audit_events_client_target_check)".into())
    );
    let text = error.to_string();
    assert!(!text.contains(&world.id().as_uuid().to_string()));
    assert!(!text.contains(&other_session.as_uuid().to_string()));
    tx.rollback().await.unwrap();

    // PostgreSQL's message quotes the offending input; the mapped error does not.
    let secret = "tvsk_live_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
    let raw = sqlx::query("SELECT $1::text::uuid")
        .bind(secret)
        .execute(&db.admin)
        .await
        .unwrap_err();
    assert!(
        raw.to_string().contains(secret),
        "the raw error quotes the input"
    );
    let mapped = StoreError::from(raw);
    assert_eq!(mapped, StoreError::Internal("sqlstate 22P02".into()));
    assert!(!format!("{mapped} {mapped:?}").contains(secret));

    // Store misuse (a project-owned table in a tenant-level scope) is internal, too.
    let mut tx = db.store.begin(world.project.tenant_scope()).await.unwrap();
    assert!(matches!(
        sessions::get(&mut tx, world.id()).await,
        Err(StoreError::Internal(message)) if message.starts_with("store misuse")
    ));
    tx.rollback().await.unwrap();

    // An outbox payload naming another project is refused before reaching the database.
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    assert!(matches!(
        outbox::insert(
            &mut tx,
            &NewOutboxEvent {
                event_type: EventType::SessionCanceled,
                payload: EventPayload {
                    session_id: world.id(),
                    project_id: ProjectId::new(),
                    status: SessionStatus::Canceled,
                },
            },
        )
        .await,
        Err(StoreError::Internal(_))
    ));
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn unreachable_or_closed_databases_are_unavailable(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;

    // Nothing listens on port 1.
    let unreachable = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect_lazy_with(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(1)
                .username("truvia_app")
                .database("truvia"),
        );
    let store = Store::new(unreachable.clone());
    assert_eq!(store.ping().await, Err(StoreError::Unavailable));
    assert!(matches!(
        store.begin(Scope::tenant(TenantId::new())).await,
        Err(StoreError::Unavailable)
    ));
    assert_eq!(
        store.resolve_api_key(&[0_u8; 32]).await,
        Err(StoreError::Unavailable)
    );
    unreachable.close().await;

    // A closed pool.
    let pool = testing::app_pool(&connect_opts).await.unwrap();
    let store = Store::new(pool.clone());
    assert!(store.ping().await.is_ok());
    store.close().await;
    assert_eq!(store.ping().await, Err(StoreError::Unavailable));

    db.close().await;
}
