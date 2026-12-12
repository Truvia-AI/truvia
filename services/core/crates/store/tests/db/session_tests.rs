//! Session creation, reads, pagination and the external_ref filter.

use std::time::Duration;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::credentials::ClientToken;
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::SessionId;
use truvia_domain::policy::CheckSpecInput;
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::{ExternalRef, Metadata, ReturnUrl};
use truvia_store::sessions::{self, NewSession, SessionListQuery};
use truvia_store::testing;
use truvia_store::{PageRequest, StoreError, conflict, policies};

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn insert_pins_the_current_version_and_creates_the_checks(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let project = testing::create_tenant_project(&db.store, Environment::Test)
        .await
        .unwrap();
    let v1 = testing::liveness_spec().unwrap();
    let policy = testing::create_policy(&db.store, &project, &v1)
        .await
        .unwrap();
    let mut v2 = testing::policy_spec(vec![
        CheckSpecInput::new(EngineKind::Document),
        CheckSpecInput::new(EngineKind::FaceLiveness),
        CheckSpecInput {
            required: false,
            ..CheckSpecInput::new(EngineKind::BotDevice)
        },
    ])
    .unwrap();
    v2.session.ttl_seconds = 600;
    v2.session.data_retention_days = 7;
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    policies::publish_version(&mut tx, policy.id, &v2)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let token = ClientToken::generate().unwrap();
    let token_hash = hasher.hash_client_token(&token);
    let new_session = NewSession {
        policy_id: policy.id,
        external_ref: Some(ExternalRef::parse("user_8812").unwrap()),
        return_url: Some(
            ReturnUrl::parse("http://localhost:3000/after?step=2", Environment::Test).unwrap(),
        ),
        metadata: Metadata::parse(json!({ "plan": "gold-7731", "seats": 3, "trial": false }))
            .unwrap(),
        client_token_hash: token_hash,
    };
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let created = sessions::insert(&mut tx, &new_session).await.unwrap();
    tx.commit().await.unwrap();

    let session = &created.session;
    assert_eq!(session.status, SessionStatus::Created);
    assert_eq!(session.policy_id, policy.id);
    assert_eq!(session.policy_version, 2);
    assert_eq!(created.policy, v2);
    assert_eq!(session.external_ref, new_session.external_ref);
    assert_eq!(session.return_url, new_session.return_url);
    assert_eq!(session.metadata, new_session.metadata);
    assert_eq!(session.current_decision_id, None);
    assert_eq!(created.decision, None);
    // Database clock: expires_at = now() + ttl, purge_after = expires_at + retention.
    assert_eq!(
        session.expires_at - session.created_at,
        time::Duration::seconds(600)
    );
    assert_eq!(
        session.purge_after - session.expires_at,
        time::Duration::days(7)
    );
    assert_eq!(session.observed_at, session.created_at);
    // One pending check per policy check, in policy order.
    let keys: Vec<_> = created
        .checks
        .iter()
        .map(|c| (c.position, c.key.as_str()))
        .collect();
    assert_eq!(
        keys,
        vec![(0, "document"), (1, "face_liveness"), (2, "bot_device")]
    );
    assert!(created.checks.iter().all(|c| c.session_id == session.id));
    assert!(created.is_required(&created.checks[0]));
    assert!(!created.is_required(&created.checks[2]));
    assert_eq!(created.evaluations().len(), 3);

    // Reads give back exactly what was stored.
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let read = sessions::get(&mut tx, session.id).await.unwrap();
    assert_eq!(read.checks, created.checks);
    assert_eq!(read.policy, created.policy);
    assert_eq!(read.session.external_ref, new_session.external_ref);
    // A second session with the same token hash conflicts.
    assert_eq!(
        sessions::insert(&mut tx, &new_session).await,
        Err(StoreError::Conflict(conflict::CLIENT_TOKEN_HASH_EXISTS))
    );
    tx.rollback().await.unwrap();

    // Debug output never shows personal data.
    let debug = format!("{read:?}");
    for personal in ["user_8812", "localhost", "gold-7731"] {
        assert!(!debug.contains(personal), "{personal}");
    }

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn lists_are_paginated_newest_first_and_filter_by_external_ref(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Live).await;
    let project = world.project;
    let mut ids: Vec<SessionId> = vec![world.id()];
    for external_ref in [Some("user_1"), None, Some("user_1"), Some("user_2")] {
        let session =
            testing::create_session(&db.store, &project, world.policy_id, external_ref, &hasher)
                .await
                .unwrap();
        ids.push(session.id());
    }
    // A redacted session is never listed.
    let redacted = testing::create_session(
        &db.store,
        &project,
        world.policy_id,
        Some("user_1"),
        &hasher,
    )
    .await
    .unwrap();
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    sessions::redact(&mut tx, redacted.id()).await.unwrap();
    tx.commit().await.unwrap();
    // Neither is a session past purge_after.
    let due = testing::create_session(&db.store, &project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    testing::backdate_purge_after(&db.admin, due.id(), Duration::from_secs(1))
        .await
        .unwrap();
    ids.reverse();

    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let page = |cursor| SessionListQuery {
        page: PageRequest { limit: 2, cursor },
        external_ref: None,
    };
    let first = sessions::list(&mut tx, &page(None)).await.unwrap();
    let listed: Vec<_> = first.items.iter().map(|a| a.session.id).collect();
    assert_eq!(listed, ids[0..2]);
    assert!(first.has_more);
    let second = sessions::list(&mut tx, &page(first.next_cursor))
        .await
        .unwrap();
    let listed: Vec<_> = second.items.iter().map(|a| a.session.id).collect();
    assert_eq!(listed, ids[2..4]);
    let third = sessions::list(&mut tx, &page(second.next_cursor))
        .await
        .unwrap();
    let listed: Vec<_> = third.items.iter().map(|a| a.session.id).collect();
    assert_eq!(listed, ids[4..5]);
    assert!(!third.has_more);
    assert_eq!(third.next_cursor, None);
    // Every item is a full aggregate.
    assert!(
        first
            .items
            .iter()
            .all(|a| a.checks.len() == 1 && a.decision.is_none())
    );

    // The external_ref filter is an exact match, newest first, and paginates too.
    let by_ref = |value: &str, limit, cursor| SessionListQuery {
        page: PageRequest { limit, cursor },
        external_ref: Some(ExternalRef::parse(value).unwrap()),
    };
    let user_1 = sessions::list(&mut tx, &by_ref("user_1", 10, None))
        .await
        .unwrap();
    let listed: Vec<_> = user_1.items.iter().map(|a| a.session.id).collect();
    assert_eq!(listed, vec![ids[1], ids[3]]);
    let user_1_page = sessions::list(&mut tx, &by_ref("user_1", 1, None))
        .await
        .unwrap();
    assert!(user_1_page.has_more);
    let user_1_next = sessions::list(&mut tx, &by_ref("user_1", 1, user_1_page.next_cursor))
        .await
        .unwrap();
    assert_eq!(user_1_next.items[0].session.id, ids[3]);
    assert!(!user_1_next.has_more);
    assert!(
        sessions::list(&mut tx, &by_ref("user_", 10, None))
            .await
            .unwrap()
            .items
            .is_empty()
    );
    tx.rollback().await.unwrap();

    db.close().await;
}
