//! Policies: versions, pagination and concurrent publishing.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::engine::EngineKind;
use truvia_domain::policy::CheckSpecInput;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::Name;
use truvia_store::policies::{self, NewPolicy};
use truvia_store::testing;
use truvia_store::{PageRequest, StoreError};

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn versions_are_immutable_and_the_spec_is_stored_expanded(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let v1 = testing::liveness_spec().unwrap();
    let v2 = testing::policy_spec(vec![
        CheckSpecInput::new(EngineKind::FaceLiveness),
        CheckSpecInput {
            required: false,
            ..CheckSpecInput::new(EngineKind::BotDevice)
        },
    ])
    .unwrap();

    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let created = policies::create(
        &mut tx,
        &NewPolicy {
            name: Name::parse("Signup: liveness").unwrap(),
            spec: v1.clone(),
        },
    )
    .await
    .unwrap();
    assert_eq!((created.version, created.current_version), (1, 1));
    assert_eq!(created.spec, v1);
    assert_eq!(created.project_id, project.project_id);
    assert_eq!(policies::get(&mut tx, created.id).await.unwrap(), created);
    assert_eq!(
        policies::get_version(&mut tx, created.id, 1).await.unwrap(),
        created
    );
    assert_eq!(
        policies::get_version(&mut tx, created.id, 2).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        policies::get_version(&mut tx, created.id, u32::MAX).await,
        Err(StoreError::NotFound)
    );

    let published = policies::publish_version(&mut tx, created.id, &v2)
        .await
        .unwrap();
    assert_eq!((published.version, published.current_version), (2, 2));
    assert_eq!(published.spec, v2);
    assert!(published.updated_at >= created.updated_at);
    assert_eq!(policies::get(&mut tx, created.id).await.unwrap(), published);
    let old = policies::get_version(&mut tx, created.id, 1).await.unwrap();
    assert_eq!(old.spec, v1);
    assert_eq!(old.version, 1);
    assert_eq!(old.current_version, 2);
    tx.commit().await.unwrap();

    // The stored JSON is the fully expanded spec: every default is materialized.
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT spec FROM policy_versions WHERE policy_id = $1 AND version = 1")
            .bind(created.id.as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!(stored, serde_json::to_value(&v1).unwrap());
    assert_eq!(stored["checks"][0]["key"], "face_liveness");
    assert_eq!(stored["checks"][0]["required"], true);
    assert!(stored["decision"]["review_threshold"].is_number());
    assert!(stored["session"]["ttl_seconds"].is_number());

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn lists_are_paginated_newest_first(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let project = testing::create_tenant_project(&db.store, Environment::Test)
        .await
        .unwrap();
    let spec = testing::liveness_spec().unwrap();
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(
            testing::create_policy(&db.store, &project, &spec)
                .await
                .unwrap()
                .id,
        );
    }
    // Another project's policy is never listed.
    let other = testing::create_project(&db.store, project.tenant_id, Environment::Live)
        .await
        .unwrap();
    testing::create_policy(&db.store, &other, &spec)
        .await
        .unwrap();
    ids.reverse();

    let mut tx = db.store.begin(project.scope()).await.unwrap();
    let first = policies::list(&mut tx, PageRequest::first(2))
        .await
        .unwrap();
    assert_eq!(
        first.items.iter().map(|p| p.id).collect::<Vec<_>>(),
        ids[0..2]
    );
    assert!(first.has_more);
    assert_eq!(first.next_cursor, Some(ids[1]));
    let second = policies::list(&mut tx, PageRequest::after(2, ids[1]))
        .await
        .unwrap();
    assert_eq!(
        second.items.iter().map(|p| p.id).collect::<Vec<_>>(),
        ids[2..4]
    );
    assert!(second.has_more);
    let third = policies::list(&mut tx, PageRequest::after(2, ids[3]))
        .await
        .unwrap();
    assert_eq!(
        third.items.iter().map(|p| p.id).collect::<Vec<_>>(),
        ids[4..5]
    );
    assert!(!third.has_more);
    assert_eq!(third.next_cursor, None);
    // A limit of 0 is clamped to 1; every item is the current version.
    let clamped = policies::list(&mut tx, PageRequest::first(0))
        .await
        .unwrap();
    assert_eq!(clamped.items.len(), 1);
    assert!(clamped.items.iter().all(|p| p.version == p.current_version));
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn concurrent_publishers_serialize_with_monotonic_versions(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let project = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let spec = testing::liveness_spec().unwrap();
    let policy = testing::create_policy(&db.store, &project, &spec)
        .await
        .unwrap();
    let scope = project.scope();

    // The second publisher waits for the first's row lock and then gets the next version.
    let mut first = db.store.begin(scope).await.unwrap();
    let v2 = policies::publish_version(&mut first, policy.id, &spec)
        .await
        .unwrap();
    assert_eq!(v2.version, 2);
    let store = db.store.clone();
    let second_spec = spec.clone();
    let second = tokio::spawn(async move {
        let mut tx = store.begin(scope).await.unwrap();
        let published = policies::publish_version(&mut tx, policy.id, &second_spec)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        published.version
    });
    common::wait_for_lock_waiters(&db.admin, 1).await;
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), 3);

    // Several concurrent publishers: distinct, gap-free versions.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let store = db.store.clone();
        let spec = spec.clone();
        handles.push(tokio::spawn(async move {
            let mut tx = store.begin(scope).await.unwrap();
            let published = policies::publish_version(&mut tx, policy.id, &spec)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            published.version
        }));
    }
    let mut versions = Vec::new();
    for handle in handles {
        versions.push(handle.await.unwrap());
    }
    versions.sort_unstable();
    assert_eq!(versions, vec![4, 5, 6, 7]);

    let mut tx = db.store.begin(scope).await.unwrap();
    assert_eq!(
        policies::get(&mut tx, policy.id)
            .await
            .unwrap()
            .current_version,
        7
    );
    for version in 1..=7 {
        assert_eq!(
            policies::get_version(&mut tx, policy.id, version)
                .await
                .unwrap()
                .version,
            version
        );
    }
    tx.rollback().await.unwrap();

    db.close().await;
}
