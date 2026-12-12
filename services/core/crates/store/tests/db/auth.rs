//! The pre-authentication lookups (`auth_resolve_api_key`, `auth_resolve_client_token`) and
//! `api_keys::touch_last_used`.

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;
use truvia_domain::credentials::ApiKey;
use truvia_domain::tenancy::{Environment, TenantStatus};
use truvia_domain::validation::Name;
use truvia_store::api_keys::{self, NewApiKey};
use truvia_store::sessions;
use truvia_store::testing;
use truvia_store::{ApiKeyAuth, ClientAuth};

use crate::common;

#[sqlx::test(migrations = "../../migrations")]
async fn api_keys_resolve_only_while_usable(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let live = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let test = testing::create_project(&db.store, live.tenant_id, Environment::Test)
        .await
        .unwrap();
    let live_key = testing::create_api_key(&db.store, &live, &hasher)
        .await
        .unwrap();
    let test_key = testing::create_api_key(&db.store, &test, &hasher)
        .await
        .unwrap();

    // Usable keys resolve with their project's environment.
    assert_eq!(
        db.store.resolve_api_key(&live_key.hash).await.unwrap(),
        Some(ApiKeyAuth {
            api_key_id: live_key.id(),
            tenant_id: live.tenant_id,
            project_id: live.project_id,
            environment: Environment::Live,
        })
    );
    let resolved = db
        .store
        .resolve_api_key(&test_key.hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.environment, Environment::Test);
    assert_eq!(resolved.project_id, test.project_id);

    // Unknown hash.
    let unknown = hasher.hash_api_key(&ApiKey::generate(Environment::Live).unwrap());
    assert_eq!(db.store.resolve_api_key(&unknown).await.unwrap(), None);

    // A key that expires in the future resolves; once past expires_at, it does not.
    let expiring = ApiKey::generate(Environment::Live).unwrap();
    let mut tx = db.store.begin(live.scope()).await.unwrap();
    let expiring_record = api_keys::insert(
        &mut tx,
        &NewApiKey {
            name: Name::parse("Expiring").unwrap(),
            key_hash: hasher.hash_api_key(&expiring),
            display_prefix: expiring.display_prefix().to_owned(),
            expires_at: Some(OffsetDateTime::now_utc() + time::Duration::hours(1)),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let expiring_hash = hasher.hash_api_key(&expiring);
    assert!(
        db.store
            .resolve_api_key(&expiring_hash)
            .await
            .unwrap()
            .is_some()
    );
    testing::backdate_api_key_expires_at(&db.admin, expiring_record.id, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        db.store.resolve_api_key(&expiring_hash).await.unwrap(),
        None
    );

    // A revoked key does not resolve; revoking twice keeps the first revoked_at.
    let mut tx = db.store.begin(test.scope()).await.unwrap();
    let revoked = api_keys::revoke(&mut tx, test_key.id()).await.unwrap();
    let again = api_keys::revoke(&mut tx, test_key.id()).await.unwrap();
    assert!(revoked.newly_revoked, "the first call revokes");
    assert!(!again.newly_revoked, "the second finds it revoked");
    let (revoked, again) = (revoked.key, again.key);
    tx.commit().await.unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(again.revoked_at, revoked.revoked_at);
    assert_eq!(
        db.store.resolve_api_key(&test_key.hash).await.unwrap(),
        None
    );

    // A suspended tenant's keys do not resolve, until it is active again.
    testing::set_tenant_status(&db.admin, live.tenant_id, TenantStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(
        db.store.resolve_api_key(&live_key.hash).await.unwrap(),
        None
    );
    testing::set_tenant_status(&db.admin, live.tenant_id, TenantStatus::Active)
        .await
        .unwrap();
    assert!(
        db.store
            .resolve_api_key(&live_key.hash)
            .await
            .unwrap()
            .is_some()
    );

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn client_tokens_resolve_until_expiry_whatever_the_status(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let hasher = testing::test_hasher().unwrap();
    let world = common::session_world(&db.store, Environment::Test).await;
    let expected = ClientAuth {
        session_id: world.id(),
        tenant_id: world.project.tenant_id,
        project_id: world.project.project_id,
    };
    let token_hash = world.session.token_hash;
    assert_eq!(
        db.store.resolve_client_token(&token_hash).await.unwrap(),
        Some(expected)
    );

    // Completed sessions keep working until expires_at.
    common::complete(&db.store, world.scope(), &world.session.aggregate).await;
    assert_eq!(
        db.store.resolve_client_token(&token_hash).await.unwrap(),
        Some(expected)
    );
    testing::backdate_expires_at(&db.admin, world.id(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        db.store.resolve_client_token(&token_hash).await.unwrap(),
        None
    );

    // A canceled session's token works until expiry; a redacted one never again.
    let other = testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    common::applied(sessions::cancel(&mut tx, other.id()).await.unwrap());
    tx.commit().await.unwrap();
    assert!(
        db.store
            .resolve_client_token(&other.token_hash)
            .await
            .unwrap()
            .is_some()
    );
    let mut tx = db.store.begin(world.scope()).await.unwrap();
    sessions::redact(&mut tx, other.id()).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        db.store
            .resolve_client_token(&other.token_hash)
            .await
            .unwrap(),
        None
    );

    // A suspended tenant's sessions do not resolve.
    let third = testing::create_session(&db.store, &world.project, world.policy_id, None, &hasher)
        .await
        .unwrap();
    testing::set_tenant_status(&db.admin, world.project.tenant_id, TenantStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(
        db.store
            .resolve_client_token(&third.token_hash)
            .await
            .unwrap(),
        None
    );

    // Unknown hash.
    assert_eq!(
        db.store.resolve_client_token(&[7_u8; 32]).await.unwrap(),
        None
    );

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn last_used_is_touched_at_most_once_a_minute(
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
    assert_eq!(key.record.last_used_at, None);

    let mut tx = db.store.begin(project.scope()).await.unwrap();
    assert!(api_keys::touch_last_used(&mut tx, key.id()).await.unwrap());
    assert!(!api_keys::touch_last_used(&mut tx, key.id()).await.unwrap());
    tx.commit().await.unwrap();

    testing::backdate_api_key_last_used_at(&db.admin, key.id(), Duration::from_secs(61))
        .await
        .unwrap();
    let mut tx = db.store.begin(project.scope()).await.unwrap();
    assert!(api_keys::touch_last_used(&mut tx, key.id()).await.unwrap());
    let record = api_keys::get(&mut tx, key.id()).await.unwrap();
    tx.commit().await.unwrap();
    assert!(record.last_used_at.is_some());

    db.close().await;
}
