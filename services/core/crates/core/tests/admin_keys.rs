//! API key issuance and revocation by an operator (`truvia admin create-key` and
//! `truvia admin revoke-key`, docs/architecture.md §4.1, §5.4), including recovery from a
//! pepper rotation by re-issuing keys into existing projects.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;
use truvia_core::{
    AdminService, BootstrapInput, BootstrapResult, Core, CoreDeps, CoreError, CoreSettings,
    CreateApiKeyInput,
};
use truvia_domain::credentials::Pepper;
use truvia_domain::errors::FieldErrorCode;
use truvia_domain::ids::{ApiKeyId, ProjectId, TenantId};
use truvia_domain::tenancy::Environment;
use truvia_engines::Orchestrator;
use truvia_engines::testing::StaticResolver;
use truvia_store::testing::{self, TestDb};

use common::{Options, VERIFY_BASE_URL, build_core, ctx};

async fn bootstrap(core: &Core, environment: Environment) -> BootstrapResult {
    core.admin
        .bootstrap(
            BootstrapInput {
                tenant_name: "Acme".into(),
                project_name: "Signup".into(),
                environment,
                key_name: None,
            },
            &ctx(),
        )
        .await
        .unwrap()
}

fn key_input(tenant_id: TenantId, project_id: ProjectId) -> CreateApiKeyInput {
    CreateApiKeyInput {
        tenant_id,
        project_id,
        key_name: None,
        expires_at: None,
    }
}

/// `(action, actor_type, project_id, metadata)` of the audit events targeting `key`.
async fn key_audit(
    db: &TestDb,
    key: ApiKeyId,
) -> Vec<(String, String, Option<sqlx::types::Uuid>, Value)> {
    sqlx::query_as(
        "SELECT action, actor_type, project_id, metadata FROM audit_events
          WHERE target_type = 'api_key' AND target_id = $1 ORDER BY occurred_at, id",
    )
    .bind(key.as_uuid())
    .fetch_all(&db.admin)
    .await
    .unwrap()
}

/// A Core over the same database with a different pepper (a rotated
/// `TRUVIA_SECRET_PEPPER`).
fn core_with_pepper(store: &truvia_store::Store, pepper: Pepper) -> Core {
    Core::new(
        CoreDeps {
            store: store.clone(),
            rate_limiter: None,
            resolver: std::sync::Arc::new(StaticResolver::new()),
            orchestrator: Orchestrator::new(Duration::from_secs(2)),
            probes: Vec::new(),
            pepper,
        },
        CoreSettings::new(VERIFY_BASE_URL),
    )
    .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
async fn revoking_a_key_stops_it_and_is_audited_once(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let core = build_core(&db.store, Options::default());
    let boot = bootstrap(&core, Environment::Live).await;
    let key = boot.api_key.expose_secret().to_owned();
    core.auth.authenticate_api_key(&key, &ctx()).await.unwrap();

    let revoked = core
        .admin
        .revoke_api_key(boot.tenant_id, boot.project_id, boot.api_key_id, &ctx())
        .await
        .unwrap();
    assert_eq!(revoked.api_key_id, boot.api_key_id);
    assert!(revoked.newly_revoked);
    assert_eq!(
        core.auth.authenticate_api_key(&key, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );

    // Idempotent: a second revoke keeps the first time and writes no second audit row.
    let again = core
        .admin
        .revoke_api_key(boot.tenant_id, boot.project_id, boot.api_key_id, &ctx())
        .await
        .unwrap();
    assert!(!again.newly_revoked);
    assert_eq!(again.revoked_at, revoked.revoked_at);
    let project = Some(boot.project_id.as_uuid());
    assert_eq!(
        key_audit(&db, boot.api_key_id).await,
        vec![
            (
                "api_key.created".to_owned(),
                "admin".to_owned(),
                project,
                json!({"api_key_id": boot.api_key_id.to_string()})
            ),
            (
                "api_key.revoked".to_owned(),
                "admin".to_owned(),
                project,
                json!({"api_key_id": boot.api_key_id.to_string()})
            ),
        ]
    );

    // Unknown keys, and keys named under the wrong tenant or project, are not found.
    let other = bootstrap(&core, Environment::Test).await;
    for (tenant, project, key) in [
        (boot.tenant_id, boot.project_id, ApiKeyId::new()),
        (boot.tenant_id, boot.project_id, other.api_key_id),
        (other.tenant_id, boot.project_id, boot.api_key_id),
        (boot.tenant_id, ProjectId::new(), boot.api_key_id),
        (TenantId::new(), boot.project_id, boot.api_key_id),
    ] {
        assert_eq!(
            core.admin
                .revoke_api_key(tenant, project, key, &ctx())
                .await,
            Err(CoreError::NotFound)
        );
    }
    // The other tenant's key still works.
    core.auth
        .authenticate_api_key(other.api_key.expose_secret(), &ctx())
        .await
        .unwrap();
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_key_issues_a_working_key_for_an_existing_project(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let core = build_core(&db.store, Options::default());
    let boot = bootstrap(&core, Environment::Test).await;

    let created = core
        .admin
        .create_api_key(
            CreateApiKeyInput {
                key_name: Some("ci".into()),
                ..key_input(boot.tenant_id, boot.project_id)
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(created.tenant_id, boot.tenant_id);
    assert_eq!(created.project_id, boot.project_id);
    assert_eq!(created.environment, Environment::Test);
    assert_eq!(created.expires_at, None);
    let key = created.api_key.expose_secret().to_owned();
    assert!(
        key.starts_with("tvsk_test_"),
        "issued for the stored environment"
    );
    assert!(
        !format!("{created:?}").contains(&key),
        "Debug never shows the key"
    );
    let principal = core.auth.authenticate_api_key(&key, &ctx()).await.unwrap();
    assert_eq!(principal.project_id, boot.project_id);
    assert_eq!(principal.tenant_id, boot.tenant_id);
    // Both keys of the project work.
    core.auth
        .authenticate_api_key(boot.api_key.expose_secret(), &ctx())
        .await
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT name FROM api_keys WHERE id = $1")
        .bind(created.api_key_id.as_uuid())
        .fetch_one(&db.admin)
        .await
        .unwrap();
    assert_eq!(name, "ci");
    assert_eq!(
        key_audit(&db, created.api_key_id).await,
        vec![(
            "api_key.created".to_owned(),
            "admin".to_owned(),
            Some(boot.project_id.as_uuid()),
            json!({"api_key_id": created.api_key_id.to_string()})
        )]
    );

    // A wrong tenant or project is not found, and nothing is written.
    let other = bootstrap(&core, Environment::Live).await;
    for (tenant, project) in [
        (boot.tenant_id, ProjectId::new()),
        (TenantId::new(), boot.project_id),
        (boot.tenant_id, other.project_id),
        (other.tenant_id, boot.project_id),
    ] {
        assert_eq!(
            core.admin
                .create_api_key(key_input(tenant, project), &ctx())
                .await
                .map(|created| created.api_key_id),
            Err(CoreError::NotFound)
        );
    }
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM api_keys")
        .fetch_one(&db.admin)
        .await
        .unwrap();
    assert_eq!(keys, 3);

    // An invalid name is a validation error naming key_name.
    let error = core
        .admin
        .create_api_key(
            CreateApiKeyInput {
                key_name: Some(String::new()),
                ..key_input(boot.tenant_id, boot.project_id)
            },
            &ctx(),
        )
        .await
        .unwrap_err();
    let CoreError::Validation(fields) = error else {
        panic!("expected a validation error, got {error:?}");
    };
    assert_eq!(fields[0].field, "key_name");
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_key_honours_expires_at(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let core = build_core(&db.store, Options::default());
    let boot = bootstrap(&core, Environment::Live).await;

    // An expiry that is not in the future is rejected.
    for past in [
        OffsetDateTime::now_utc() - time::Duration::minutes(1),
        OffsetDateTime::UNIX_EPOCH,
    ] {
        let error = core
            .admin
            .create_api_key(
                CreateApiKeyInput {
                    expires_at: Some(past),
                    ..key_input(boot.tenant_id, boot.project_id)
                },
                &ctx(),
            )
            .await
            .unwrap_err();
        let CoreError::Validation(fields) = error else {
            panic!("expected a validation error, got {error:?}");
        };
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field, "expires_at");
        assert_eq!(fields[0].code, FieldErrorCode::OutOfRange);
    }

    // A future expiry authenticates until it passes.
    let expires_at = OffsetDateTime::now_utc() + time::Duration::days(30);
    let created = core
        .admin
        .create_api_key(
            CreateApiKeyInput {
                expires_at: Some(expires_at),
                ..key_input(boot.tenant_id, boot.project_id)
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert!(created.expires_at.is_some());
    let key = created.api_key.expose_secret().to_owned();
    core.auth.authenticate_api_key(&key, &ctx()).await.unwrap();
    testing::backdate_api_key_expires_at(&db.admin, created.api_key_id, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(
        core.auth.authenticate_api_key(&key, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );
    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn keys_are_reissued_after_a_pepper_rotation(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = TestDb::new(&connect_opts).await.unwrap();
    let before = build_core(&db.store, Options::default());
    let boot = bootstrap(&before, Environment::Live).await;
    let old_key = boot.api_key.expose_secret().to_owned();
    before
        .auth
        .authenticate_api_key(&old_key, &ctx())
        .await
        .unwrap();

    // The pepper rotates: every key issued under the old one stops working.
    let rotated = Pepper::from_bytes(b"a-rotated-pepper-of-32-bytes-xyz".to_vec()).unwrap();
    let after = core_with_pepper(&db.store, rotated.clone());
    assert_eq!(
        after.auth.authenticate_api_key(&old_key, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );

    // The operator revokes the old key and re-issues one into the same project, with the
    // standalone service of `truvia admin create-key` (database and pepper only).
    let admin = AdminService::new(db.store.clone(), &rotated);
    admin
        .revoke_api_key(boot.tenant_id, boot.project_id, boot.api_key_id, &ctx())
        .await
        .unwrap();
    let reissued = admin
        .create_api_key(key_input(boot.tenant_id, boot.project_id), &ctx())
        .await
        .unwrap();
    let new_key = reissued.api_key.expose_secret();
    let principal = after
        .auth
        .authenticate_api_key(new_key, &ctx())
        .await
        .unwrap();
    assert_eq!(principal.project_id, boot.project_id);
    // Under the old pepper, the new key does not authenticate.
    assert_eq!(
        before.auth.authenticate_api_key(new_key, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );
    db.close().await;
}
