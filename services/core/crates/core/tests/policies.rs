//! Policies and versions (docs/architecture.md §5.5; docs/api/v1.md "Policies").

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_core::{
    CoreError, CreatePolicy, GetPolicyVersion, PageParams, PolicyView, PublishPolicyVersion,
};
use truvia_domain::engine::EngineKind;
use truvia_domain::errors::FieldErrorCode;
use truvia_domain::ids::PolicyId;

use common::{World, ctx, liveness_spec};

const SECRET: &str = "SECRET-VALUE-4417";

async fn create(
    world: &World,
    name: Option<&str>,
    spec: Option<Value>,
) -> Result<PolicyView, CoreError> {
    world
        .core
        .policies
        .create(
            &world.principal,
            CreatePolicy {
                name: name.map(str::to_owned),
                spec,
            },
            &ctx(),
        )
        .await
}

async fn policy_audit(world: &World, policy_id: PolicyId) -> Vec<(String, String, Value)> {
    sqlx::query_as(
        "SELECT action, actor_type, metadata FROM audit_events
          WHERE target_id = $1 ORDER BY occurred_at, id",
    )
    .bind(policy_id.as_uuid())
    .fetch_all(&world.db.admin)
    .await
    .unwrap()
}

fn fields(error: CoreError) -> Vec<(String, FieldErrorCode)> {
    let CoreError::Validation(errors) = error else {
        panic!("expected a validation error, got {error:?}");
    };
    for error in &errors {
        assert!(!error.message.contains(SECRET), "{error:?}");
        assert!(!error.field.contains(SECRET), "{error:?}");
    }
    errors
        .into_iter()
        .map(|error| (error.field, error.code))
        .collect()
}

#[sqlx::test(migrations = "../../migrations")]
async fn create_expands_the_spec_and_audits(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = create(&world, Some("Signup: liveness"), Some(liveness_spec()))
        .await
        .unwrap();
    assert_eq!(policy.name.as_str(), "Signup: liveness");
    assert_eq!(policy.project_id, world.project.project_id);
    assert_eq!(policy.version, 1);
    assert_eq!(policy.current_version, 1);
    assert_eq!(policy.spec.checks.len(), 1);
    assert_eq!(policy.spec.checks[0].engine, EngineKind::FaceLiveness);
    assert_eq!(
        serde_json::to_value(&policy.spec).unwrap(),
        json!({
            "checks": [
                {"key": "face_liveness", "engine": "face_liveness", "required": true, "options": {}}
            ],
            "decision": {
                "review_threshold": 0.5,
                "reject_threshold": null,
                "on_check_failed": "reject",
                "on_check_inconclusive": "review",
                "on_engine_unavailable": "unable_to_verify",
                "min_assurance": "low"
            },
            "session": {"ttl_seconds": 1800, "data_retention_days": 30}
        })
    );
    assert_eq!(policy.created_at, policy.version_created_at);

    let audit = policy_audit(&world, policy.id).await;
    let id = policy.id.to_string();
    assert_eq!(
        audit,
        vec![
            (
                "policy.created".to_owned(),
                "api_key".to_owned(),
                json!({"policy_id": id})
            ),
            (
                "policy.version_created".to_owned(),
                "api_key".to_owned(),
                json!({"policy_id": id, "version": 1})
            ),
        ]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn invalid_policies_are_rejected_field_by_field(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    assert_eq!(
        fields(create(&world, None, None).await.unwrap_err()),
        vec![
            ("name".to_owned(), FieldErrorCode::Required),
            ("spec".to_owned(), FieldErrorCode::Required),
        ]
    );
    assert_eq!(
        fields(
            create(&world, Some(""), Some(json!(SECRET)))
                .await
                .unwrap_err()
        ),
        vec![
            ("name".to_owned(), FieldErrorCode::TooShort),
            ("spec".to_owned(), FieldErrorCode::InvalidType),
        ]
    );
    assert_eq!(
        fields(
            create(
                &world,
                Some("x"),
                Some(json!({"checks": [{"engine": "face_liveness", "options": {"mode": SECRET}}]}))
            )
            .await
            .unwrap_err()
        ),
        vec![(
            "spec.checks[0].options.mode".to_owned(),
            FieldErrorCode::UnknownField
        )]
    );
    assert_eq!(
        fields(
            create(
                &world,
                Some("x"),
                Some(json!({"checks": [{"engine": "face_liveness"}], "extra": SECRET}))
            )
            .await
            .unwrap_err()
        ),
        vec![("spec.extra".to_owned(), FieldErrorCode::UnknownField)]
    );
    assert_eq!(
        fields(
            create(
                &world,
                Some("x"),
                Some(json!({
                    "checks": [
                        {"engine": "face_liveness", "required": false},
                        {"engine": "face_liveness", "key": "second"}
                    ],
                    "decision": {"review_threshold": 2}
                }))
            )
            .await
            .unwrap_err()
        ),
        vec![
            (
                "spec.checks[1].engine".to_owned(),
                FieldErrorCode::Duplicate
            ),
            (
                "spec.decision.review_threshold".to_owned(),
                FieldErrorCode::OutOfRange
            ),
        ]
    );
    // Nothing was written.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM policies")
        .fetch_one(&world.db.admin)
        .await
        .unwrap();
    assert_eq!(count, 0);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn versions_are_published_and_read(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policies = &world.core.policies;
    let v1 = create(&world, Some("Signup"), Some(liveness_spec()))
        .await
        .unwrap();

    let v2 = policies
        .publish_version(
            &world.principal,
            PublishPolicyVersion {
                policy_id: v1.id,
                spec: Some(json!({
                    "checks": [{"engine": "face_liveness"}, {"engine": "bot_device", "required": false}]
                })),
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(v2.id, v1.id);
    assert_eq!(v2.version, 2);
    assert_eq!(v2.current_version, 2);
    assert_eq!(v2.spec.checks.len(), 2);

    let current = policies.get(&world.principal, v1.id, &ctx()).await.unwrap();
    assert_eq!(current.version, 2);
    let first = policies
        .get_version(
            &world.principal,
            GetPolicyVersion {
                policy_id: v1.id,
                version: 1,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(first.version, 1);
    assert_eq!(first.current_version, 2);
    assert_eq!(first.spec, v1.spec);
    for version in [0, 3, u32::MAX] {
        assert_eq!(
            policies
                .get_version(
                    &world.principal,
                    GetPolicyVersion {
                        policy_id: v1.id,
                        version,
                    },
                    &ctx(),
                )
                .await,
            Err(CoreError::NotFound)
        );
    }

    // An invalid spec is rejected before anything is written; an unknown policy is 404.
    let invalid = policies
        .publish_version(
            &world.principal,
            PublishPolicyVersion {
                policy_id: v1.id,
                spec: Some(json!({"checks": []})),
            },
            &ctx(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        fields(invalid),
        vec![("spec.checks".to_owned(), FieldErrorCode::TooFew)]
    );
    assert_eq!(
        policies
            .publish_version(
                &world.principal,
                PublishPolicyVersion {
                    policy_id: PolicyId::new(),
                    spec: Some(liveness_spec()),
                },
                &ctx(),
            )
            .await,
        Err(CoreError::NotFound)
    );
    assert_eq!(
        policies
            .get(&world.principal, PolicyId::new(), &ctx())
            .await,
        Err(CoreError::NotFound)
    );

    let actions: Vec<_> = policy_audit(&world, v1.id)
        .await
        .into_iter()
        .map(|(action, _, metadata)| (action, metadata["version"].clone()))
        .collect();
    assert_eq!(
        actions,
        vec![
            ("policy.created".to_owned(), Value::Null),
            ("policy.version_created".to_owned(), json!(1)),
            ("policy.version_created".to_owned(), json!(2)),
        ]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn policies_are_listed_newest_first_with_cursors(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(
            create(&world, Some("p"), Some(liveness_spec()))
                .await
                .unwrap()
                .id,
        );
    }
    ids.reverse();
    let policies = &world.core.policies;
    let first = policies
        .list(
            &world.principal,
            PageParams {
                limit: Some(2),
                cursor: None,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        first.items.iter().map(|p| p.id).collect::<Vec<_>>(),
        ids[..2]
    );
    assert!(first.has_more);
    assert_eq!(first.next_cursor, Some(ids[1]));
    let second = policies
        .list(
            &world.principal,
            PageParams {
                limit: Some(2),
                cursor: first.next_cursor,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        second.items.iter().map(|p| p.id).collect::<Vec<_>>(),
        ids[2..]
    );
    assert!(!second.has_more);
    assert_eq!(second.next_cursor, None);
    let all = policies
        .list(&world.principal, PageParams::first(), &ctx())
        .await
        .unwrap();
    assert_eq!(all.items.len(), 3);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn other_projects_and_tenants_cannot_see_policies(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = create(&world, Some("Mine"), Some(liveness_spec()))
        .await
        .unwrap();
    for same_tenant in [false, true] {
        let stranger = world.stranger(same_tenant).await;
        let policies = &world.core.policies;
        assert_eq!(
            policies.get(&stranger, policy.id, &ctx()).await,
            Err(CoreError::NotFound)
        );
        assert_eq!(
            policies
                .get_version(
                    &stranger,
                    GetPolicyVersion {
                        policy_id: policy.id,
                        version: 1,
                    },
                    &ctx(),
                )
                .await,
            Err(CoreError::NotFound)
        );
        assert_eq!(
            policies
                .publish_version(
                    &stranger,
                    PublishPolicyVersion {
                        policy_id: policy.id,
                        spec: Some(liveness_spec()),
                    },
                    &ctx(),
                )
                .await,
            Err(CoreError::NotFound)
        );
        assert!(
            policies
                .list(&stranger, PageParams::first(), &ctx())
                .await
                .unwrap()
                .items
                .is_empty()
        );
    }
    assert_eq!(
        world
            .core
            .policies
            .get(&world.principal, policy.id, &ctx())
            .await
            .unwrap()
            .version,
        1,
        "the owner's policy is unchanged"
    );
    world.close().await;
}
