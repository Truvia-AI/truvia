//! Verification sessions through the business API (docs/api/v1.md "Verification sessions").

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_core::{CoreError, CreateSession, ListSessions, PageParams, PublishPolicyVersion};
use truvia_domain::check::CheckStatus;
use truvia_domain::engine::EngineKind;
use truvia_domain::errors::FieldErrorCode;
use truvia_domain::ids::{PolicyId, SessionId};
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::ExternalRef;

use common::{Options, VERIFY_BASE_URL, World, ctx, liveness_spec};

const SECRET: &str = "SECRET-VALUE-9054";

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
async fn create_returns_the_session_and_a_one_time_client_credential(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world
        .policy(json!({"checks": [
            {"engine": "face_liveness"},
            {"engine": "bot_device", "required": false}
        ]}))
        .await;
    let created = world
        .create_session(CreateSession {
            policy_id: Some(policy.to_string()),
            external_ref: Some("user_8812".into()),
            return_url: Some("http://localhost:3000/after".into()),
            metadata: Some(json!({"plan": "pro", "seats": 3})),
        })
        .await
        .unwrap();
    let session = &created.session;
    assert_eq!(session.status, SessionStatus::Created);
    assert_eq!(session.project_id, world.project.project_id);
    assert_eq!(session.environment, Environment::Test);
    assert_eq!(session.policy.id, policy);
    assert_eq!(session.policy.version, 1);
    assert_eq!(session.external_ref.as_ref().unwrap().as_str(), "user_8812");
    assert_eq!(
        session.return_url.as_ref().unwrap().as_str(),
        "http://localhost:3000/after"
    );
    assert_eq!(session.metadata.as_map()["plan"], json!("pro"));
    assert!(session.decision.is_none());
    assert_eq!(
        session.expires_at - session.created_at,
        time::Duration::seconds(1800)
    );
    assert!(session.started_at.is_none() && session.submitted_at.is_none());
    let checks: Vec<_> = session
        .checks
        .iter()
        .map(|check| {
            (
                check.key.as_str(),
                check.engine,
                check.required,
                check.status,
            )
        })
        .collect();
    assert_eq!(
        checks,
        [
            (
                "face_liveness",
                EngineKind::FaceLiveness,
                true,
                CheckStatus::Pending
            ),
            (
                "bot_device",
                EngineKind::BotDevice,
                false,
                CheckStatus::Pending
            ),
        ]
    );
    assert!(
        session
            .checks
            .iter()
            .all(|c| c.error.is_none() && c.result.is_none())
    );

    let token = created.client.token().expose_secret();
    assert!(token.starts_with("tvcs_"));
    assert_eq!(
        created.client.expose_url(),
        format!("{VERIFY_BASE_URL}/s/{token}")
    );
    assert!(!format!("{created:?}").contains(token));
    assert!(!format!("{created:?}").contains("user_8812"));

    // Only the token's HMAC is stored.
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT client_token_hash FROM verification_sessions WHERE id = $1")
            .bind(session.id.as_uuid())
            .fetch_one(&world.db.admin)
            .await
            .unwrap();
    assert_eq!(stored.len(), 32);
    assert!(!String::from_utf8_lossy(&stored).contains(&token[5..]));

    let audit = world.audit(session.id).await;
    assert_eq!(
        audit,
        vec![(
            "session.created".to_owned(),
            "api_key".to_owned(),
            json!({"policy_id": policy.to_string(), "policy_version": 1})
        )]
    );
    assert!(world.outbox(session.id).await.is_empty());

    // The view read back equals the created one.
    assert_eq!(&world.get(session.id).await.unwrap(), session);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn invalid_sessions_are_rejected_field_by_field(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::with(&connect_opts, Environment::Live, Options::default()).await;
    assert_eq!(
        fields(
            world
                .create_session(CreateSession::default())
                .await
                .unwrap_err()
        ),
        vec![("policy_id".to_owned(), FieldErrorCode::Required)]
    );
    assert_eq!(
        fields(
            world
                .create_session(CreateSession {
                    policy_id: Some(SECRET.into()),
                    external_ref: Some(format!("{SECRET}@example.com")),
                    return_url: Some(format!("http://localhost/{SECRET}")),
                    metadata: Some(json!({"nested": {"x": SECRET}})),
                })
                .await
                .unwrap_err()
        ),
        vec![
            ("policy_id".to_owned(), FieldErrorCode::InvalidFormat),
            ("external_ref".to_owned(), FieldErrorCode::InvalidFormat),
            ("return_url".to_owned(), FieldErrorCode::InvalidUrl),
            ("metadata.nested".to_owned(), FieldErrorCode::InvalidType),
        ]
    );
    // A well-formed id of a policy that is not in the project.
    assert_eq!(
        fields(
            world
                .create_session(CreateSession {
                    policy_id: Some(PolicyId::new().to_string()),
                    ..CreateSession::default()
                })
                .await
                .unwrap_err()
        ),
        vec![("policy_id".to_owned(), FieldErrorCode::InvalidValue)]
    );
    let policy = world.policy(liveness_spec()).await;
    // U+0000 cannot be stored in jsonb: a 422 naming the key, never a database error.
    assert_eq!(
        fields(
            world
                .create_session(CreateSession {
                    policy_id: Some(policy.to_string()),
                    metadata: Some(json!({"note": format!("{SECRET}\u{0}")})),
                    ..CreateSession::default()
                })
                .await
                .unwrap_err()
        ),
        vec![("metadata.note".to_owned(), FieldErrorCode::InvalidValue)]
    );
    // Live projects need https; null metadata counts as absent.
    let created = world
        .create_session(CreateSession {
            policy_id: Some(policy.to_string()),
            return_url: Some("https://app.example.com/after?step=2".into()),
            metadata: Some(serde_json::Value::Null),
            ..CreateSession::default()
        })
        .await
        .unwrap();
    assert!(created.session.metadata.is_empty());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM verification_sessions")
        .fetch_one(&world.db.admin)
        .await
        .unwrap();
    assert_eq!(count, 1, "only the valid request created a session");
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn sessions_pin_the_current_policy_version(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let pinned_v1 = world.session(policy).await;
    world
        .core
        .policies
        .publish_version(
            &world.principal,
            PublishPolicyVersion {
                policy_id: policy,
                spec: Some(
                    json!({"checks": [{"engine": "face_liveness"}, {"engine": "challenge"}]}),
                ),
            },
            &ctx(),
        )
        .await
        .unwrap();
    let pinned_v2 = world.session(policy).await;
    let v1 = world.get(pinned_v1.session.id).await.unwrap();
    assert_eq!(v1.policy.version, 1);
    assert_eq!(v1.checks.len(), 1);
    assert_eq!(pinned_v2.session.policy.version, 2);
    assert_eq!(pinned_v2.session.checks.len(), 2);
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn sessions_are_listed_with_cursors_and_the_external_ref_filter(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let mut ids = Vec::new();
    for external_ref in ["subject-a", "subject-b", "subject-a"] {
        let created = world
            .create_session(CreateSession {
                policy_id: Some(policy.to_string()),
                external_ref: Some(external_ref.into()),
                ..CreateSession::default()
            })
            .await
            .unwrap();
        ids.push(created.session.id);
    }
    ids.reverse();
    let sessions = &world.core.sessions;
    let page = sessions
        .list(
            &world.principal,
            ListSessions {
                page: PageParams {
                    limit: Some(2),
                    cursor: None,
                },
                external_ref: None,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        page.items.iter().map(|s| s.id).collect::<Vec<_>>(),
        ids[..2]
    );
    assert!(page.has_more);
    let rest = sessions
        .list(
            &world.principal,
            ListSessions {
                page: PageParams {
                    limit: Some(2),
                    cursor: page.next_cursor,
                },
                external_ref: None,
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        rest.items.iter().map(|s| s.id).collect::<Vec<_>>(),
        ids[2..]
    );
    assert!(!rest.has_more);

    let subject_a = sessions
        .list(
            &world.principal,
            ListSessions {
                page: PageParams::first(),
                external_ref: Some(ExternalRef::parse("subject-a").unwrap()),
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        subject_a.items.iter().map(|s| s.id).collect::<Vec<_>>(),
        [ids[0], ids[2]]
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn cancel_is_idempotent_and_only_allowed_while_active(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let sessions = &world.core.sessions;

    // created -> canceled, then again: the same view.
    let created = world.session(policy).await;
    let id = created.session.id;
    let canceled = sessions.cancel(&world.principal, id, &ctx()).await.unwrap();
    assert_eq!(canceled.status, SessionStatus::Canceled);
    assert!(canceled.canceled_at.is_some());
    let again = sessions.cancel(&world.principal, id, &ctx()).await.unwrap();
    assert_eq!(again, canceled);
    assert_eq!(
        world
            .audit(id)
            .await
            .iter()
            .map(|(a, actor, m)| (a.as_str(), actor.as_str(), m.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                "session.created",
                "api_key",
                json!({"policy_id": policy.to_string(), "policy_version": 1})
            ),
            (
                "session.canceled",
                "api_key",
                json!({"from_status": "created"})
            ),
        ]
    );
    let outbox = world.outbox(id).await;
    assert_eq!(outbox.len(), 1, "one event despite two cancels");
    assert_eq!(outbox[0].0, "verification_session.canceled");
    assert_eq!(
        outbox[0].1,
        json!({"session_id": id.to_string(), "project_id": world.project.project_id.to_string(), "status": "canceled"})
    );

    // in_progress -> canceled.
    let started = world.session(policy).await;
    let client = world.client(&started).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    let canceled = sessions
        .cancel(&world.principal, started.session.id, &ctx())
        .await
        .unwrap();
    assert_eq!(canceled.status, SessionStatus::Canceled);
    assert_eq!(
        world.audit(started.session.id).await.last().unwrap().2,
        json!({"from_status": "in_progress"})
    );

    // completed -> 409.
    let completed = world.session(policy).await;
    let client = world.client(&completed).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    assert_eq!(
        sessions
            .cancel(&world.principal, completed.session.id, &ctx())
            .await,
        Err(CoreError::InvalidState {
            current: SessionStatus::Completed
        })
    );

    // Unknown.
    assert_eq!(
        sessions
            .cancel(&world.principal, SessionId::new(), &ctx())
            .await,
        Err(CoreError::NotFound)
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn redaction_cancels_hides_and_cannot_be_repeated(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let sessions = &world.core.sessions;
    let created = world.session(policy).await;
    let id = created.session.id;
    let token = created.client.token().expose_secret().to_owned();
    world.client(&created).await;

    sessions.redact(&world.principal, id, &ctx()).await.unwrap();
    assert_eq!(world.get(id).await, Err(CoreError::NotFound));
    assert_eq!(
        sessions.cancel(&world.principal, id, &ctx()).await,
        Err(CoreError::NotFound)
    );
    assert_eq!(
        sessions.redact(&world.principal, id, &ctx()).await,
        Err(CoreError::NotFound),
        "a repeated redaction is not found"
    );
    assert_eq!(
        world
            .core
            .auth
            .authenticate_client_token(&token, &ctx())
            .await,
        Err(CoreError::Unauthenticated),
        "the client token stops authenticating"
    );
    let listed = sessions
        .list(&world.principal, ListSessions::default(), &ctx())
        .await
        .unwrap();
    assert!(listed.items.is_empty());

    assert_eq!(world.stored_status(id).await, "canceled");
    assert_eq!(
        world.audit_actions(id).await,
        [
            "session.created",
            "session.canceled",
            "session.redaction_requested"
        ]
    );
    assert_eq!(
        world.outbox_types(id).await,
        ["verification_session.canceled"]
    );

    // A completed session is only hidden.
    let completed = world.session(policy).await;
    let client = world.client(&completed).await;
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    sessions
        .redact(&world.principal, completed.session.id, &ctx())
        .await
        .unwrap();
    assert_eq!(world.stored_status(completed.session.id).await, "completed");
    assert_eq!(
        world
            .audit_actions(completed.session.id)
            .await
            .last()
            .map(String::as_str),
        Some("session.redaction_requested")
    );
    assert_eq!(
        world.get(completed.session.id).await,
        Err(CoreError::NotFound)
    );

    assert_eq!(
        sessions
            .redact(&world.principal, SessionId::new(), &ctx())
            .await,
        Err(CoreError::NotFound)
    );
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn other_projects_and_tenants_cannot_see_sessions(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let policy = world.policy(liveness_spec()).await;
    let created = world.session(policy).await;
    let id = created.session.id;
    for same_tenant in [false, true] {
        let stranger = world.stranger(same_tenant).await;
        let sessions = &world.core.sessions;
        assert_eq!(
            sessions.get(&stranger, id, &ctx()).await,
            Err(CoreError::NotFound)
        );
        assert_eq!(
            sessions.cancel(&stranger, id, &ctx()).await,
            Err(CoreError::NotFound)
        );
        assert_eq!(
            sessions.redact(&stranger, id, &ctx()).await,
            Err(CoreError::NotFound)
        );
        assert!(
            sessions
                .list(&stranger, ListSessions::default(), &ctx())
                .await
                .unwrap()
                .items
                .is_empty()
        );
        // A session cannot be created from another project's policy.
        let error = sessions
            .create(
                &stranger,
                CreateSession {
                    policy_id: Some(policy.to_string()),
                    ..CreateSession::default()
                },
                &ctx(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            fields(error),
            vec![("policy_id".to_owned(), FieldErrorCode::InvalidValue)]
        );
    }
    let mine = world.get(id).await.unwrap();
    assert_eq!(mine.status, SessionStatus::Created, "untouched");
    world.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn the_business_api_rejects_client_principals(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let world = World::new(&connect_opts).await;
    let created = world.session(world.policy(liveness_spec()).await).await;
    let client = world.client(&created).await;
    let sessions = &world.core.sessions;
    assert_eq!(
        sessions.get(&client, created.session.id, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );
    assert_eq!(
        sessions.redact(&client, created.session.id, &ctx()).await,
        Err(CoreError::Unauthenticated)
    );
    assert_eq!(
        world.core.engines.list(&client, (), &ctx()).await,
        Err(CoreError::Unauthenticated)
    );
    world.close().await;
}
