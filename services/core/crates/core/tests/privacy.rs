//! Privacy (docs/architecture.md §10): personal data supplied by the business (`external_ref`,
//! `return_url`, `metadata`) and credentials never reach audit events, outbox payloads or
//! logs, and Core log events carry only Truvia ids, enum values, codes and durations.
//!
//! Log capture lives in its own test binary with a single test: tracing caches callsite
//! interest per process (see the Rust implementation notes, §14).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_core::{CreateSession, ListSessions, PageParams};
use truvia_domain::decision::DecisionOutcome;
use truvia_domain::engine::EngineKind;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::ExternalRef;
use truvia_engines::VerificationEngine;
use truvia_store::testing;

use common::{Options, World, ctx, mock};

const EXTERNAL_REF: &str = "subject-PII-7781";
const RETURN_URL: &str = "http://localhost:3000/return/PII-RETURN-5531?next=PII-QUERY-0912";
const METADATA_VALUE: &str = "PII-META-9921";
const METADATA_KEY: &str = "pii_meta_key_4410";

/// Field names a `truvia_core` log event may carry, besides the JSON envelope.
const ALLOWED_FIELDS: &[&str] = &[
    "message",
    "request_id",
    "tenant_id",
    "project_id",
    "api_key_id",
    "session_id",
    "policy_id",
    "policy_version",
    "version",
    "decision_id",
    "check_id",
    "outcome",
    "status",
    "from_status",
    "environment",
    "canceled",
    "dispatched",
    "checks",
    "duration_ms",
    "reason",
    "error",
    "panicked",
    "limit",
    "retry_after_ms",
    "sessions",
    "batches",
    "fail_open_total",
];

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn assert_clean(what: &str, text: &str, secrets: &[String]) {
    for secret in secrets {
        assert!(
            !text.contains(secret.as_str()),
            "{what} contains a secret or personal value ({secret}):\n{text}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
async fn personal_data_and_credentials_never_leave_the_session_row(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let engines: Vec<Arc<dyn VerificationEngine>> =
        vec![mock(EngineKind::FaceLiveness), mock(EngineKind::BotDevice)];
    let world = World::with(&connect_opts, Environment::Test, Options::engines(engines)).await;
    let policy = world
        .policy(json!({"checks": [
            {"engine": "face_liveness"},
            {"engine": "bot_device", "required": false}
        ]}))
        .await;
    let input = CreateSession {
        policy_id: Some(policy.to_string()),
        external_ref: Some(EXTERNAL_REF.into()),
        return_url: Some(RETURN_URL.into()),
        metadata: Some(json!({METADATA_KEY: METADATA_VALUE, "seats": 3})),
    };
    let sessions = &world.core.sessions;

    // The full flow on one session.
    let created = world.create_session(input.clone()).await.unwrap();
    let id = created.session.id;
    let token = created.client.token().expose_secret().to_owned();
    let url = created.client.expose_url().to_owned();
    let client = world.client(&created).await;
    world.core.client.get(&client, (), &ctx()).await.unwrap();
    world.core.client.start(&client, (), &ctx()).await.unwrap();
    world
        .core
        .client
        .complete(&client, (), &ctx())
        .await
        .unwrap();
    let view = sessions.get(&world.principal, id, &ctx()).await.unwrap();
    assert_eq!(view.decision.unwrap().outcome, DecisionOutcome::Verified);
    let listed = sessions
        .list(
            &world.principal,
            ListSessions {
                page: PageParams::first(),
                external_ref: Some(ExternalRef::parse(EXTERNAL_REF).unwrap()),
            },
            &ctx(),
        )
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    // The business reads its own data back.
    assert_eq!(
        listed.items[0].external_ref.as_ref().unwrap().as_str(),
        EXTERNAL_REF
    );

    // Cancel, expiry and redaction of further sessions with the same personal data.
    let canceled = world.create_session(input.clone()).await.unwrap();
    sessions
        .cancel(&world.principal, canceled.session.id, &ctx())
        .await
        .unwrap();
    let expired = world.create_session(input.clone()).await.unwrap();
    testing::backdate_expires_at(&world.db.admin, expired.session.id, Duration::from_secs(1))
        .await
        .unwrap();
    sessions
        .list(&world.principal, ListSessions::default(), &ctx())
        .await
        .unwrap();
    let redacted = world.create_session(input.clone()).await.unwrap();
    let redacted_token = redacted.client.token().expose_secret().to_owned();
    sessions
        .redact(&world.principal, redacted.session.id, &ctx())
        .await
        .unwrap();
    // Failed authentications (a redacted token, a mangled key) are logged without the
    // credential.
    let api_key = world.key.key.expose_secret().to_owned();
    let mangled_key = format!("{api_key}x");
    assert!(
        world
            .core
            .auth
            .authenticate_client_token(&redacted_token, &ctx())
            .await
            .is_err()
    );
    assert!(
        world
            .core
            .auth
            .authenticate_api_key(&mangled_key, &ctx())
            .await
            .is_err()
    );
    // Rejected input is never echoed into logs either.
    let rejected = sessions
        .create(
            &world.principal,
            CreateSession {
                external_ref: Some(format!("{EXTERNAL_REF}@mail")),
                ..input.clone()
            },
            &ctx(),
        )
        .await;
    assert!(rejected.is_err());

    let mut secrets = vec![
        EXTERNAL_REF.to_owned(),
        "PII-RETURN-5531".to_owned(),
        "PII-QUERY-0912".to_owned(),
        METADATA_VALUE.to_owned(),
        METADATA_KEY.to_owned(),
        api_key.clone(),
        // The secret part of the key, in case only a suffix leaked.
        api_key["tvsk_test_".len()..].to_owned(),
        token.clone(),
        token["tvcs_".len()..].to_owned(),
        url.clone(),
        redacted_token.clone(),
    ];
    secrets.dedup();

    // Audit metadata and outbox payloads of the whole tenant.
    let audit: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_events WHERE tenant_id = $1 ORDER BY occurred_at, id",
    )
    .bind(world.project.tenant_id.as_uuid())
    .fetch_all(&world.db.admin)
    .await
    .unwrap();
    let actions: BTreeSet<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    for expected in [
        "policy.created",
        "policy.version_created",
        "session.created",
        "session.started",
        "session.submitted",
        "session.completed",
        "session.canceled",
        "session.expired",
        "session.redaction_requested",
    ] {
        assert!(
            actions.contains(expected),
            "missing {expected}: {actions:?}"
        );
    }
    assert_clean(
        "audit metadata",
        &serde_json::to_string(&audit).unwrap(),
        &secrets,
    );
    let outbox: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM outbox_events WHERE tenant_id = $1 ORDER BY occurred_at, id",
    )
    .bind(world.project.tenant_id.as_uuid())
    .fetch_all(&world.db.admin)
    .await
    .unwrap();
    assert_eq!(
        outbox.len(),
        4,
        "completed, canceled, expired and the redaction's cancel"
    );
    assert_clean(
        "outbox payloads",
        &serde_json::to_string(&outbox).unwrap(),
        &secrets,
    );
    // Decisions hold no personal data either.
    let decisions: Vec<Value> =
        sqlx::query_scalar("SELECT to_jsonb(d) FROM decisions AS d WHERE tenant_id = $1")
            .bind(world.project.tenant_id.as_uuid())
            .fetch_all(&world.db.admin)
            .await
            .unwrap();
    assert_eq!(decisions.len(), 1);
    assert_clean(
        "decisions",
        &serde_json::to_string(&decisions).unwrap(),
        &secrets,
    );

    // Logs: nothing personal or secret anywhere, and Core events use only allowed fields.
    let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert_clean("the logs", &output, &secrets);
    let events: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|event: &Value| {
            event["target"]
                .as_str()
                .is_some_and(|target| target.starts_with("truvia_core"))
        })
        .collect();
    let messages: BTreeSet<&str> = events
        .iter()
        .filter_map(|event| event["message"].as_str())
        .collect();
    for expected in [
        "session created",
        "session started",
        "session submitted",
        "session completed",
        "session canceled",
        "session expired",
        "session redaction requested",
        "authentication failed",
    ] {
        assert!(
            messages.contains(expected),
            "missing {expected:?}: {messages:?}"
        );
    }
    let envelope = ["timestamp", "level", "target", "filename", "line_number"];
    for event in &events {
        for key in event.as_object().unwrap().keys() {
            assert!(
                envelope.contains(&key.as_str()) || ALLOWED_FIELDS.contains(&key.as_str()),
                "unexpected log field {key:?} in {event}"
            );
        }
    }
    world.close().await;
}
