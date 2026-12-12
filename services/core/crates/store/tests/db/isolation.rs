//! Mandatory isolation tests (docs/architecture.md §14): tenant vs tenant, project vs
//! project, composite foreign keys, generic-plan caching and the RLS self-check.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::audit::{
    ApiKeyCreatedMetadata, AuditActor, AuditMetadata, AuditTarget, NoMetadata,
    PolicyCreatedMetadata,
};
use truvia_domain::events::{EventPayload, EventType};
use truvia_domain::ids::{CheckId, DecisionId, PolicyId, ProjectId, SessionId, TenantId};
use truvia_domain::session::SessionStatus;
use truvia_domain::tenancy::Environment;
use truvia_domain::validation::Metadata;
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::checks;
use truvia_store::decisions::{self, NewDecision};
use truvia_store::outbox::{self, NewOutboxEvent};
use truvia_store::sessions::{self, NewSession, SessionListQuery, TransitionResult};
use truvia_store::testing::{self, ProjectFixture};
use truvia_store::{PageRequest, Scope, Store, StoreError, api_keys, policies, projects, tenants};
use uuid::Uuid;

use crate::common::{self, SessionWorld};

/// One project's fixtures: a policy, a completed session (with one check and a decision),
/// an API key, project-level audit events for the policy and the key, and a tenant-level
/// `project.created` audit event.
struct Side {
    world: SessionWorld,
    key_id: truvia_domain::ids::ApiKeyId,
    decision_id: DecisionId,
}

impl Side {
    fn project(&self) -> ProjectFixture {
        self.world.project
    }
    fn scope(&self) -> Scope {
        self.world.scope()
    }
    fn session_id(&self) -> SessionId {
        self.world.id()
    }
    fn check_id(&self) -> CheckId {
        self.world.session.aggregate.checks[0].id
    }
    fn policy_id(&self) -> PolicyId {
        self.world.policy_id
    }
    fn tenant_uuid(&self) -> Uuid {
        self.project().tenant_id.as_uuid()
    }
    fn project_uuid(&self) -> Uuid {
        self.project().project_id.as_uuid()
    }
}

async fn side(store: &Store, project: ProjectFixture) -> Side {
    let hasher = testing::test_hasher().unwrap();
    let key = testing::create_api_key(store, &project, &hasher)
        .await
        .unwrap();
    let world = common::session_world_in(store, project).await;
    let finalized = common::complete(store, world.scope(), &world.session.aggregate).await;

    let mut tx = store.begin(project.scope()).await.unwrap();
    for (target, metadata) in [
        (
            AuditTarget::Policy(world.policy_id),
            AuditMetadata::PolicyCreated(PolicyCreatedMetadata {
                policy_id: world.policy_id,
            }),
        ),
        (
            AuditTarget::ApiKey(key.id()),
            AuditMetadata::ApiKeyCreated(ApiKeyCreatedMetadata {
                api_key_id: key.id(),
            }),
        ),
    ] {
        audit_event(&mut tx, target, metadata).await;
    }
    tx.commit().await.unwrap();
    let mut tx = store.begin(project.tenant_scope()).await.unwrap();
    audit_event(
        &mut tx,
        AuditTarget::Project(project.project_id),
        AuditMetadata::ProjectCreated(NoMetadata {}),
    )
    .await;
    tx.commit().await.unwrap();

    Side {
        world,
        key_id: key.id(),
        decision_id: finalized.decision.id,
    }
}

async fn audit_event(
    tx: &mut truvia_store::TenantTx<'_>,
    target: AuditTarget,
    metadata: AuditMetadata,
) {
    audit::insert(
        tx,
        &NewAuditEvent {
            actor: AuditActor::Admin,
            target,
            request_id: None,
            metadata,
        },
    )
    .await
    .unwrap();
}

/// Runs `sql` with `binds` as `truvia_app` in `scope`, without any repository filter, and
/// asserts row-level security rejects it (42501). The statements name real parent rows, so
/// no constraint but the policies' WITH CHECK can reject them.
async fn assert_rls_rejects(db: &testing::TestDb, scope: Scope, sql: &'static str, binds: &[Uuid]) {
    let mut raw = common::raw_scoped(&db.app, scope).await;
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    let error = query.execute(&mut *raw).await.unwrap_err();
    assert_eq!(common::sqlstate(&error), "42501", "{sql}");
    raw.rollback().await.unwrap();
}

/// Inserts naming `other`'s tenant and project, each with valid parents of `other`: `$1`
/// tenant, `$2` project, `$3` policy, `$4` session, `$5` decision.
const CROSS_SCOPE_INSERTS: &[&str] = &[
    "INSERT INTO api_keys (id, tenant_id, project_id, name, key_hash, display_prefix)
     VALUES (gen_random_uuid(), $1, $2, 'x', decode(repeat('ef', 32), 'hex'),
             'tvsk_live_abcd')",
    "INSERT INTO policies (id, tenant_id, project_id, name, current_version)
     VALUES (gen_random_uuid(), $1, $2, 'x', 1)",
    "INSERT INTO policy_versions (tenant_id, project_id, policy_id, version, spec)
     VALUES ($1, $2, $3, 2, '{}')",
    "INSERT INTO verification_sessions (
         id, tenant_id, project_id, policy_id, policy_version, status,
         client_token_hash, expires_at, purge_after)
     VALUES (gen_random_uuid(), $1, $2, $3, 1, 'created',
             decode(repeat('cd', 32), 'hex'), now(), now())",
    "INSERT INTO session_checks (id, tenant_id, project_id, session_id, key, engine,
                                 position)
     VALUES (gen_random_uuid(), $1, $2, $4, 'document', 'document', 1)",
    "INSERT INTO decisions (
         id, tenant_id, project_id, session_id, policy_id, policy_version, outcome,
         assurance, reasons, evaluated_checks, evaluator_version, decided_by,
         supersedes_decision_id)
     VALUES (gen_random_uuid(), $1, $2, $4, $3, 1, 'verified', 'low', '[]', '[]', '1',
             'system', $5)",
    "INSERT INTO outbox_events (id, tenant_id, project_id, session_id, event_type, payload)
     VALUES (gen_random_uuid(), $1, $2, $4, 'verification_session.canceled', '{}')",
    "INSERT INTO audit_events (id, tenant_id, project_id, actor_type, action, target_type,
                               target_id)
     VALUES (gen_random_uuid(), $1, $2, 'system', 'policy.created', 'policy', $3)",
];

/// From `me`'s scope, every read, update and insert that names `other`'s ids behaves as if
/// those rows did not exist, and `other`'s rows are untouched.
async fn assert_isolated(db: &testing::TestDb, me: &Side, other: &Side) {
    let store = &db.store;
    let hasher = testing::test_hasher().unwrap();
    let spec = testing::liveness_spec().unwrap();
    let mut tx = store.begin(me.scope()).await.unwrap();

    // Reads.
    assert_eq!(
        policies::get(&mut tx, other.policy_id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        policies::get_version(&mut tx, other.policy_id(), 1).await,
        Err(StoreError::NotFound)
    );
    let listed = policies::list(&mut tx, PageRequest::first(100))
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert!(
        listed
            .items
            .iter()
            .all(|policy| policy.project_id == me.project().project_id)
    );
    assert_eq!(
        sessions::get(&mut tx, other.session_id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        sessions::get_session(&mut tx, other.session_id()).await,
        Err(StoreError::NotFound)
    );
    let listed = sessions::list(&mut tx, &SessionListQuery::default())
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].session.id, me.session_id());
    assert!(
        checks::list_for_session(&mut tx, other.session_id())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        decisions::get_current(&mut tx, other.session_id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        api_keys::get(&mut tx, other.key_id).await,
        Err(StoreError::NotFound)
    );

    // Updates.
    assert_eq!(
        sessions::start(&mut tx, other.session_id()).await.unwrap(),
        TransitionResult::NotFound
    );
    assert_eq!(
        sessions::cancel(&mut tx, other.session_id()).await.unwrap(),
        TransitionResult::NotFound
    );
    assert_eq!(
        sessions::expire(&mut tx, other.session_id()).await.unwrap(),
        TransitionResult::NotFound
    );
    assert_eq!(
        sessions::redact(&mut tx, other.session_id()).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        policies::publish_version(&mut tx, other.policy_id(), &spec).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        api_keys::revoke(&mut tx, other.key_id).await,
        Err(StoreError::NotFound)
    );
    assert!(
        !api_keys::touch_last_used(&mut tx, other.key_id)
            .await
            .unwrap()
    );
    assert_eq!(
        checks::record_result(
            &mut tx,
            other.session_id(),
            other.check_id(),
            &common::pass_result(0.1)
        )
        .await,
        Err(StoreError::NotFound)
    );
    // My session id with the other side's check id.
    assert_eq!(
        checks::record_result(
            &mut tx,
            me.session_id(),
            other.check_id(),
            &common::pass_result(0.1)
        )
        .await,
        Err(StoreError::NotFound)
    );

    // Inserts that reference the other side's rows.
    let token_hash =
        hasher.hash_client_token(&truvia_domain::credentials::ClientToken::generate().unwrap());
    assert_eq!(
        sessions::insert(
            &mut tx,
            &NewSession {
                policy_id: other.policy_id(),
                external_ref: None,
                return_url: None,
                metadata: Metadata::default(),
                client_token_hash: token_hash,
            },
        )
        .await,
        Err(StoreError::NotFound)
    );
    let draft = me.world.session.aggregate.clone();
    assert_eq!(
        decisions::insert(
            &mut tx,
            &NewDecision {
                session_id: other.session_id(),
                draft: truvia_domain::decision::evaluate(&draft.policy, &draft.evaluations()),
                evaluated_checks: Vec::new(),
                decided_by: truvia_domain::decision::DecidedBy::System,
                supersedes: None,
            },
        )
        .await,
        Err(StoreError::NotFound)
    );
    // The composite foreign key rejects an outbox row for the other side's session.
    assert_eq!(
        outbox::insert(
            &mut tx,
            &NewOutboxEvent {
                event_type: EventType::SessionCanceled,
                payload: EventPayload {
                    session_id: other.session_id(),
                    project_id: me.project().project_id,
                    status: SessionStatus::Canceled,
                },
            },
        )
        .await,
        Err(StoreError::NotFound)
    );
    tx.rollback().await.unwrap();

    // Raw statements without any filter see and touch only my rows.
    let mut raw = common::raw_scoped(&db.app, me.scope()).await;
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM verification_sessions")
        .fetch_all(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, vec![me.session_id().as_uuid()]);
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM session_checks")
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM api_keys")
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    let updated = sqlx::query("UPDATE verification_sessions SET updated_at = now() WHERE id = $1")
        .bind(other.session_id().as_uuid())
        .execute(&mut *raw)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 0);
    for sql in [
        "SELECT count(*) FROM policies",
        "SELECT count(*) FROM policy_versions",
        "SELECT count(*) FROM decisions",
    ] {
        let visible: i64 = sqlx::query_scalar(sql).fetch_one(&mut *raw).await.unwrap();
        assert_eq!(visible, 1, "{sql}");
    }
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM decisions")
        .fetch_all(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, vec![me.decision_id.as_uuid()]);
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT policy_id FROM policy_versions")
        .fetch_all(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, vec![me.policy_id().as_uuid()]);
    // Audit events: only my project's, never another project's or a tenant-level one.
    let visible: Vec<Option<Uuid>> =
        sqlx::query_scalar("SELECT DISTINCT project_id FROM audit_events")
            .fetch_all(&mut *raw)
            .await
            .unwrap();
    assert_eq!(visible, vec![Some(me.project_uuid())]);
    raw.rollback().await.unwrap();

    // Inserts that name the other side's tenant and project violate the WITH CHECK.
    let binds = [
        other.tenant_uuid(),
        other.project_uuid(),
        other.policy_id().as_uuid(),
        other.session_id().as_uuid(),
        other.decision_id.as_uuid(),
    ];
    for sql in CROSS_SCOPE_INSERTS {
        let used = (1..=binds.len())
            .filter(|n| sql.contains(&format!("${n}")))
            .max()
            .unwrap_or(0);
        assert_rls_rejects(db, me.scope(), sql, &binds[..used]).await;
    }

    // The other side's rows are untouched.
    let status: String =
        sqlx::query_scalar("SELECT status FROM verification_sessions WHERE id = $1")
            .bind(other.session_id().as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!(status, "completed");
    let version: i32 = sqlx::query_scalar("SELECT current_version FROM policies WHERE id = $1")
        .bind(other.policy_id().as_uuid())
        .fetch_one(&db.admin)
        .await
        .unwrap();
    assert_eq!(version, 1);
    let revoked: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT revoked_at FROM api_keys WHERE id = $1")
            .bind(other.key_id.as_uuid())
            .fetch_one(&db.admin)
            .await
            .unwrap();
    assert_eq!(revoked, None);
}

#[sqlx::test(migrations = "../../migrations")]
async fn tenants_are_isolated(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let db = common::setup(&connect_opts).await;
    let a = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let b = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let a = side(&db.store, a).await;
    let b = side(&db.store, b).await;

    assert_isolated(&db, &a, &b).await;
    assert_isolated(&db, &b, &a).await;

    // Tenant-level tables: another tenant and its projects are invisible.
    let mut tx = db.store.begin(a.project().tenant_scope()).await.unwrap();
    assert_eq!(
        tenants::get(&mut tx, b.project().tenant_id).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        projects::get(&mut tx, b.project().project_id).await,
        Err(StoreError::NotFound)
    );
    assert!(tenants::get(&mut tx, a.project().tenant_id).await.is_ok());
    tx.rollback().await.unwrap();

    // Raw statements in tenant A's scope see only tenant A's tenant, projects and
    // tenant-level audit events.
    let mut raw = common::raw_scoped(&db.app, a.project().tenant_scope()).await;
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenants")
        .fetch_all(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, vec![a.tenant_uuid()]);
    let visible: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT tenant_id FROM projects")
        .fetch_all(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, vec![a.tenant_uuid()]);
    let visible: Vec<(Uuid, Option<Uuid>)> =
        sqlx::query_as("SELECT DISTINCT tenant_id, project_id FROM audit_events")
            .fetch_all(&mut *raw)
            .await
            .unwrap();
    assert_eq!(visible, vec![(a.tenant_uuid(), None)]);
    raw.rollback().await.unwrap();
    // A tenant-level audit event for the other tenant violates the WITH CHECK.
    assert_rls_rejects(
        &db,
        a.project().tenant_scope(),
        "INSERT INTO audit_events (id, tenant_id, actor_type, action, target_type, target_id)
         VALUES (gen_random_uuid(), $1, 'admin', 'project.created', 'project', $2)",
        &[b.tenant_uuid(), b.project_uuid()],
    )
    .await;

    // Creating a project for another tenant violates the tenant policy's WITH CHECK, and
    // creating another tenant from a tenant scope is impossible.
    let mut raw = common::raw_scoped(&db.app, a.project().tenant_scope()).await;
    let error = sqlx::query(
        "INSERT INTO projects (id, tenant_id, name, environment) VALUES ($1, $2, 'x', 'live')",
    )
    .bind(ProjectId::new().as_uuid())
    .bind(b.project().tenant_id.as_uuid())
    .execute(&mut *raw)
    .await
    .unwrap_err();
    assert_eq!(common::sqlstate(&error), "42501");
    raw.rollback().await.unwrap();
    let mut raw = common::raw_scoped(&db.app, a.project().tenant_scope()).await;
    let error = sqlx::query("INSERT INTO tenants (id, name) VALUES ($1, 'x')")
        .bind(TenantId::new().as_uuid())
        .execute(&mut *raw)
        .await
        .unwrap_err();
    assert_eq!(common::sqlstate(&error), "42501");
    raw.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn projects_of_one_tenant_are_isolated(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let live = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let test = testing::create_project(&db.store, live.tenant_id, Environment::Test)
        .await
        .unwrap();
    let live = side(&db.store, live).await;
    let test = side(&db.store, test).await;

    assert_isolated(&db, &test, &live).await;
    assert_isolated(&db, &live, &test).await;

    // Tenant-level tables are shared by the tenant's projects by design (§6.1).
    let mut tx = db.store.begin(test.scope()).await.unwrap();
    let project = projects::get(&mut tx, live.project().project_id)
        .await
        .unwrap();
    assert_eq!(project.environment, Environment::Live);
    tx.rollback().await.unwrap();

    // Audit events are project-scoped too (§6.1): the test project cannot read the live
    // project's history, not even its tenant-level events, through the store or raw SQL.
    let mut tx = db.store.begin(test.scope()).await.unwrap();
    for target in [
        AuditTarget::Policy(live.policy_id()),
        AuditTarget::ApiKey(live.key_id),
        AuditTarget::Project(live.project().project_id),
    ] {
        assert_eq!(
            audit::list_for_target(&mut tx, target).await,
            Ok(Vec::new()),
            "{target:?}"
        );
    }
    let own = audit::list_for_target(&mut tx, AuditTarget::Policy(test.policy_id()))
        .await
        .unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].project_id, Some(test.project().project_id));
    tx.rollback().await.unwrap();
    let mut raw = common::raw_scoped(&db.app, test.scope()).await;
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE target_id = $1")
        .bind(live.policy_id().as_uuid())
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, 0);
    raw.rollback().await.unwrap();
    // A project scope cannot write a tenant-level audit event.
    assert_rls_rejects(
        &db,
        test.scope(),
        "INSERT INTO audit_events (id, tenant_id, actor_type, action, target_type, target_id)
         VALUES (gen_random_uuid(), $1, 'admin', 'project.created', 'project', $2)",
        &[test.tenant_uuid(), test.project_uuid()],
    )
    .await;
    // The tenant scope sees the tenant-level events only.
    let mut tx = db.store.begin(live.project().tenant_scope()).await.unwrap();
    assert_eq!(
        audit::list_for_target(&mut tx, AuditTarget::Policy(live.policy_id())).await,
        Ok(Vec::new())
    );
    let created = audit::list_for_target(&mut tx, AuditTarget::Project(live.project().project_id))
        .await
        .unwrap();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].project_id, None);
    tx.rollback().await.unwrap();

    // A tenant-level scope sees no project-owned rows at all.
    let mut tx = db.store.begin(live.project().tenant_scope()).await.unwrap();
    let mut raw = common::raw_scoped(&db.app, live.project().tenant_scope()).await;
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM verification_sessions")
        .fetch_one(&mut *raw)
        .await
        .unwrap();
    assert_eq!(visible, 0);
    raw.rollback().await.unwrap();
    assert!(matches!(
        sessions::get(&mut tx, live.session_id()).await,
        Err(StoreError::Internal(_))
    ));
    tx.rollback().await.unwrap();

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn composite_foreign_keys_reject_cross_tenant_parents(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let a = common::session_world(&db.store, Environment::Live).await;
    let b = common::session_world(&db.store, Environment::Live).await;
    let (a_tenant, a_project) = (
        a.project.tenant_id.as_uuid(),
        a.project.project_id.as_uuid(),
    );

    // The superuser bypasses RLS, so only the composite foreign keys stand in the way.
    // An API key of tenant A in tenant B's project:
    let error = sqlx::query(
        "INSERT INTO api_keys (id, tenant_id, project_id, name, key_hash, display_prefix)
         VALUES (gen_random_uuid(), $1, $2, 'x', decode(repeat('ab', 32), 'hex'),
                 'tvsk_live_abcd')",
    )
    .bind(a_tenant)
    .bind(b.project.project_id.as_uuid())
    .execute(&db.admin)
    .await
    .unwrap_err();
    assert_eq!(common::sqlstate(&error), "23503");

    // Rows of tenant A's project that name tenant B's policy or session:
    let cases: [(&'static str, Uuid); 4] = [
        (
            "INSERT INTO verification_sessions (
                 id, tenant_id, project_id, policy_id, policy_version, status,
                 client_token_hash, expires_at, purge_after)
             VALUES (gen_random_uuid(), $1, $2, $3, 1, 'created',
                     decode(repeat('cd', 32), 'hex'), now(), now())",
            b.policy_id.as_uuid(),
        ),
        (
            "INSERT INTO session_checks (id, tenant_id, project_id, session_id, key, engine,
                                         position)
             VALUES (gen_random_uuid(), $1, $2, $3, 'document', 'document', 1)",
            b.id().as_uuid(),
        ),
        (
            "INSERT INTO decisions (
                 id, tenant_id, project_id, session_id, policy_id, policy_version, outcome,
                 assurance, reasons, evaluated_checks, evaluator_version, decided_by)
             SELECT gen_random_uuid(), $1, $2, s.id, $3, 1, 'verified', 'low', '[]', '[]',
                    '1', 'system'
               FROM verification_sessions AS s WHERE s.tenant_id = $1 AND s.project_id = $2",
            b.policy_id.as_uuid(),
        ),
        (
            "INSERT INTO outbox_events (id, tenant_id, project_id, session_id, event_type,
                                        payload)
             VALUES (gen_random_uuid(), $1, $2, $3, 'verification_session.canceled', '{}')",
            b.id().as_uuid(),
        ),
    ];
    for (sql, foreign) in cases {
        let error = sqlx::query(sql)
            .bind(a_tenant)
            .bind(a_project)
            .bind(foreign)
            .execute(&db.admin)
            .await
            .unwrap_err();
        assert_eq!(common::sqlstate(&error), "23503", "{sql}");
    }

    // Through the store, a foreign reference is NotFound.
    let mut tx = db.store.begin(a.scope()).await.unwrap();
    let error = outbox::insert(
        &mut tx,
        &NewOutboxEvent {
            event_type: EventType::SessionCanceled,
            payload: EventPayload {
                session_id: b.id(),
                project_id: a.project.project_id,
                status: SessionStatus::Canceled,
            },
        },
    )
    .await;
    assert_eq!(error, Err(StoreError::NotFound));
    tx.rollback().await.unwrap();

    db.close().await;
}

/// Runs `policies::list` and `sessions::list` as `scope` on the single-connection store and
/// returns the backend pid.
async fn list_as(store: &Store, scope: Scope, policies_expected: usize) -> i32 {
    let mut tx = store.begin(scope).await.unwrap();
    let pid = testing::backend_pid(&mut tx).await.unwrap();
    let page = policies::list(&mut tx, PageRequest::first(100))
        .await
        .unwrap();
    assert_eq!(page.items.len(), policies_expected);
    assert!(
        page.items
            .iter()
            .all(|policy| policy.tenant_id == scope.tenant_id)
    );
    let sessions = sessions::list(&mut tx, &SessionListQuery::default())
        .await
        .unwrap();
    assert_eq!(sessions.items.len(), policies_expected);
    assert!(
        sessions
            .items
            .iter()
            .all(|aggregate| aggregate.session.tenant_id == scope.tenant_id)
    );
    tx.commit().await.unwrap();
    pid
}

#[sqlx::test(migrations = "../../migrations")]
async fn prepared_statements_never_cache_a_tenant(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let a = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    let b = testing::create_tenant_project(&db.store, Environment::Live)
        .await
        .unwrap();
    for _ in 0..2 {
        common::session_world_in(&db.store, a).await;
    }
    for _ in 0..3 {
        common::session_world_in(&db.store, b).await;
    }

    // Default plan caching (custom plans first, then possibly a generic plan), and generic
    // plans forced from the first execution.
    for force_generic in [false, true] {
        let mut options = testing::app_pool_options().max_connections(1);
        if force_generic {
            options = options.after_connect(|conn, _metadata| {
                Box::pin(async move {
                    sqlx::query("SET ROLE truvia_app")
                        .execute(&mut *conn)
                        .await?;
                    sqlx::query("SET plan_cache_mode = force_generic_plan")
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            });
        }
        let pool = options.connect_with(connect_opts.clone()).await.unwrap();
        let store = Store::new(pool.clone());
        let mut pids = Vec::new();
        for _ in 0..8 {
            pids.push(list_as(&store, a.scope(), 2).await);
        }
        for _ in 0..8 {
            pids.push(list_as(&store, b.scope(), 3).await);
        }
        pids.push(list_as(&store, a.scope(), 2).await);
        pids.dedup();
        assert_eq!(pids.len(), 1, "every transaction ran on one connection");
        pool.close().await;
    }

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rls_self_check_fails_when_a_table_lacks_rls(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    assert_eq!(db.store.rls_self_check().await, Ok(()));
    // Also when the pool logs in as a superuser: SET LOCAL ROLE makes RLS apply.
    let superuser_store = Store::new(db.admin.clone());
    assert_eq!(superuser_store.rls_self_check().await, Ok(()));
    assert_eq!(superuser_store.session_user_is_privileged().await, Ok(true));

    sqlx::query("CREATE TABLE public.probe_without_rls (id integer)")
        .execute(&db.admin)
        .await
        .unwrap();
    match db.store.rls_self_check().await {
        Err(StoreError::Internal(message)) => {
            assert!(message.contains("probe_without_rls"), "{message}");
        }
        other => panic!("expected the self-check to fail, got {other:?}"),
    }

    sqlx::query("ALTER TABLE public.probe_without_rls ENABLE ROW LEVEL SECURITY")
        .execute(&db.admin)
        .await
        .unwrap();
    assert_eq!(db.store.rls_self_check().await, Ok(()));

    // A table owned by truvia_app escapes its own (non-forced) RLS: also caught.
    sqlx::query("ALTER TABLE public.probe_without_rls OWNER TO truvia_app")
        .execute(&db.admin)
        .await
        .unwrap();
    assert!(matches!(
        db.store.rls_self_check().await,
        Err(StoreError::Internal(_))
    ));

    db.close().await;
}
