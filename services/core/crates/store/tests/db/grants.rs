//! Grants, row-level security settings, functions and constraints exactly as §6 and §6.1.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use truvia_domain::tenancy::Environment;

use crate::common;

/// `(name, volatility, security definer, proconfig, truvia_app may execute, PUBLIC may
/// execute)`.
type FunctionRow = (String, String, bool, Option<Vec<String>>, bool, bool);

/// `(table, policy, command, permissive, roles, USING, WITH CHECK)` from `pg_policy`.
type PolicyRow = (
    String,
    String,
    String,
    bool,
    Vec<String>,
    Option<String>,
    Option<String>,
);

/// Every statement must fail with `insufficient_privilege` for `truvia_app`.
const FORBIDDEN: &[&str] = &[
    // No DELETE anywhere.
    "DELETE FROM tenants",
    "DELETE FROM projects",
    "DELETE FROM api_keys",
    "DELETE FROM policies",
    "DELETE FROM policy_versions",
    "DELETE FROM verification_sessions",
    "DELETE FROM session_checks",
    "DELETE FROM decisions",
    "DELETE FROM audit_events",
    "DELETE FROM outbox_events",
    // tenant_id, project_id, client_token_hash and the policy references are immutable.
    "UPDATE verification_sessions SET tenant_id = tenant_id",
    "UPDATE verification_sessions SET project_id = project_id",
    "UPDATE verification_sessions SET client_token_hash = client_token_hash",
    "UPDATE verification_sessions SET policy_id = policy_id",
    "UPDATE verification_sessions SET policy_version = policy_version",
    "UPDATE verification_sessions SET external_ref = external_ref",
    "UPDATE verification_sessions SET metadata = metadata",
    "UPDATE verification_sessions SET expires_at = expires_at",
    "UPDATE session_checks SET tenant_id = tenant_id",
    "UPDATE session_checks SET project_id = project_id",
    "UPDATE session_checks SET session_id = session_id",
    "UPDATE session_checks SET key = key",
    "UPDATE api_keys SET tenant_id = tenant_id",
    "UPDATE api_keys SET project_id = project_id",
    "UPDATE api_keys SET key_hash = key_hash",
    "UPDATE api_keys SET expires_at = expires_at",
    "UPDATE policies SET tenant_id = tenant_id",
    "UPDATE policies SET project_id = project_id",
    "UPDATE decisions SET policy_id = policy_id",
    "UPDATE decisions SET outcome = outcome",
    "UPDATE policy_versions SET spec = spec",
    "UPDATE audit_events SET metadata = metadata",
    "UPDATE tenants SET status = status",
    "UPDATE projects SET environment = environment",
    "UPDATE outbox_events SET attempts = attempts",
    // The outbox is write-only for the runtime role.
    "SELECT count(*) FROM outbox_events",
];

#[sqlx::test(migrations = "../../migrations")]
async fn truvia_app_cannot_delete_rewrite_or_read_the_outbox(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let world = common::session_world(&db.store, Environment::Live).await;
    common::complete(&db.store, world.scope(), &world.session.aggregate).await;

    for statement in FORBIDDEN {
        let mut tx = common::raw_scoped(&db.app, world.scope()).await;
        let error = sqlx::query(*statement).execute(&mut *tx).await.unwrap_err();
        assert_eq!(common::sqlstate(&error), "42501", "{statement}");
        tx.rollback().await.unwrap();
    }

    // The granted columns can be written (the WHERE keeps the rows unchanged).
    let allowed: &[&'static str] = &[
        "UPDATE verification_sessions SET updated_at = updated_at, purge_after = purge_after
          WHERE false",
        "UPDATE session_checks SET updated_at = updated_at WHERE false",
        "UPDATE api_keys SET last_used_at = last_used_at, revoked_at = revoked_at WHERE false",
        "UPDATE policies SET name = name, current_version = current_version WHERE false",
    ];
    for statement in allowed {
        let mut tx = common::raw_scoped(&db.app, world.scope()).await;
        sqlx::query(*statement).execute(&mut *tx).await.unwrap();
        tx.rollback().await.unwrap();
    }

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn grant_table_matches_the_design(_pool_opts: PgPoolOptions, connect_opts: PgConnectOptions) {
    let db = common::setup(&connect_opts).await;

    let table_grants: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, string_agg(privilege_type::text, ', ' ORDER BY privilege_type)
           FROM information_schema.table_privileges
          WHERE grantee = 'truvia_app' AND table_schema = 'public'
          GROUP BY table_name
          ORDER BY table_name",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let expected: Vec<(String, String)> = [
        ("api_keys", "INSERT, SELECT"),
        ("audit_events", "INSERT, SELECT"),
        ("decisions", "INSERT, SELECT"),
        ("outbox_events", "INSERT"),
        ("policies", "INSERT, SELECT"),
        ("policy_versions", "INSERT, SELECT"),
        ("projects", "INSERT, SELECT"),
        ("session_checks", "INSERT, SELECT"),
        ("tenants", "INSERT, SELECT"),
        ("verification_sessions", "INSERT, SELECT"),
    ]
    .iter()
    .map(|(table, grants)| ((*table).to_owned(), (*grants).to_owned()))
    .collect();
    assert_eq!(table_grants, expected);

    let column_updates: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name::text, string_agg(column_name::text, ', ' ORDER BY column_name)
           FROM information_schema.column_privileges
          WHERE grantee = 'truvia_app' AND table_schema = 'public'
            AND privilege_type = 'UPDATE'
          GROUP BY table_name
          ORDER BY table_name",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let expected: Vec<(String, String)> = [
        ("api_keys", "last_used_at, revoked_at"),
        ("policies", "current_version, name, updated_at"),
        (
            "session_checks",
            "completed_at, error_code, provider_id, result, started_at, status, updated_at",
        ),
        (
            "verification_sessions",
            "canceled_at, completed_at, current_decision_id, expired_at, processing_deadline, \
             purge_after, started_at, status, submitted_at, updated_at",
        ),
    ]
    .iter()
    .map(|(table, columns)| ((*table).to_owned(), (*columns).to_owned()))
    .collect();
    assert_eq!(column_updates, expected);

    // The role, TEMPORARY and the database-level privileges.
    let (superuser, bypass, temporary): (bool, bool, bool) = sqlx::query_as(
        "SELECT r.rolsuper, r.rolbypassrls,
                has_database_privilege('truvia_app', current_database(), 'TEMPORARY')
           FROM pg_roles AS r WHERE r.rolname = 'truvia_app'",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    assert!(!superuser && !bypass && !temporary);

    db.close().await;
}

#[sqlx::test(migrations = "../../migrations")]
async fn rls_functions_and_constraints_match_the_design(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;

    // RLS is enabled, not forced, on every table, and every table has its policy.
    let tables: Vec<(String, bool, bool, i64)> = sqlx::query_as(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity,
                (SELECT count(*) FROM pg_policy AS p WHERE p.polrelid = c.oid)
           FROM pg_class AS c
          WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
            AND c.relname <> '_sqlx_migrations'
          ORDER BY c.relname",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert_eq!(tables.len(), 10);
    for (table, enabled, forced, policies) in &tables {
        assert!(*enabled, "{table}: RLS enabled");
        assert!(!*forced, "{table}: RLS not forced");
        let expected = if table == "session_checks" { 2 } else { 1 };
        assert_eq!(*policies, expected, "{table}: policies");
    }

    // The restrictive update policy on session_checks.
    let (permissive, command, using): (bool, String, String) = sqlx::query_as(
        "SELECT p.polpermissive, p.polcmd::text, pg_get_expr(p.polqual, p.polrelid)
           FROM pg_policy AS p
          WHERE p.polrelid = 'public.session_checks'::regclass AND NOT p.polpermissive",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    assert!(!permissive);
    assert_eq!(command, "w");
    assert!(
        using.contains("pending") && using.contains("running"),
        "{using}"
    );

    // No ON DELETE / ON UPDATE CASCADE anywhere; the two cycle FKs are deferrable,
    // initially immediate.
    let cascades: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint
          WHERE contype = 'f' AND (confdeltype = 'c' OR confupdtype = 'c')",
    )
    .fetch_one(&db.admin)
    .await
    .unwrap();
    assert_eq!(cascades, 0);
    let deferrable: Vec<(String, bool)> = sqlx::query_as(
        "SELECT conname::text, condeferred FROM pg_constraint
          WHERE contype = 'f' AND condeferrable ORDER BY conname",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert_eq!(
        deferrable,
        vec![
            ("decisions_supersedes_fkey".to_owned(), false),
            (
                "verification_sessions_current_decision_fkey".to_owned(),
                false
            ),
        ]
    );
    // Every foreign key between tenant-owned tables includes tenant_id.
    let without_tenant: Vec<String> = sqlx::query_scalar(
        "SELECT c.conname::text
           FROM pg_constraint AS c
          WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
            AND c.confrelid <> 'public.tenants'::regclass
            AND NOT EXISTS (
                SELECT 1 FROM unnest(c.conkey) AS k(attnum)
                  JOIN pg_attribute AS a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
                 WHERE a.attname = 'tenant_id')",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    assert!(without_tenant.is_empty(), "{without_tenant:?}");

    // Functions: volatility, SECURITY DEFINER, pinned search_path, and EXECUTE.
    let functions: Vec<FunctionRow> = sqlx::query_as(
        "SELECT p.proname::text, p.provolatile::text, p.prosecdef, p.proconfig,
                    has_function_privilege('truvia_app', p.oid, 'EXECUTE'),
                    EXISTS (
                        SELECT 1
                          FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
                         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
               FROM pg_proc AS p
              WHERE p.pronamespace = 'public'::regnamespace
              ORDER BY p.proname",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();
    let search_path = Some(vec!["search_path=public, pg_temp".to_owned()]);
    let expected = vec![
        (
            "app_current_project".to_owned(),
            "s".to_owned(),
            false,
            None,
            true,
            false,
        ),
        (
            "app_current_tenant".to_owned(),
            "s".to_owned(),
            false,
            None,
            true,
            false,
        ),
        (
            "auth_resolve_api_key".to_owned(),
            "s".to_owned(),
            true,
            search_path.clone(),
            true,
            false,
        ),
        (
            "auth_resolve_client_token".to_owned(),
            "s".to_owned(),
            true,
            search_path.clone(),
            true,
            false,
        ),
        (
            "purge_expired_sessions".to_owned(),
            "v".to_owned(),
            true,
            search_path.clone(),
            true,
            false,
        ),
        (
            "truvia_uuid_v7".to_owned(),
            "v".to_owned(),
            false,
            search_path,
            false,
            false,
        ),
    ];
    assert_eq!(functions, expected);

    db.close().await;
}

/// Pins every row-level security policy exactly (§6.1), so a weakened clause fails even
/// without data: repository filters would otherwise hide it from every other test.
#[sqlx::test(migrations = "../../migrations")]
async fn every_rls_policy_is_pinned_exactly(
    _pool_opts: PgPoolOptions,
    connect_opts: PgConnectOptions,
) {
    let db = common::setup(&connect_opts).await;
    let policies: Vec<PolicyRow> = sqlx::query_as(
        "SELECT c.relname::text, p.polname::text, p.polcmd::text, p.polpermissive,
                ARRAY(SELECT CASE WHEN r.oid = 0 THEN 'public' ELSE r.oid::regrole::text END
                        FROM unnest(p.polroles) AS r(oid)),
                pg_get_expr(p.polqual, p.polrelid),
                pg_get_expr(p.polwithcheck, p.polrelid)
           FROM pg_policy AS p
           JOIN pg_class AS c ON c.oid = p.polrelid
          ORDER BY c.relname, p.polname",
    )
    .fetch_all(&db.admin)
    .await
    .unwrap();

    let tenant = "(tenant_id = app_current_tenant())";
    let project = "((tenant_id = app_current_tenant()) AND (project_id = app_current_project()))";
    let audit = "((tenant_id = app_current_tenant()) AND (NOT (project_id IS DISTINCT FROM app_current_project())))";
    let isolation = |table: &str, clause: &str| -> PolicyRow {
        (
            table.to_owned(),
            format!("{table}_isolation"),
            "*".to_owned(),
            true,
            vec!["public".to_owned()],
            Some(clause.to_owned()),
            Some(clause.to_owned()),
        )
    };
    let expected = vec![
        isolation("api_keys", project),
        isolation("audit_events", audit),
        isolation("decisions", project),
        isolation("outbox_events", project),
        isolation("policies", project),
        isolation("policy_versions", project),
        isolation("projects", tenant),
        isolation("session_checks", project),
        (
            "session_checks".to_owned(),
            "session_checks_unfinished_only".to_owned(),
            "w".to_owned(),
            false,
            vec!["public".to_owned()],
            Some("(status = ANY (ARRAY['pending'::text, 'running'::text]))".to_owned()),
            Some("true".to_owned()),
        ),
        isolation("tenants", "(id = app_current_tenant())"),
        isolation("verification_sessions", project),
    ];
    assert_eq!(policies, expected);

    db.close().await;
}
