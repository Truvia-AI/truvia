-- Truvia migration 3: row-level security and the runtime role's grants
-- (docs/architecture.md §6.1).
--
-- RLS is ENABLEd, not FORCEd: the owner (migration) role and the SECURITY DEFINER
-- functions it owns are not subject to it; truvia_app always is. Every TenantTx runs
-- SET LOCAL ROLE truvia_app and sets app.tenant_id (and app.project_id) transaction-locally.
--
-- No policy depends on purge_after: redact sets purge_after = now(), and a WITH CHECK on it
-- would reject that update. Repositories filter purge_after > now() instead, so sessions
-- past purge_after are invisible to every read (§10).

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE session_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;

-- Tenant level.

CREATE POLICY tenants_isolation ON tenants
    USING (id = app_current_tenant())
    WITH CHECK (id = app_current_tenant());

CREATE POLICY projects_isolation ON projects
    USING (tenant_id = app_current_tenant())
    WITH CHECK (tenant_id = app_current_tenant());

-- Project level.

-- Audit events of project-owned targets carry their project_id; tenant-level events have
-- none. A project scope sees only its project's events and a tenant scope (empty
-- app.project_id, so app_current_project() is NULL) only the tenant-level ones.
CREATE POLICY audit_events_isolation ON audit_events
    USING (tenant_id = app_current_tenant()
           AND project_id IS NOT DISTINCT FROM app_current_project())
    WITH CHECK (tenant_id = app_current_tenant()
                AND project_id IS NOT DISTINCT FROM app_current_project());

CREATE POLICY api_keys_isolation ON api_keys
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY policies_isolation ON policies
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY policy_versions_isolation ON policy_versions
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY verification_sessions_isolation ON verification_sessions
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY session_checks_isolation ON session_checks
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY decisions_isolation ON decisions
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

CREATE POLICY outbox_events_isolation ON outbox_events
    USING (tenant_id = app_current_tenant() AND project_id = app_current_project())
    WITH CHECK (tenant_id = app_current_tenant() AND project_id = app_current_project());

-- Check results are write-once: only pending or running checks can be updated. The
-- explicit WITH CHECK (true) matters: an UPDATE policy without one reuses USING for the new
-- row, which would forbid ever moving a check to completed or errored.
CREATE POLICY session_checks_unfinished_only ON session_checks
    AS RESTRICTIVE
    FOR UPDATE
    USING (status IN ('pending', 'running'))
    WITH CHECK (true);

-- Grants to the runtime role. Never DELETE: rows leave only through the retention and
-- erasure functions. tenant_id, project_id, client_token_hash and the policy references are
-- never updatable. INSERT ... RETURNING needs SELECT, which outbox_events deliberately lacks.

GRANT SELECT, INSERT ON tenants, projects TO truvia_app;

GRANT SELECT, INSERT ON api_keys TO truvia_app;
GRANT UPDATE (last_used_at, revoked_at) ON api_keys TO truvia_app;

GRANT SELECT, INSERT ON policies TO truvia_app;
GRANT UPDATE (name, current_version, updated_at) ON policies TO truvia_app;

GRANT SELECT, INSERT ON policy_versions, decisions, audit_events TO truvia_app;

GRANT SELECT, INSERT ON verification_sessions TO truvia_app;
GRANT UPDATE (
    status,
    started_at,
    submitted_at,
    processing_deadline,
    completed_at,
    canceled_at,
    expired_at,
    current_decision_id,
    purge_after,
    updated_at
) ON verification_sessions TO truvia_app;

GRANT SELECT, INSERT ON session_checks TO truvia_app;
GRANT UPDATE (
    status,
    result,
    error_code,
    provider_id,
    started_at,
    completed_at,
    updated_at
) ON session_checks TO truvia_app;

-- The future delivery worker gets its own role.
GRANT INSERT ON outbox_events TO truvia_app;
