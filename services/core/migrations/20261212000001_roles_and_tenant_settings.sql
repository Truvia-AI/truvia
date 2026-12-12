-- Truvia migration 1: the runtime role, default privileges and the row-level-security
-- setting accessors (docs/architecture.md §6.1, "The first migration (verbatim intent)").
--
-- Migrations run as the owner (migration) role. They create `truvia_app` NOLOGIN only when
-- it is missing and never alter an existing role: locally, infra/postgres/init creates it
-- with LOGIN PASSWORD on first boot.

DO $$
BEGIN
    CREATE ROLE truvia_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
EXCEPTION
    -- Roles are cluster-global, and concurrent test databases run this migration at the
    -- same time: whoever loses the race sees duplicate_object or unique_violation.
    WHEN duplicate_object OR unique_violation THEN NULL;
END
$$;

-- An existing role is never altered, so refuse to continue if it could bypass RLS.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
          FROM pg_roles
         WHERE rolname = 'truvia_app'
           AND (rolsuper OR rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'truvia_app must be NOSUPERUSER NOBYPASSRLS';
    END IF;
END
$$;

-- Functions created from now on by the owner role are not executable by PUBLIC; every
-- EXECUTE grant below and in later migrations is explicit.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END
$$;

-- The tenant and project of the current TenantTx, set with
-- set_config('app.tenant_id' / 'app.project_id', $1, true). STABLE, never IMMUTABLE: an
-- IMMUTABLE function would be folded into cached generic plans, leaking one tenant's value
-- into another tenant's queries on the same pooled connection.
CREATE FUNCTION app_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE FUNCTION app_current_project() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('app.project_id', true), '')::uuid $$;

GRANT EXECUTE ON FUNCTION app_current_tenant(), app_current_project() TO truvia_app;
