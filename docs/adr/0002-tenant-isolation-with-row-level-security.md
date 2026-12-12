# Tenant and project isolation enforced by PostgreSQL row-level security

Strict tenant isolation is a day-one requirement, and it must hold between a tenant's projects too: an API key acts on exactly one project, so a test key must never reach the same tenant's live data. Because one forgotten filter in application code would then be a leak, isolation is also enforced in the database: every tenant-owned table has row-level security (RLS) policies scoped to the current tenant and, for project-owned tables, the current project, and repositories still filter by both explicitly. Each tenant transaction sets its scope in transaction-local settings, which cannot leak across pooled connections, and switches to a runtime role that cannot bypass RLS, so RLS applies even when a pool connects as a superuser.

## Considered Options

- **Schema-per-tenant or database-per-tenant.** Not chosen: on their own they do not separate a tenant's test and live projects, and they turn every migration and every cross-tenant system job (the retention purge, the planned expiry sweeper) into a per-tenant fan-out.

## Consequences

- Every tenant-owned table needs the scoping columns, RLS policies and composite keys, and the server refuses to start if any table lacks active RLS for the runtime role. The keys are composite because foreign-key and UNIQUE checks bypass RLS: every foreign key between tenant-owned tables includes the tenant id (and the project id when both sides have one), and every UNIQUE constraint includes the tenant id unless it is over random ids or secret hashes, so a row can neither reference nor collide with another tenant's row.
- Before authentication there is no scope, because resolving the credential is what identifies the tenant. Credential lookups therefore go through narrow `SECURITY DEFINER` functions that return only usable credentials. Other work that spans tenants gets its own narrow path too (such a function for the retention purge, a dedicated database role for the planned webhook delivery worker), so the runtime role never gets a way around RLS.
- RLS catches a missing filter, not SQL injection, because the runtime role can change its own settings. Injection is prevented separately, by static SQL with bind parameters only.
- Another scope's rows are invisible rather than forbidden, so the API answers cross-tenant and cross-project access with `404`, never `403`.
