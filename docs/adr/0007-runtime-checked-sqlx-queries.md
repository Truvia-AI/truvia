# Runtime-checked SQLx queries instead of compile-time macros

The core uses SQLx's runtime-checked queries rather than its compile-time-checked macros, which would make every build depend on a reachable, migrated database or on an offline query cache kept in step with every query and migration change, while checking only syntax and types against the schema. Much of what matters in this store is decided only at run time: every query runs in a transaction that switches to the RLS-restricted runtime role and sets the tenant and project scope ([ADR-0002](0002-tenant-isolation-with-row-level-security.md)), under column-level grants, so only executing it that way shows whether it is permitted and returns the right rows. The database-backed tests do exactly that, on a fresh database per test and through a pool forced into the runtime role, so a broken query, a missing grant or a bypassed tenant transaction fails there as it would in production.

## Consequences

- A SQL mistake surfaces when the query first runs, not at compile time, so repository code is only as checked as its database-backed tests.
- Runtime-checked does not mean dynamic: every query is still a static string with bind parameters, which matters because RLS is no defense against SQL injection.
