//! # truvia-store
//!
//! PostgreSQL repositories and the Redis rate limiter (docs/architecture.md §6).
//!
//! * **Roles.** The runtime pool connects as `truvia_app` (`TRUVIA_DATABASE_URL`), a
//!   `NOSUPERUSER NOBYPASSRLS` role subject to row-level security with DML restricted by
//!   the grant table of §6.1 (never `DELETE`). Only `truvia migrate` connects as the owner
//!   role and runs [`MIGRATOR`].
//! * **Tenant transactions.** Every tenant-scoped unit of work runs in a [`TenantTx`]
//!   ([`Store::begin`]), which begins with `SET LOCAL ROLE truvia_app` and
//!   transaction-local `app.tenant_id` / `app.project_id` settings, so RLS applies even when
//!   a pool connects as a superuser (tests, local tools).
//! * **Repositories** ([`tenants`], [`projects`], [`api_keys`], [`policies`],
//!   [`sessions`], [`checks`], [`decisions`], [`audit`], [`outbox`]) accept only
//!   `&mut TenantTx<'_>`, never a pool, a connection or a raw transaction, and also filter
//!   by `tenant_id` and `project_id` explicitly. They return domain types.
//! * **Pre-authentication lookups** and the retention purge go through `SECURITY DEFINER`
//!   functions ([`Store::resolve_api_key`], [`Store::resolve_client_token`],
//!   [`Store::purge_expired_sessions`]).
//! * **Errors** ([`StoreError`]) never embed submitted input or database values.
//!
//! Dependency rules (docs/architecture.md §3.1): depends only on `truvia-domain`
//! internally, and is independent of `truvia-engines`.

pub mod api_keys;
pub mod audit;
pub mod checks;
pub mod decisions;
pub mod outbox;
pub mod policies;
pub mod projects;
pub mod sessions;
pub mod tenants;
#[cfg(feature = "testing")]
pub mod testing;

mod decode;
mod error;
mod page;
mod pool;
mod rate_limit;
mod store;

pub use error::{StoreError, conflict};
pub use page::{DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page, PageRequest};
pub use pool::{ACQUIRE_TIMEOUT, IDLE_TIMEOUT, MAX_LIFETIME, connect, connect_lazy};
pub use rate_limit::{
    KEY_PREFIX as RATE_LIMIT_KEY_PREFIX, PING_BUDGET as RATE_LIMIT_PING_BUDGET, RATE_LIMIT_BUDGET,
    RateDecision, RateLimiter,
};
pub use sqlx::PgPool;
pub use store::{ApiKeyAuth, ClientAuth, Scope, Store, TenantTx};

/// The embedded migrations (`services/core/migrations`), applied by `truvia migrate` as the
/// owner role. `build.rs` makes Cargo re-embed them whenever the directory changes.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
