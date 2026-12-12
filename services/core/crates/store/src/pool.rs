//! Connection pools.
//!
//! The runtime pool connects as `truvia_app` (`TRUVIA_DATABASE_URL`), a `NOSUPERUSER
//! NOBYPASSRLS` role subject to row-level security. Only `truvia migrate` connects as the
//! owner role (`TRUVIA_DATABASE_MIGRATION_URL`), with a pool built the same way. Every
//! tenant-scoped transaction additionally runs `SET LOCAL ROLE truvia_app`, so RLS applies
//! even when a pool connects as a superuser (tests, local tools).

use std::str::FromStr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::error::StoreError;

/// How long a caller waits for a pooled connection before getting
/// [`StoreError::Unavailable`].
pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(3);
/// Idle connections above zero are closed after this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Connections are recycled after this long, so server-side state never lingers.
pub const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

fn options(url: &SecretString) -> Result<PgConnectOptions, StoreError> {
    // The parse error can quote the URL, password included: never surface it.
    PgConnectOptions::from_str(url.expose_secret())
        .map_err(|_| StoreError::Internal("invalid database URL".to_owned()))
}

fn pool_options(max_connections: u32) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .min_connections(0)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(Some(IDLE_TIMEOUT))
        .max_lifetime(Some(MAX_LIFETIME))
        .test_before_acquire(true)
}

/// Connects a pool of at most `max_connections` (at least 1) and opens one connection to
/// prove the URL and credentials work. An unreachable server yields
/// [`StoreError::Unavailable`] after [`ACQUIRE_TIMEOUT`]; a malformed URL yields
/// [`StoreError::Internal`] without echoing it.
pub async fn connect(url: &SecretString, max_connections: u32) -> Result<PgPool, StoreError> {
    let options = options(url)?;
    Ok(pool_options(max_connections).connect_with(options).await?)
}

/// Builds the same pool without any I/O: connections open on first use. Suits fail-soft
/// startup, where readiness reports PostgreSQL as unavailable until it answers.
pub fn connect_lazy(url: &SecretString, max_connections: u32) -> Result<PgPool, StoreError> {
    let options = options(url)?;
    Ok(pool_options(max_connections).connect_lazy_with(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_urls_are_rejected_without_echo() {
        let url = SecretString::from("postgres://user:hunter2@[::1");
        let error = options(&url).unwrap_err();
        assert_eq!(
            error,
            StoreError::Internal("invalid database URL".to_owned())
        );
        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn well_formed_urls_parse() {
        let url = SecretString::from("postgres://truvia_app:secret@localhost:5432/truvia");
        assert!(options(&url).is_ok());
    }
}
