//! PostgreSQL connections for the subcommands.

use std::time::Duration;

use anyhow::Context as _;
use secrecy::SecretString;
use tokio::time::Instant;
use tracing::warn;
use truvia_store::{PgPool, StoreError};

/// Pause between connection attempts.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Connects with up to `max_connections`, retrying while PostgreSQL is unreachable (refused,
/// starting up, timed out) for up to `budget`. Authentication failures, unknown databases
/// and malformed URLs fail at once. Errors never contain the URL; `var` names the variable
/// it came from.
pub async fn connect_with_retry(
    url: &SecretString,
    max_connections: u32,
    budget: Duration,
    var: &'static str,
) -> anyhow::Result<PgPool> {
    let deadline = Instant::now() + budget;
    let mut attempt: u32 = 1;
    loop {
        match truvia_store::connect(url, max_connections).await {
            Ok(pool) => return Ok(pool),
            Err(StoreError::Unavailable) if Instant::now() + RETRY_DELAY < deadline => {
                warn!(attempt, "PostgreSQL is not reachable yet; retrying");
                tokio::time::sleep(RETRY_DELAY).await;
                attempt = attempt.saturating_add(1);
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("could not connect to PostgreSQL with {var} (attempt {attempt})")
                });
            }
        }
    }
}

/// Connects once, without retrying (operator commands run against a live database).
pub async fn connect_once(
    url: &SecretString,
    max_connections: u32,
    var: &'static str,
) -> anyhow::Result<PgPool> {
    truvia_store::connect(url, max_connections)
        .await
        .with_context(|| format!("could not connect to PostgreSQL with {var}"))
}
