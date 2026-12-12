//! Fixed-window rate limiting in Redis (docs/architecture.md §4.5, §9).
//!
//! One Lua script per hit: `INCR` the window's counter, `PEXPIRE` it on the first hit, and
//! read `PTTL`; the window starts at the first hit and lasts `window`. Keys are namespaced
//! `truvia:rl:v1:<key>`, where `<key>` is chosen by the caller from Truvia ids only, as in
//! §9: `k:{api_key_id}:{window}` per API key and `s:{session_id}:{window}` per client
//! session, never a credential or an IP. Because the window is anchored at its first hit and
//! `retry_after` is the counter's remaining TTL, `{window}` names the window length (for
//! example `60s`), not a clock-derived window index.
//!
//! Redis is non-critical while rate limiting is its only use: construction does no I/O,
//! every call has a short budget, and timeouts or Redis errors are
//! [`StoreError::Unavailable`], on which the Core fails open.

use std::fmt;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use secrecy::{ExposeSecret, SecretString};

use crate::error::StoreError;

/// The budget of one [`RateLimiter::hit`], including any reconnection attempt.
pub const RATE_LIMIT_BUDGET: Duration = Duration::from_millis(100);
/// The budget of one [`RateLimiter::ping`] (health checks).
pub const PING_BUDGET: Duration = Duration::from_secs(1);
/// The namespace of every rate-limit key.
pub const KEY_PREFIX: &str = "truvia:rl:v1:";
/// The longest caller key accepted (bytes).
pub const MAX_KEY_LEN: usize = 200;

/// `KEYS[1]` = the counter, `ARGV[1]` = the window in milliseconds. Returns
/// `{count, ttl_ms}`. A counter that somehow lost its expiry is given one again, so no key
/// outlives its window by more than one window.
const FIXED_WINDOW_LUA: &str = r"
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {count, ttl}
";

static FIXED_WINDOW: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(FIXED_WINDOW_LUA));

/// The outcome of one hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    /// Whether the request is within the limit (this hit included).
    pub allowed: bool,
    /// Hits left in the current window after this one.
    pub remaining: u32,
    /// When denied, how long until the window resets (for `Retry-After`, rounded up to
    /// whole seconds by the caller); zero when allowed.
    pub retry_after: Duration,
}

/// The Redis-backed rate limiter. Cheap to clone: clones share one multiplexed connection.
#[derive(Clone)]
pub struct RateLimiter {
    conn: ConnectionManager,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter").finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Creates the limiter **without connecting**: the connection is opened by the first
    /// command and re-opened in the background after failures, so the server starts while
    /// Redis is down. Must be called inside a Tokio runtime. Calling [`RateLimiter::ping`]
    /// once at startup opens the connection, so the first [`RateLimiter::hit`] does not spend
    /// its 100 ms budget connecting.
    ///
    /// Errors: [`StoreError::Internal`] for an unparsable URL (never echoed) or outside a
    /// Tokio runtime.
    pub fn new(url: &SecretString) -> Result<Self, StoreError> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(StoreError::misuse(
                "RateLimiter::new must be called inside a Tokio runtime",
            ));
        }
        let client = redis::Client::open(url.expose_secret())
            .map_err(|_| StoreError::Internal("invalid redis url".into()))?;
        let config = ConnectionManagerConfig::new()
            .set_number_of_retries(2)
            .set_min_delay(Duration::from_millis(50))
            .set_max_delay(Duration::from_millis(500))
            .set_exponent_base(2.0)
            .set_connection_timeout(Some(Duration::from_millis(500)))
            .set_response_timeout(Some(Duration::from_millis(500)));
        let conn = ConnectionManager::new_lazy_with_config(client, config).map_err(|_| {
            StoreError::Internal("cannot create the redis connection manager".into())
        })?;
        Ok(Self { conn })
    }

    /// Counts one hit against `key` in a fixed window of `window` that starts at the
    /// window's first hit, and decides it against `limit`: the `limit`-th hit is the last
    /// allowed one. The whole call is bounded by [`RATE_LIMIT_BUDGET`].
    ///
    /// Errors: [`StoreError::Unavailable`] on timeout or any Redis error (fail open);
    /// [`StoreError::Internal`] for an empty, oversized or non-printable key, or a window
    /// shorter than one millisecond.
    pub async fn hit(
        &self,
        key: &str,
        limit: u32,
        window: Duration,
    ) -> Result<RateDecision, StoreError> {
        if !is_valid_key(key) {
            return Err(StoreError::misuse(
                "rate-limit keys are 1 to 200 printable ASCII characters",
            ));
        }
        let window_ms = u64::try_from(window.as_millis())
            .ok()
            .filter(|ms| (1..=i64::MAX.unsigned_abs()).contains(ms))
            .ok_or_else(|| StoreError::misuse("the rate-limit window must be at least 1 ms"))?;
        let full_key = format!("{KEY_PREFIX}{key}");
        let mut conn = self.conn.clone();
        let mut invocation = FIXED_WINDOW.prepare_invoke();
        invocation.key(&full_key).arg(window_ms);
        let (count, ttl_ms): (i64, i64) =
            tokio::time::timeout(RATE_LIMIT_BUDGET, invocation.invoke_async(&mut conn))
                .await
                .map_err(|_| StoreError::Unavailable)?
                .map_err(|_| StoreError::Unavailable)?;
        Ok(decide(count, ttl_ms, limit, window))
    }

    /// Round-trips `PING` and returns the latency, bounded by [`PING_BUDGET`].
    /// [`StoreError::Unavailable`] when Redis does not answer `PONG` in time.
    pub async fn ping(&self) -> Result<Duration, StoreError> {
        let started = Instant::now();
        let mut conn = self.conn.clone();
        let pong: String = tokio::time::timeout(
            PING_BUDGET,
            redis::cmd("PING").query_async::<String>(&mut conn),
        )
        .await
        .map_err(|_| StoreError::Unavailable)?
        .map_err(|_| StoreError::Unavailable)?;
        if pong != "PONG" {
            return Err(StoreError::Unavailable);
        }
        Ok(started.elapsed())
    }
}

/// Printable ASCII without spaces, 1 to [`MAX_KEY_LEN`] bytes.
fn is_valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN && key.bytes().all(|b| b.is_ascii_graphic())
}

/// Decides a hit from the script's `{count, ttl_ms}`.
fn decide(count: i64, ttl_ms: i64, limit: u32, window: Duration) -> RateDecision {
    let limit = i64::from(limit);
    let allowed = count <= limit;
    let remaining = u32::try_from((limit - count).max(0)).unwrap_or(u32::MAX);
    let reset_after = u64::try_from(ttl_ms)
        .ok()
        .filter(|ms| *ms > 0)
        .map_or(window, Duration::from_millis);
    RateDecision {
        allowed,
        remaining,
        retry_after: if allowed { Duration::ZERO } else { reset_after },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn hits_up_to_the_limit_are_allowed() {
        let first = decide(1, 60_000, 3, MINUTE);
        assert_eq!(
            first,
            RateDecision {
                allowed: true,
                remaining: 2,
                retry_after: Duration::ZERO
            }
        );
        let last = decide(3, 59_000, 3, MINUTE);
        assert!(last.allowed);
        assert_eq!(last.remaining, 0);
    }

    #[test]
    fn hits_over_the_limit_are_denied_until_the_window_resets() {
        let denied = decide(4, 41_500, 3, MINUTE);
        assert_eq!(
            denied,
            RateDecision {
                allowed: false,
                remaining: 0,
                retry_after: Duration::from_millis(41_500)
            }
        );
        // A missing TTL never yields a zero retry delay.
        assert_eq!(decide(9, -1, 3, MINUTE).retry_after, MINUTE);
    }

    #[test]
    fn a_zero_limit_denies_everything() {
        let decision = decide(1, 1_000, 0, MINUTE);
        assert!(!decision.allowed);
        assert_eq!(decision.remaining, 0);
    }

    #[test]
    fn keys_are_validated() {
        assert!(is_valid_key("k:key_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c"));
        assert!(!is_valid_key(""));
        assert!(!is_valid_key("has space"));
        assert!(!is_valid_key("line\nbreak"));
        assert!(!is_valid_key(&"x".repeat(MAX_KEY_LEN + 1)));
    }

    #[test]
    fn construction_requires_a_runtime_but_no_server() {
        let url = SecretString::from("redis://127.0.0.1:1/");
        assert!(matches!(
            RateLimiter::new(&url),
            Err(StoreError::Internal(_))
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(RateLimiter::new(&url).is_ok());
            let invalid = SecretString::from("not a url with a secret");
            let error = RateLimiter::new(&invalid).unwrap_err();
            assert!(!error.to_string().contains("secret"));
        });
    }
}
