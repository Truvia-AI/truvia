//! Redis rate-limiter tests. The tests that need a server run when `TRUVIA_REDIS_URL` is set
//! (CI sets it) and are skipped otherwise; the fail-open test needs no server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use truvia_store::{
    RATE_LIMIT_BUDGET, RATE_LIMIT_KEY_PREFIX, RateDecision, RateLimiter, StoreError,
};

fn redis_url() -> Option<SecretString> {
    match std::env::var("TRUVIA_REDIS_URL") {
        Ok(url) if !url.is_empty() => Some(SecretString::from(url)),
        _ => {
            eprintln!("skipped: TRUVIA_REDIS_URL not set");
            None
        }
    }
}

/// A key no other test (or test run) uses.
fn unique_key(name: &str) -> String {
    format!("test:{name}:{}", uuid::Uuid::now_v7().simple())
}

/// A limiter whose lazy connection is already open (`ping` has a 1 s budget), so the first
/// hit is not spent connecting within the 100 ms budget.
async fn connected_limiter(url: &SecretString) -> RateLimiter {
    let limiter = RateLimiter::new(url).unwrap();
    limiter.ping().await.unwrap();
    limiter
}

#[tokio::test]
async fn hits_are_counted_in_a_fixed_window_that_resets() {
    let Some(url) = redis_url() else { return };
    let limiter = connected_limiter(&url).await;
    let key = unique_key("window");
    let window = Duration::from_millis(1_500);

    for remaining in [2, 1, 0] {
        assert_eq!(
            limiter.hit(&key, 3, window).await.unwrap(),
            RateDecision {
                allowed: true,
                remaining,
                retry_after: Duration::ZERO,
            }
        );
    }
    let denied = limiter.hit(&key, 3, window).await.unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.remaining, 0);
    assert!(denied.retry_after > Duration::ZERO && denied.retry_after <= window);
    // Still denied: denied hits count, but the window does not move.
    let again = limiter.hit(&key, 3, window).await.unwrap();
    assert!(!again.allowed);
    assert!(again.retry_after <= denied.retry_after);

    // Once the window has passed, the count starts over.
    tokio::time::sleep(again.retry_after + Duration::from_millis(200)).await;
    let reset = limiter.hit(&key, 3, window).await.unwrap();
    assert!(reset.allowed);
    assert_eq!(reset.remaining, 2);
}

#[tokio::test]
async fn keys_are_namespaced_independent_and_expire() {
    let Some(url) = redis_url() else { return };
    let limiter = connected_limiter(&url).await;
    let (first, second) = (unique_key("a"), unique_key("b"));
    let window = Duration::from_secs(60);
    assert!(!limiter.hit(&first, 0, window).await.unwrap().allowed);
    let other = limiter.hit(&second, 5, window).await.unwrap();
    assert!(other.allowed);
    assert_eq!(other.remaining, 4);

    // The counter lives under truvia:rl:v1:<key> with the window as its TTL.
    let client = redis::Client::open(url.expose_secret()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let namespaced = format!("{RATE_LIMIT_KEY_PREFIX}{second}");
    assert!(namespaced.starts_with("truvia:rl:v1:test:b:"));
    let count: i64 = redis::cmd("GET")
        .arg(&namespaced)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let ttl: i64 = redis::cmd("PTTL")
        .arg(&namespaced)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(ttl > 0 && ttl <= 60_000, "{ttl}");
    let bare: bool = redis::cmd("EXISTS")
        .arg(&second)
        .query_async(&mut conn)
        .await
        .unwrap();
    assert!(!bare);
}

#[tokio::test]
async fn ping_measures_latency() {
    let Some(url) = redis_url() else { return };
    let limiter = RateLimiter::new(&url).unwrap();
    let latency = limiter.ping().await.unwrap();
    assert!(latency < Duration::from_secs(1));
}

#[tokio::test]
async fn an_unreachable_redis_fails_open_within_the_budget() {
    // No server needed: nothing listens on port 1, and construction does no I/O.
    let limiter = RateLimiter::new(&SecretString::from("redis://127.0.0.1:1/")).unwrap();
    let started = Instant::now();
    assert_eq!(
        limiter.hit("k:key_test", 10, Duration::from_secs(60)).await,
        Err(StoreError::Unavailable)
    );
    assert!(
        started.elapsed() < RATE_LIMIT_BUDGET + Duration::from_millis(200),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(limiter.ping().await, Err(StoreError::Unavailable));
    // Invalid input is a programming error, not an availability problem.
    assert!(matches!(
        limiter.hit("", 10, Duration::from_secs(60)).await,
        Err(StoreError::Internal(_))
    ));
    assert!(matches!(
        limiter.hit("k:x", 10, Duration::ZERO).await,
        Err(StoreError::Internal(_))
    ));
}
