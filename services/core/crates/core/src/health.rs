//! Readiness: the payload of `GET /health/ready` (docs/architecture.md §11; docs/api/v1.md
//! "Health").

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use truvia_engines::{ProbeOutcome, ProviderProbe};
use truvia_store::StoreError;

use crate::shared::Shared;

/// The bound on the PostgreSQL and Redis checks.
pub const DEPENDENCY_TIMEOUT: Duration = Duration::from_secs(2);

/// The bound on a provider probe. Probes bound themselves (the inference probe at 1.5 s); the
/// extra second lets the probe's own, more precise error win.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(2_500);

/// The name of the PostgreSQL check.
pub const POSTGRES: &str = "postgres";
/// The name of the Redis check.
pub const REDIS: &str = "redis";

/// The overall readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadinessStatus {
    /// Every check passed.
    Ok,
    /// Only non-critical checks failed (HTTP 200).
    Degraded,
    /// A critical check failed (HTTP 503).
    Unavailable,
}

impl ReadinessStatus {
    /// The wire value: `ok`, `degraded` or `unavailable`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }

    /// Whether the service can take traffic (`200`): `ok` or `degraded`.
    #[must_use]
    pub const fn is_ready(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

impl fmt::Display for ReadinessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One dependency's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DependencyStatus {
    /// Healthy.
    Ok,
    /// Unreachable, failing, too slow or not configured.
    Unavailable,
}

impl DependencyStatus {
    /// The wire value: `ok` or `unavailable`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for DependencyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One entry of `checks`:
/// `{ "status", "critical", "latency_ms", ["detectors"], ["error"] }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DependencyCheck {
    /// The key in `checks`: `postgres`, `redis`, or the probe's name (e.g. `inference`).
    pub name: &'static str,
    /// `ok` or `unavailable`.
    pub status: DependencyStatus,
    /// Whether a failure makes the service unavailable (only PostgreSQL).
    pub critical: bool,
    /// Round-trip time; `None` (`null`) when the dependency did not answer.
    pub latency_ms: Option<u64>,
    /// For a successful provider probe: the number of detectors it offers.
    pub detectors: Option<usize>,
    /// For a failure, a value-free code: `unreachable`, `timeout`, `unauthenticated` or
    /// `bad_response` for probes; `unreachable`, `timeout`, `error` or `not_configured` for
    /// PostgreSQL and Redis.
    pub error: Option<&'static str>,
}

/// The readiness payload: overall status and every check, PostgreSQL first, then Redis,
/// then the probes in configuration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    /// `ok`, `degraded` or `unavailable`.
    pub status: ReadinessStatus,
    /// The checks.
    pub checks: Vec<DependencyCheck>,
}

impl Readiness {
    /// Aggregates checks: a failing critical check makes the service `unavailable`, a failing
    /// non-critical one `degraded`.
    #[must_use]
    pub fn from_checks(checks: Vec<DependencyCheck>) -> Self {
        let failing = |critical: bool| {
            checks
                .iter()
                .any(|check| check.critical == critical && check.status != DependencyStatus::Ok)
        };
        let status = if failing(true) {
            ReadinessStatus::Unavailable
        } else if failing(false) {
            ReadinessStatus::Degraded
        } else {
            ReadinessStatus::Ok
        };
        Self { status, checks }
    }
}

/// The readiness check.
#[derive(Clone)]
pub struct HealthService {
    shared: Arc<Shared>,
}

impl fmt::Debug for HealthService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthService").finish_non_exhaustive()
    }
}

fn millis(latency: Duration) -> u64 {
    u64::try_from(latency.as_millis()).unwrap_or(u64::MAX)
}

fn ok(name: &'static str, critical: bool, latency: Duration) -> DependencyCheck {
    DependencyCheck {
        name,
        status: DependencyStatus::Ok,
        critical,
        latency_ms: Some(millis(latency)),
        detectors: None,
        error: None,
    }
}

fn failed(name: &'static str, critical: bool, error: &'static str) -> DependencyCheck {
    DependencyCheck {
        name,
        status: DependencyStatus::Unavailable,
        critical,
        latency_ms: None,
        detectors: None,
        error: Some(error),
    }
}

/// The check of a store or Redis ping, bounded by [`DEPENDENCY_TIMEOUT`].
fn ping_check(
    name: &'static str,
    critical: bool,
    result: Result<Result<Duration, StoreError>, tokio::time::error::Elapsed>,
) -> DependencyCheck {
    match result {
        Ok(Ok(latency)) => ok(name, critical, latency),
        Ok(Err(StoreError::Unavailable)) => failed(name, critical, "unreachable"),
        Ok(Err(_)) => failed(name, critical, "error"),
        Err(_) => failed(name, critical, "timeout"),
    }
}

async fn probe_check(probe: &Arc<dyn ProviderProbe>) -> DependencyCheck {
    let name = probe.name();
    match tokio::time::timeout(PROBE_TIMEOUT, probe.probe()).await {
        Err(_) => failed(name, false, "timeout"),
        Ok(report) => match report.outcome {
            ProbeOutcome::Ok { detectors } => DependencyCheck {
                detectors: Some(detectors),
                latency_ms: report.latency.map(millis),
                ..ok(name, false, Duration::ZERO)
            },
            ProbeOutcome::Failed(error) => DependencyCheck {
                latency_ms: report.latency.map(millis),
                ..failed(name, false, error.as_str())
            },
        },
    }
}

impl HealthService {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Checks every dependency concurrently, each within its bound:
    ///
    /// * `postgres` (critical): `SELECT 1`;
    /// * `redis` (non-critical): `PING`, or `unavailable` with `not_configured` when no rate
    ///   limiter is configured;
    /// * each provider probe (non-critical), reporting `detectors` on success or its
    ///   `error`.
    pub async fn readiness(&self) -> Readiness {
        let postgres = async {
            ping_check(
                POSTGRES,
                true,
                tokio::time::timeout(DEPENDENCY_TIMEOUT, self.shared.store.ping()).await,
            )
        };
        let redis = async {
            match &self.shared.rate_limiter {
                None => failed(REDIS, false, "not_configured"),
                Some(limiter) => ping_check(
                    REDIS,
                    false,
                    tokio::time::timeout(DEPENDENCY_TIMEOUT, limiter.ping()).await,
                ),
            }
        };
        let probes = join_all(self.shared.probes.iter().map(probe_check));
        let (postgres, redis, probes) = tokio::join!(postgres, redis, probes);
        let mut checks = Vec::with_capacity(2 + probes.len());
        checks.push(postgres);
        checks.push(redis);
        checks.extend(probes);
        Readiness::from_checks(checks)
    }
}

#[cfg(test)]
mod tests {
    use truvia_engines::testing::StaticProbe;
    use truvia_engines::{ProbeError, ProbeReport};

    use super::*;
    use crate::test_support;

    #[test]
    fn statuses_aggregate_by_criticality() {
        let all_ok = Readiness::from_checks(vec![
            ok(POSTGRES, true, Duration::from_millis(2)),
            ok(REDIS, false, Duration::from_millis(1)),
        ]);
        assert_eq!(all_ok.status, ReadinessStatus::Ok);
        assert!(all_ok.status.is_ready());
        assert_eq!(all_ok.checks[0].latency_ms, Some(2));

        let degraded = Readiness::from_checks(vec![
            ok(POSTGRES, true, Duration::ZERO),
            failed(REDIS, false, "not_configured"),
        ]);
        assert_eq!(degraded.status, ReadinessStatus::Degraded);
        assert!(degraded.status.is_ready());

        let unavailable = Readiness::from_checks(vec![
            failed(POSTGRES, true, "timeout"),
            ok(REDIS, false, Duration::ZERO),
        ]);
        assert_eq!(unavailable.status, ReadinessStatus::Unavailable);
        assert!(!unavailable.status.is_ready());
        assert_eq!(unavailable.status.to_string(), "unavailable");
        assert_eq!(DependencyStatus::Unavailable.to_string(), "unavailable");
    }

    #[tokio::test]
    async fn an_unreachable_database_makes_the_service_unavailable() {
        let probe: Arc<dyn ProviderProbe> = Arc::new(StaticProbe::new(
            "inference",
            ProbeReport::ok(3, Some(Duration::from_millis(4))),
        ));
        let core = test_support::core(test_support::resolver(), vec![probe]);
        let readiness = core.health.readiness().await;
        assert_eq!(readiness.status, ReadinessStatus::Unavailable);
        let names: Vec<_> = readiness.checks.iter().map(|check| check.name).collect();
        assert_eq!(names, ["postgres", "redis", "inference"]);
        let postgres = readiness.checks[0];
        assert!(postgres.critical);
        assert_eq!(postgres.status, DependencyStatus::Unavailable);
        assert!(matches!(postgres.error, Some("timeout" | "unreachable")));
        assert_eq!(postgres.latency_ms, None);
        let redis = readiness.checks[1];
        assert_eq!(redis.error, Some("not_configured"));
        assert!(!redis.critical);
        let inference = readiness.checks[2];
        assert_eq!(inference.status, DependencyStatus::Ok);
        assert_eq!(inference.detectors, Some(3));
        assert_eq!(inference.latency_ms, Some(4));
    }

    #[tokio::test]
    async fn failed_probes_report_their_error() {
        let probe: Arc<dyn ProviderProbe> = Arc::new(StaticProbe::new(
            "inference",
            ProbeReport::failed(ProbeError::Unreachable, None),
        ));
        let check = probe_check(&probe).await;
        assert_eq!(check.status, DependencyStatus::Unavailable);
        assert_eq!(check.error, Some("unreachable"));
        assert_eq!(check.latency_ms, None);
        assert_eq!(check.detectors, None);
        assert!(!check.critical);
    }
}
