//! State shared by every service, and small helpers used across use cases.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use truvia_domain::audit::{AuditActor, AuditMetadata, AuditTarget};
use truvia_domain::credentials::CredentialHasher;
use truvia_engines::{
    Availability, EngineResolver, Orchestrator, ProviderProbe, VerificationEngine,
};
use truvia_store::audit::{self, NewAuditEvent};
use truvia_store::outbox::{self, NewOutboxEvent};
use truvia_store::sessions::Session;
use truvia_store::{RateLimiter, Store, StoreError, TenantTx};

use crate::config::ValidSettings;
use crate::principal::RequestCtx;

/// How long an engine's availability may take before it counts as unavailable. Availability
/// is informational (the orchestrator does not consult it), so a slow provider must not slow
/// down the hosted page or `GET /v1/engines` by more than this.
/// It must stay above the inference client's connect and detectors timeouts (1.5 s), so an
/// uncontended refresh ends through the client's own timeout and its failure is cached.
pub(crate) const AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(2);

/// Everything the services share. Built once by [`crate::Core::new`].
pub(crate) struct Shared {
    pub(crate) store: Store,
    pub(crate) rate_limiter: Option<RateLimiter>,
    pub(crate) resolver: Arc<dyn EngineResolver>,
    pub(crate) orchestrator: Orchestrator,
    pub(crate) probes: Vec<Arc<dyn ProviderProbe>>,
    pub(crate) hasher: CredentialHasher,
    pub(crate) settings: ValidSettings,
    /// Counts requests let through without a rate-limit decision and throttles their
    /// warnings (§9).
    pub(crate) fail_open: FailOpen,
}

/// Appends an audit event in the transaction's tenant.
pub(crate) async fn audit(
    tx: &mut TenantTx<'_>,
    actor: AuditActor,
    target: AuditTarget,
    metadata: AuditMetadata,
    ctx: &RequestCtx,
) -> Result<(), StoreError> {
    audit::insert(
        tx,
        &NewAuditEvent {
            actor,
            target,
            request_id: Some(ctx.request_id),
            metadata,
        },
    )
    .await
    .map(|_| ())
}

/// Inserts the outbox event of a session that just entered its current status (`completed`,
/// `canceled` or `expired`). The payload is thin: `{session_id, project_id, status}`.
pub(crate) async fn outbox_for(tx: &mut TenantTx<'_>, session: &Session) -> Result<(), StoreError> {
    match NewOutboxEvent::for_session(session) {
        Some(event) => outbox::insert(tx, &event).await.map(|_| ()),
        None => Ok(()),
    }
}

/// An engine's availability: `unavailable` when no engine is bound, when the engine reports
/// it, or when it does not answer within [`AVAILABILITY_TIMEOUT`].
pub(crate) async fn availability_of(engine: Option<&Arc<dyn VerificationEngine>>) -> Availability {
    match engine {
        None => Availability::Unavailable,
        Some(engine) => tokio::time::timeout(AVAILABILITY_TIMEOUT, engine.availability())
            .await
            .unwrap_or(Availability::Unavailable),
    }
}

/// Why a request was let through without a rate-limit decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailOpenCause {
    /// No rate limiter is configured (`TRUVIA_REDIS_URL` unset outside production).
    NoLimiter,
    /// The rate limiter failed or timed out (Redis unreachable, overloaded or erroring).
    LimiterError,
}

/// Fail-open accounting (§9: "logged and counted"): a cumulative count of requests let
/// through without a rate-limit decision, and a per-cause throttle so each cause is logged
/// at most once per interval however many requests fail open.
pub(crate) struct FailOpen {
    total: AtomicU64,
    no_limiter: LogThrottle,
    limiter_error: LogThrottle,
}

impl FailOpen {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            total: AtomicU64::new(0),
            no_limiter: LogThrottle::new(interval),
            limiter_error: LogThrottle::new(interval),
        }
    }

    /// Counts one fail-open request. Returns the cumulative count (`fail_open_total`) when
    /// the warning for `cause` may be logged now, `None` while it is throttled.
    pub(crate) fn record(&self, cause: FailOpenCause) -> Option<u64> {
        let total = self.total.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let throttle = match cause {
            FailOpenCause::NoLimiter => &self.no_limiter,
            FailOpenCause::LimiterError => &self.limiter_error,
        };
        throttle.ready().then_some(total)
    }

    /// How many requests failed open since start.
    #[cfg(test)]
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

/// Lets an event through at most once per interval, so a condition that holds for every
/// request (such as a missing rate limiter) is logged without flooding the log.
pub(crate) struct LogThrottle {
    started: Instant,
    interval_secs: u64,
    next_secs: AtomicU64,
}

impl LogThrottle {
    pub(crate) fn new(interval: Duration) -> Self {
        Self {
            started: Instant::now(),
            interval_secs: interval.as_secs().max(1),
            next_secs: AtomicU64::new(0),
        }
    }

    /// Whether the event may be logged now. True for the first call and then at most once
    /// per interval, across threads.
    pub(crate) fn ready(&self) -> bool {
        let now = self.started.elapsed().as_secs();
        let next = self.next_secs.load(Ordering::Relaxed);
        now >= next
            && self
                .next_secs
                .compare_exchange(
                    next,
                    now.saturating_add(self.interval_secs),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::engine::EngineKind;
    use truvia_engines::testing::MockEngine;

    use super::*;

    #[test]
    fn the_throttle_lets_one_event_through_per_interval() {
        let throttle = LogThrottle::new(Duration::from_secs(60));
        assert!(throttle.ready());
        assert!(!throttle.ready());
        assert!(!throttle.ready());
    }

    #[test]
    fn fail_open_is_counted_every_time_and_logged_once_per_interval_per_cause() {
        let fail_open = FailOpen::new(Duration::from_secs(60));
        assert_eq!(fail_open.record(FailOpenCause::NoLimiter), Some(1));
        for _ in 0..4 {
            assert_eq!(fail_open.record(FailOpenCause::NoLimiter), None);
        }
        // Another cause has its own throttle; the count is cumulative across causes.
        assert_eq!(fail_open.record(FailOpenCause::LimiterError), Some(6));
        assert_eq!(fail_open.record(FailOpenCause::LimiterError), None);
        assert_eq!(fail_open.total(), 7);
    }

    #[tokio::test]
    async fn availability_defaults_to_unavailable() {
        assert_eq!(availability_of(None).await, Availability::Unavailable);
        let available: Arc<dyn VerificationEngine> =
            Arc::new(MockEngine::new(EngineKind::FaceLiveness));
        assert_eq!(
            availability_of(Some(&available)).await,
            Availability::Available
        );
        let down: Arc<dyn VerificationEngine> = Arc::new(
            MockEngine::new(EngineKind::Voice).with_availability(Availability::Unavailable),
        );
        assert_eq!(
            availability_of(Some(&down)).await,
            Availability::Unavailable
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_availability_counts_as_unavailable() {
        struct Slow(truvia_engines::EngineDescriptor);

        #[truvia_engines::async_trait]
        impl VerificationEngine for Slow {
            fn descriptor(&self) -> &truvia_engines::EngineDescriptor {
                &self.0
            }

            async fn availability(&self) -> Availability {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Availability::Available
            }

            async fn evaluate(
                &self,
                _request: truvia_engines::EngineRequest,
            ) -> Result<truvia_engines::EngineAssessment, truvia_engines::EngineError> {
                Err(truvia_engines::EngineError::Unavailable)
            }
        }

        let descriptor = MockEngine::new(EngineKind::Document).descriptor().clone();
        let slow: Arc<dyn VerificationEngine> = Arc::new(Slow(descriptor));
        assert_eq!(
            availability_of(Some(&slow)).await,
            Availability::Unavailable
        );
    }
}
