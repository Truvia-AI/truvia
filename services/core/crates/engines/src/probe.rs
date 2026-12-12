//! Provider health for the Core's readiness check (docs/architecture.md §11; docs/api/v1.md
//! `GET /health/ready`).
//!
//! `truvia-core` cannot depend on provider crates, so the abstraction lives here and each
//! provider implements it (the inference service: an authenticated `GET /v1/detectors` with a
//! 1.5 s timeout). Providers are non-critical: a failed probe makes readiness `degraded`, never
//! `unavailable`.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;

/// Checks one provider's health.
#[async_trait]
pub trait ProviderProbe: Send + Sync {
    /// The readiness check name, e.g. `inference`.
    fn name(&self) -> &'static str;

    /// Probes the provider once. Implementations bound their own duration.
    async fn probe(&self) -> ProbeReport;
}

/// The result of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeReport {
    /// What the probe found.
    pub outcome: ProbeOutcome,
    /// How long the provider took to answer; `None` when it did not answer (unreachable,
    /// timeout). Reported as `latency_ms`.
    pub latency: Option<Duration>,
}

impl ProbeReport {
    /// A successful probe.
    #[must_use]
    pub const fn ok(detectors: usize, latency: Option<Duration>) -> Self {
        Self {
            outcome: ProbeOutcome::Ok { detectors },
            latency,
        }
    }

    /// A failed probe.
    #[must_use]
    pub const fn failed(error: ProbeError, latency: Option<Duration>) -> Self {
        Self {
            outcome: ProbeOutcome::Failed(error),
            latency,
        }
    }

    /// Whether the probe succeeded.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self.outcome, ProbeOutcome::Ok { .. })
    }
}

/// What a probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The provider answered correctly. `detectors` is the number of detectors it offers,
    /// reported as `"detectors": <count>`.
    Ok {
        /// Number of detectors (implementations) the provider offers.
        detectors: usize,
    },
    /// The provider is not healthy.
    Failed(ProbeError),
}

/// Why a probe failed. [`ProbeError::as_str`] gives the `error` values of docs/api/v1.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeError {
    /// No connection could be made.
    Unreachable,
    /// The provider rejected the service credential (`401`).
    Unauthenticated,
    /// The provider did not answer in time.
    Timeout,
    /// Any other failure: an unexpected status, a malformed body or a broken transfer.
    BadResponse,
}

impl ProbeError {
    /// Every value, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::Unreachable,
        Self::Unauthenticated,
        Self::Timeout,
        Self::BadResponse,
    ];

    /// The wire value: `unreachable`, `unauthenticated`, `timeout` or `bad_response`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::Unauthenticated => "unauthenticated",
            Self::Timeout => "timeout",
            Self::BadResponse => "bad_response",
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ProbeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_use_the_documented_values() {
        let values: Vec<_> = ProbeError::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(
            values,
            ["unreachable", "unauthenticated", "timeout", "bad_response"]
        );
        assert_eq!(ProbeError::BadResponse.to_string(), "bad_response");
    }

    #[test]
    fn docs_list_exactly_these_values() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../docs/api/v1.md");
        let doc = std::fs::read_to_string(path).unwrap();
        // The sentence wraps; compare with whitespace collapsed.
        let doc = doc.split_whitespace().collect::<Vec<_>>().join(" ");
        let sentence = doc
            .split("On failure, `error` is ")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .unwrap();
        let documented: Vec<_> = sentence.split('`').skip(1).step_by(2).collect();
        let values: Vec<_> = ProbeError::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(documented, values);
    }

    #[test]
    fn reports_have_constructors() {
        let ok = ProbeReport::ok(3, Some(Duration::from_millis(4)));
        assert!(ok.is_ok());
        assert_eq!(ok.outcome, ProbeOutcome::Ok { detectors: 3 });
        let failed = ProbeReport::failed(ProbeError::Unreachable, None);
        assert!(!failed.is_ok());
        assert_eq!(
            failed.outcome,
            ProbeOutcome::Failed(ProbeError::Unreachable)
        );
        assert_eq!(failed.latency, None);
    }
}
