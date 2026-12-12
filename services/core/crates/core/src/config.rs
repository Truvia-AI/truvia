//! Construction inputs of [`crate::Core`] (docs/architecture.md §5.6, §9, §13).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use truvia_domain::credentials::Pepper;
use truvia_engines::{EngineResolver, Orchestrator, ProviderProbe};
use truvia_store::{RateLimiter, Store};
use url::Url;

/// The fixed rate-limit window: limits are per minute (docs/api/v1.md "Rate limits").
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// The largest accepted processing timeout. Larger values are certainly a misconfiguration
/// (the HTTP request timeout must exceed the processing timeout).
pub const MAX_PROCESSING_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// What the Core is built from. truvia-server builds each part from its configuration.
#[derive(Clone)]
pub struct CoreDeps {
    /// The PostgreSQL store (pool connecting as `truvia_app`).
    pub store: Store,
    /// The Redis rate limiter, or `None` when `TRUVIA_REDIS_URL` is not configured. Without
    /// one, rate limiting is skipped (fail open) and readiness reports Redis as unavailable.
    pub rate_limiter: Option<RateLimiter>,
    /// Engine bindings (`TRUVIA_ENGINES`).
    pub resolver: Arc<dyn EngineResolver>,
    /// The orchestrator, with `TRUVIA_ENGINE_TIMEOUT_MS`.
    pub orchestrator: Orchestrator,
    /// Provider health probes for readiness (non-critical), e.g. the inference service.
    pub probes: Vec<Arc<dyn ProviderProbe>>,
    /// `TRUVIA_SECRET_PEPPER`; the credential hashing keys are derived from it once.
    pub pepper: Pepper,
}

impl fmt::Debug for CoreDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreDeps")
            .field("rate_limiter", &self.rate_limiter.is_some())
            .field("orchestrator", &self.orchestrator)
            .field("probes", &self.probes.len())
            .finish_non_exhaustive()
    }
}

/// The Core's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSettings {
    /// `TRUVIA_VERIFY_BASE_URL`, the public base URL of the hosted page:
    /// `client.url = {verify_base_url}/s/{client_token}`. An absolute `http`/`https` URL with
    /// a host and no credentials, query or fragment; a trailing `/` is ignored. Requiring
    /// `https` in production is the server's startup check.
    pub verify_base_url: String,
    /// `TRUVIA_PROCESSING_TIMEOUT_MS`: `processing_deadline = submitted_at + timeout`. Must
    /// exceed the orchestrator's engine timeout.
    pub processing_timeout: Duration,
    /// `TRUVIA_RATE_LIMIT_PER_MINUTE`: requests per API key per minute (default 600).
    pub api_key_rate_limit_per_minute: u32,
    /// `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE`: requests per client session per minute
    /// (default 120).
    pub client_rate_limit_per_minute: u32,
}

impl CoreSettings {
    /// Default `TRUVIA_PROCESSING_TIMEOUT_MS` (30 s).
    pub const DEFAULT_PROCESSING_TIMEOUT: Duration = Duration::from_secs(30);
    /// Default `TRUVIA_RATE_LIMIT_PER_MINUTE`.
    pub const DEFAULT_API_KEY_RATE_LIMIT_PER_MINUTE: u32 = 600;
    /// Default `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE`.
    pub const DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE: u32 = 120;

    /// Settings with the documented defaults and the given verify base URL.
    #[must_use]
    pub fn new(verify_base_url: impl Into<String>) -> Self {
        Self {
            verify_base_url: verify_base_url.into(),
            processing_timeout: Self::DEFAULT_PROCESSING_TIMEOUT,
            api_key_rate_limit_per_minute: Self::DEFAULT_API_KEY_RATE_LIMIT_PER_MINUTE,
            client_rate_limit_per_minute: Self::DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE,
        }
    }
}

/// The settings are unusable. Messages name the variable and never echo its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoreConfigError {
    /// The verify base URL is not an absolute `http`/`https` URL with a host and without
    /// credentials, query or fragment.
    #[error(
        "TRUVIA_VERIFY_BASE_URL must be an absolute http(s) URL with a host and without \
         credentials, query or fragment"
    )]
    InvalidVerifyBaseUrl,
    /// The processing timeout does not exceed the engine timeout, or exceeds one day.
    #[error(
        "TRUVIA_PROCESSING_TIMEOUT_MS must exceed TRUVIA_ENGINE_TIMEOUT_MS and be at most one day"
    )]
    InvalidProcessingTimeout,
    /// A rate limit is zero.
    #[error(
        "TRUVIA_RATE_LIMIT_PER_MINUTE and TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE must be at least 1"
    )]
    InvalidRateLimit,
}

/// Settings after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidSettings {
    /// Normalized, without a trailing `/`.
    pub(crate) verify_base_url: String,
    pub(crate) processing_timeout: Duration,
    pub(crate) api_key_rate_limit: u32,
    pub(crate) client_rate_limit: u32,
}

impl ValidSettings {
    /// Validates `settings` against the orchestrator's engine timeout.
    pub(crate) fn new(
        settings: &CoreSettings,
        engine_timeout: Duration,
    ) -> Result<Self, CoreConfigError> {
        let verify_base_url = normalize_base_url(&settings.verify_base_url)?;
        if settings.processing_timeout <= engine_timeout
            || settings.processing_timeout > MAX_PROCESSING_TIMEOUT
        {
            return Err(CoreConfigError::InvalidProcessingTimeout);
        }
        if settings.api_key_rate_limit_per_minute == 0 || settings.client_rate_limit_per_minute == 0
        {
            return Err(CoreConfigError::InvalidRateLimit);
        }
        Ok(Self {
            verify_base_url,
            processing_timeout: settings.processing_timeout,
            api_key_rate_limit: settings.api_key_rate_limit_per_minute,
            client_rate_limit: settings.client_rate_limit_per_minute,
        })
    }

    /// `{verify_base_url}/s/{token}`.
    pub(crate) fn client_url(&self, token: &str) -> String {
        format!("{}/s/{token}", self.verify_base_url)
    }
}

fn normalize_base_url(value: &str) -> Result<String, CoreConfigError> {
    let url = Url::parse(value.trim()).map_err(|_| CoreConfigError::InvalidVerifyBaseUrl)?;
    let acceptable = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some_and(|host| !host.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    if !acceptable {
        return Err(CoreConfigError::InvalidVerifyBaseUrl);
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENGINE_TIMEOUT: Duration = Duration::from_secs(10);

    fn settings(url: &str) -> CoreSettings {
        CoreSettings::new(url)
    }

    #[test]
    fn defaults_are_documented_values() {
        let defaults = settings("http://localhost:3001");
        assert_eq!(defaults.processing_timeout, Duration::from_secs(30));
        assert_eq!(defaults.api_key_rate_limit_per_minute, 600);
        assert_eq!(defaults.client_rate_limit_per_minute, 120);
    }

    #[test]
    fn base_urls_are_normalized() {
        for (input, expected) in [
            ("http://localhost:3001", "http://localhost:3001"),
            ("http://localhost:3001/", "http://localhost:3001"),
            ("https://verify.example.com", "https://verify.example.com"),
            ("https://example.com/verify/", "https://example.com/verify"),
            (" https://Example.COM ", "https://example.com"),
        ] {
            let valid = ValidSettings::new(&settings(input), ENGINE_TIMEOUT).unwrap();
            assert_eq!(valid.verify_base_url, expected, "{input}");
        }
        let valid =
            ValidSettings::new(&settings("http://localhost:3001/"), ENGINE_TIMEOUT).unwrap();
        assert_eq!(
            valid.client_url("tvcs_abc"),
            "http://localhost:3001/s/tvcs_abc"
        );
    }

    #[test]
    fn unusable_base_urls_are_rejected_without_echo() {
        for input in [
            "",
            "localhost:3001",
            "/relative",
            "ftp://example.com",
            "https://user:secret@example.com",
            "https://example.com/?q=1",
            "https://example.com/#frag",
            "mailto:someone@example.com",
            "file:///etc/passwd",
        ] {
            let error = ValidSettings::new(&settings(input), ENGINE_TIMEOUT).unwrap_err();
            assert_eq!(error, CoreConfigError::InvalidVerifyBaseUrl, "{input}");
            assert!(!error.to_string().contains("secret"));
        }
    }

    #[test]
    fn the_processing_timeout_must_exceed_the_engine_timeout() {
        let mut equal = settings("http://localhost:3001");
        equal.processing_timeout = ENGINE_TIMEOUT;
        assert_eq!(
            ValidSettings::new(&equal, ENGINE_TIMEOUT),
            Err(CoreConfigError::InvalidProcessingTimeout)
        );
        let mut huge = settings("http://localhost:3001");
        huge.processing_timeout = MAX_PROCESSING_TIMEOUT + Duration::from_secs(1);
        assert_eq!(
            ValidSettings::new(&huge, ENGINE_TIMEOUT),
            Err(CoreConfigError::InvalidProcessingTimeout)
        );
        let mut fine = settings("http://localhost:3001");
        fine.processing_timeout = ENGINE_TIMEOUT + Duration::from_millis(1);
        assert!(ValidSettings::new(&fine, ENGINE_TIMEOUT).is_ok());
    }

    #[test]
    fn rate_limits_must_be_positive() {
        let mut zero = settings("http://localhost:3001");
        zero.client_rate_limit_per_minute = 0;
        assert_eq!(
            ValidSettings::new(&zero, ENGINE_TIMEOUT),
            Err(CoreConfigError::InvalidRateLimit)
        );
        let mut zero = settings("http://localhost:3001");
        zero.api_key_rate_limit_per_minute = 0;
        assert_eq!(
            ValidSettings::new(&zero, ENGINE_TIMEOUT),
            Err(CoreConfigError::InvalidRateLimit)
        );
    }
}
