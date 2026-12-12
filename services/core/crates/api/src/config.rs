//! HTTP settings for [`crate::router`].

use std::time::Duration;

/// HTTP settings (docs/architecture.md §9, §11, §13). truvia-server builds them from
/// `TRUVIA_HTTP_REQUEST_TIMEOUT_MS` and its own version; the defaults match the documented
/// defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    /// The largest accepted request body, in bytes. Larger bodies get `413
    /// payload_too_large`. Default [`HttpConfig::DEFAULT_BODY_LIMIT`] (64 KiB).
    pub body_limit: usize,
    /// How long a request may take before it is answered with `408 request_timeout`. It must
    /// exceed the processing timeout, so a completion normally finishes in time; a
    /// completion that is cut off still finishes in the background. Default
    /// [`HttpConfig::DEFAULT_REQUEST_TIMEOUT`] (45 s).
    pub request_timeout: Duration,
    /// The `service` reported by `/health/live` and `/health/ready`. Default
    /// [`HttpConfig::DEFAULT_SERVICE`].
    pub service: String,
    /// The `version` reported by `/health/live` and `/health/ready`.
    pub version: String,
}

impl HttpConfig {
    /// The JSON body limit of docs/architecture.md §9.
    pub const DEFAULT_BODY_LIMIT: usize = 64 * 1024;
    /// The default of `TRUVIA_HTTP_REQUEST_TIMEOUT_MS`.
    pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(45_000);
    /// The service name in health responses.
    pub const DEFAULT_SERVICE: &'static str = "core-api";

    /// The defaults, with this request timeout and version.
    #[must_use]
    pub fn new(request_timeout: Duration, version: impl Into<String>) -> Self {
        Self {
            body_limit: Self::DEFAULT_BODY_LIMIT,
            request_timeout,
            service: Self::DEFAULT_SERVICE.to_owned(),
            version: version.into(),
        }
    }
}

impl Default for HttpConfig {
    /// 64 KiB, 45 s, `core-api` and this crate's version.
    fn default() -> Self {
        Self::new(Self::DEFAULT_REQUEST_TIMEOUT, env!("CARGO_PKG_VERSION"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_documentation() {
        let config = HttpConfig::default();
        assert_eq!(config.body_limit, 65_536);
        assert_eq!(config.request_timeout, Duration::from_secs(45));
        assert_eq!(config.service, "core-api");
        assert_eq!(config.version, env!("CARGO_PKG_VERSION"));
        let custom = HttpConfig::new(Duration::from_secs(5), "9.9.9");
        assert_eq!(custom.request_timeout, Duration::from_secs(5));
        assert_eq!(custom.version, "9.9.9");
        assert_eq!(custom.body_limit, HttpConfig::DEFAULT_BODY_LIMIT);
    }
}
