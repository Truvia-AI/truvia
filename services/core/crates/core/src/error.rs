//! The use-case error (docs/architecture.md §3.2, §11).

use std::time::Duration;

use truvia_domain::errors::FieldError;
use truvia_domain::session::SessionStatus;
use truvia_store::StoreError;

/// The dependency named by [`CoreError::Unavailable`] when PostgreSQL cannot serve requests.
pub const DATABASE: &str = "database";

/// Why a use case failed.
///
/// Each variant maps 1:1 onto a problem code of docs/architecture.md §11, which truvia-api
/// renders as problem+json:
///
/// | Variant | HTTP | `code` |
/// |---|---|---|
/// | [`CoreError::Unauthenticated`] | 401 | `unauthenticated` |
/// | [`CoreError::NotFound`] | 404 | `not_found` |
/// | [`CoreError::InvalidState`] | 409 | `invalid_state` |
/// | [`CoreError::Validation`] | 422 | `validation_failed` |
/// | [`CoreError::RateLimited`] | 429 | `rate_limited` (with `Retry-After`) |
/// | [`CoreError::Unavailable`] | 503 | `service_unavailable` |
/// | [`CoreError::Internal`] | 500 | `internal_error` |
///
/// Values never embed submitted input, credentials or personal data, so they may be logged.
/// The texts of `Unavailable` and `Internal` are for logs only; the API must not return them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    /// Missing, malformed, unknown, revoked or expired credential, suspended tenant,
    /// environment mismatch, or a principal of the wrong kind for the service. Deliberately
    /// generic: every authentication failure looks the same.
    #[error("unauthenticated")]
    Unauthenticated,
    /// No such resource in the principal's project. Resources of other projects and tenants,
    /// and redacted or purged sessions, are reported exactly like unknown ids.
    #[error("not found")]
    NotFound,
    /// The lifecycle event is not allowed in the session's current status.
    #[error("invalid state: the session is {current}")]
    InvalidState {
        /// The session's status after lazy expiry and recovery.
        current: SessionStatus,
    },
    /// One or more fields are invalid. Messages describe the rule and never echo the value.
    #[error("validation failed")]
    Validation(Vec<FieldError>),
    /// Over the rate limit; retry after `retry_after` (rounded up to whole seconds for the
    /// `Retry-After` header).
    #[error("rate limited")]
    RateLimited {
        /// Time until the current window resets.
        retry_after: Duration,
    },
    /// A required dependency (e.g. [`DATABASE`]) is unreachable, overloaded or too slow.
    #[error("{0} unavailable")]
    Unavailable(&'static str),
    /// An unexpected failure. The text holds only ids, codes and rule names.
    #[error("internal error: {0}")]
    Internal(String),
}

impl CoreError {
    /// The problem `code` of docs/architecture.md §11.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::NotFound => "not_found",
            Self::InvalidState { .. } => "invalid_state",
            Self::Validation(_) => "validation_failed",
            Self::RateLimited { .. } => "rate_limited",
            Self::Unavailable(_) => "service_unavailable",
            Self::Internal(_) => "internal_error",
        }
    }

    /// The HTTP status of docs/architecture.md §11.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::NotFound => 404,
            Self::InvalidState { .. } => 409,
            Self::Validation(_) => 422,
            Self::RateLimited { .. } => 429,
            Self::Unavailable(_) => 503,
            Self::Internal(_) => 500,
        }
    }

    /// A validation error with a single field error.
    pub(crate) fn field(error: FieldError) -> Self {
        Self::Validation(vec![error])
    }
}

impl From<StoreError> for CoreError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::NotFound,
            StoreError::Unavailable => Self::Unavailable(DATABASE),
            // Every uniqueness or write-once rule the use cases can reach is ruled out by
            // construction (random ids and tokens, conditional transitions), so a conflict
            // is a bug.
            StoreError::Conflict(code) => Self::Internal(format!("unexpected conflict: {code}")),
            StoreError::Internal(text) => Self::Internal(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::errors::FieldErrorCode;

    use super::*;

    #[test]
    fn variants_map_onto_the_documented_problem_codes() {
        let cases = [
            (CoreError::Unauthenticated, "unauthenticated", 401),
            (CoreError::NotFound, "not_found", 404),
            (
                CoreError::InvalidState {
                    current: SessionStatus::Expired,
                },
                "invalid_state",
                409,
            ),
            (
                CoreError::field(FieldError::new(
                    "name",
                    FieldErrorCode::Required,
                    "is required",
                )),
                "validation_failed",
                422,
            ),
            (
                CoreError::RateLimited {
                    retry_after: Duration::from_secs(3),
                },
                "rate_limited",
                429,
            ),
            (CoreError::Unavailable(DATABASE), "service_unavailable", 503),
            (CoreError::Internal("x".into()), "internal_error", 500),
        ];
        for (error, code, status) in cases {
            assert_eq!(error.code(), code);
            assert_eq!(error.http_status(), status);
        }
    }

    #[test]
    fn store_errors_are_mapped() {
        assert_eq!(CoreError::from(StoreError::NotFound), CoreError::NotFound);
        assert_eq!(
            CoreError::from(StoreError::Unavailable),
            CoreError::Unavailable(DATABASE)
        );
        assert_eq!(
            CoreError::from(StoreError::Conflict("check_already_finished")),
            CoreError::Internal("unexpected conflict: check_already_finished".into())
        );
        assert_eq!(
            CoreError::from(StoreError::Internal("sqlstate 42P01".into())),
            CoreError::Internal("sqlstate 42P01".into())
        );
    }

    #[test]
    fn invalid_state_names_the_status() {
        let error = CoreError::InvalidState {
            current: SessionStatus::Canceled,
        };
        assert_eq!(error.to_string(), "invalid state: the session is canceled");
    }
}
