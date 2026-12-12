//! RFC 9457 problem details (docs/architecture.md §11) and the mapping of every error onto
//! them. Details are fixed sentences: they may name a parameter, never a submitted value.

use std::borrow::Cow;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use truvia_core::CoreError;
use truvia_domain::errors::FieldError;
use truvia_domain::session::SessionStatus;

/// The media type of every error response.
pub(crate) const PROBLEM_JSON: HeaderValue = HeaderValue::from_static("application/problem+json");

/// The problem codes of docs/architecture.md §11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProblemCode {
    InvalidRequest,
    Unauthenticated,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    RequestTimeout,
    InvalidState,
    PayloadTooLarge,
    UnsupportedMediaType,
    ValidationFailed,
    RateLimited,
    InternalError,
    ServiceUnavailable,
}

impl ProblemCode {
    /// The `code` (and the suffix of `type`).
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::RequestTimeout => "request_timeout",
            Self::InvalidState => "invalid_state",
            Self::PayloadTooLarge => "payload_too_large",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::ValidationFailed => "validation_failed",
            Self::RateLimited => "rate_limited",
            Self::InternalError => "internal_error",
            Self::ServiceUnavailable => "service_unavailable",
        }
    }

    /// The HTTP status the code is documented with.
    pub(crate) const fn status(self) -> StatusCode {
        match self {
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::InvalidState => StatusCode::CONFLICT,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::ValidationFailed => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::InvalidRequest => "Invalid request",
            Self::Unauthenticated => "Unauthenticated",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not found",
            Self::MethodNotAllowed => "Method not allowed",
            Self::RequestTimeout => "Request timeout",
            Self::InvalidState => "Invalid state",
            Self::PayloadTooLarge => "Payload too large",
            Self::UnsupportedMediaType => "Unsupported media type",
            Self::ValidationFailed => "Validation failed",
            Self::RateLimited => "Rate limited",
            Self::InternalError => "Internal error",
            Self::ServiceUnavailable => "Service unavailable",
        }
    }

    const fn default_detail(self) -> &'static str {
        match self {
            Self::InvalidRequest => "The request is malformed.",
            Self::Unauthenticated => "A valid credential is required.",
            Self::Forbidden => "The credential does not allow this operation.",
            Self::NotFound => "The requested resource does not exist.",
            Self::MethodNotAllowed => "The method is not allowed for this resource.",
            Self::RequestTimeout => "The request took longer than the server allows.",
            Self::InvalidState => "The resource is not in a state that allows this operation.",
            Self::PayloadTooLarge => "The request body exceeds the size limit.",
            Self::UnsupportedMediaType => "The request body must be JSON (application/json).",
            Self::ValidationFailed => "The request body contains invalid fields.",
            Self::RateLimited => "Too many requests. Retry after the Retry-After interval.",
            Self::InternalError => "An unexpected error occurred.",
            Self::ServiceUnavailable => "A required dependency is unavailable. Retry later.",
        }
    }

    /// The code for an error response that no handler produced (the router, a tower-http
    /// layer, an extractor).
    pub(crate) fn for_status(status: StatusCode) -> Self {
        match status {
            StatusCode::UNAUTHORIZED => Self::Unauthenticated,
            StatusCode::FORBIDDEN => Self::Forbidden,
            StatusCode::NOT_FOUND => Self::NotFound,
            StatusCode::METHOD_NOT_ALLOWED => Self::MethodNotAllowed,
            StatusCode::REQUEST_TIMEOUT => Self::RequestTimeout,
            StatusCode::CONFLICT => Self::InvalidState,
            StatusCode::PAYLOAD_TOO_LARGE => Self::PayloadTooLarge,
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::UnsupportedMediaType,
            StatusCode::UNPROCESSABLE_ENTITY => Self::ValidationFailed,
            StatusCode::TOO_MANY_REQUESTS => Self::RateLimited,
            StatusCode::SERVICE_UNAVAILABLE => Self::ServiceUnavailable,
            status if status.is_server_error() => Self::InternalError,
            _ => Self::InvalidRequest,
        }
    }
}

/// One entry of `errors[]`: `{field, code, message}`. Built from the Core's or the body
/// parser's [`FieldError`]s, which never echo submitted values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct FieldErrorDto {
    field: String,
    code: &'static str,
    message: String,
}

impl From<FieldError> for FieldErrorDto {
    fn from(error: FieldError) -> Self {
        Self {
            field: error.field,
            code: error.code.as_str(),
            message: error.message,
        }
    }
}

/// A problem document. It travels in the response extensions so the normalizing middleware
/// can render it with the request id.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Problem {
    #[serde(rename = "type")]
    problem_type: String,
    title: &'static str,
    status: u16,
    code: &'static str,
    detail: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    errors: Option<Vec<FieldErrorDto>>,
}

impl Problem {
    /// A problem with the code's documented status and default detail.
    pub(crate) fn new(code: ProblemCode) -> Self {
        Self::with_status(code, code.status())
    }

    /// A problem for an error response produced outside the handlers, keeping its status.
    pub(crate) fn for_status(status: StatusCode) -> Self {
        Self::with_status(ProblemCode::for_status(status), status)
    }

    fn with_status(code: ProblemCode, status: StatusCode) -> Self {
        Self {
            problem_type: format!("urn:truvia:problem:{}", code.as_str()),
            title: code.title(),
            status: status.as_u16(),
            code: code.as_str(),
            detail: Cow::Borrowed(code.default_detail()),
            request_id: None,
            errors: (code == ProblemCode::ValidationFailed).then(Vec::new),
        }
    }

    fn detail(mut self, detail: impl Into<Cow<'static, str>>) -> Self {
        self.detail = detail.into();
        self
    }

    fn errors(mut self, errors: Vec<FieldError>) -> Self {
        self.errors = Some(errors.into_iter().map(FieldErrorDto::from).collect());
        self
    }

    /// The `code`, for logs.
    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }

    /// The HTTP status.
    pub(crate) const fn status(&self) -> u16 {
        self.status
    }

    /// Sets `request_id`.
    pub(crate) fn set_request_id(&mut self, request_id: String) {
        self.request_id = Some(request_id);
    }

    /// The serialized document.
    pub(crate) fn to_body(&self) -> Body {
        // Serializing this struct cannot fail (string keys, no maps, no floats); the fallback
        // keeps the response a well-formed problem anyway.
        serde_json::to_vec(self).map_or_else(
            |_| {
                Body::from(
                    r#"{"type":"urn:truvia:problem:internal_error","title":"Internal error","status":500,"code":"internal_error","detail":"An unexpected error occurred."}"#,
                )
            },
            Body::from,
        )
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = Response::new(self.to_body());
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, PROBLEM_JSON);
        response.extensions_mut().insert(self);
        response
    }
}

/// Every error a handler, an extractor or the authentication middleware returns.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ApiError {
    /// 400. The detail is a fixed sentence (it may name the parameter, never its value).
    InvalidRequest(&'static str),
    /// 401, always the same problem, with `WWW-Authenticate: Bearer`.
    Unauthenticated,
    /// 404.
    NotFound,
    /// 405 (the router keeps the `Allow` header).
    MethodNotAllowed,
    /// 409, naming the session's current status.
    InvalidState(SessionStatus),
    /// 413.
    PayloadTooLarge,
    /// 415.
    UnsupportedMediaType,
    /// 422 with `errors[]`.
    Validation(Vec<FieldError>),
    /// 429 with `Retry-After`.
    RateLimited(Duration),
    /// 500. Details only in the logs.
    Internal,
    /// 503. Which dependency failed is logged, not returned.
    Unavailable,
}

impl From<CoreError> for ApiError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Unauthenticated => Self::Unauthenticated,
            CoreError::NotFound => Self::NotFound,
            CoreError::InvalidState { current } => Self::InvalidState(current),
            CoreError::Validation(errors) => Self::Validation(errors),
            CoreError::RateLimited { retry_after } => Self::RateLimited(retry_after),
            CoreError::Unavailable(dependency) => {
                tracing::warn!(dependency, "dependency unavailable");
                Self::Unavailable
            }
            CoreError::Internal(error) => {
                // The Core's text is value-free (SQLSTATE or constraint names at most).
                tracing::error!(%error, "internal error");
                Self::Internal
            }
        }
    }
}

/// `Retry-After` in whole seconds: the remaining time rounded up, at least 1.
pub(crate) fn retry_after_secs(retry_after: Duration) -> u64 {
    let secs = retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0));
    secs.max(1)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let problem = match &self {
            Self::InvalidRequest(detail) => {
                Problem::new(ProblemCode::InvalidRequest).detail(*detail)
            }
            Self::Unauthenticated => Problem::new(ProblemCode::Unauthenticated),
            Self::NotFound => Problem::new(ProblemCode::NotFound),
            Self::MethodNotAllowed => Problem::new(ProblemCode::MethodNotAllowed),
            Self::InvalidState(current) => Problem::new(ProblemCode::InvalidState).detail(format!(
                "The session is {current}; this operation is not allowed in that state."
            )),
            Self::PayloadTooLarge => Problem::new(ProblemCode::PayloadTooLarge),
            Self::UnsupportedMediaType => Problem::new(ProblemCode::UnsupportedMediaType),
            Self::Validation(errors) => {
                Problem::new(ProblemCode::ValidationFailed).errors(errors.clone())
            }
            Self::RateLimited(_) => Problem::new(ProblemCode::RateLimited),
            Self::Internal => Problem::new(ProblemCode::InternalError),
            Self::Unavailable => Problem::new(ProblemCode::ServiceUnavailable),
        };
        let mut response = problem.into_response();
        match self {
            Self::Unauthenticated => {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            Self::RateLimited(retry_after) => {
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    HeaderValue::from(retry_after_secs(retry_after)),
                );
            }
            _ => {}
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use truvia_core::DATABASE;
    use truvia_domain::errors::FieldErrorCode;

    use super::*;

    fn body(problem: &Problem) -> Value {
        serde_json::to_value(problem).unwrap()
    }

    #[test]
    fn every_code_has_its_documented_status() {
        let table = [
            (ProblemCode::InvalidRequest, 400, "invalid_request"),
            (ProblemCode::Unauthenticated, 401, "unauthenticated"),
            (ProblemCode::Forbidden, 403, "forbidden"),
            (ProblemCode::NotFound, 404, "not_found"),
            (ProblemCode::MethodNotAllowed, 405, "method_not_allowed"),
            (ProblemCode::RequestTimeout, 408, "request_timeout"),
            (ProblemCode::InvalidState, 409, "invalid_state"),
            (ProblemCode::PayloadTooLarge, 413, "payload_too_large"),
            (
                ProblemCode::UnsupportedMediaType,
                415,
                "unsupported_media_type",
            ),
            (ProblemCode::ValidationFailed, 422, "validation_failed"),
            (ProblemCode::RateLimited, 429, "rate_limited"),
            (ProblemCode::InternalError, 500, "internal_error"),
            (ProblemCode::ServiceUnavailable, 503, "service_unavailable"),
        ];
        for (code, status, name) in table {
            assert_eq!(code.status().as_u16(), status);
            assert_eq!(code.as_str(), name);
            assert_eq!(ProblemCode::for_status(code.status()), code);
            let problem = body(&Problem::new(code));
            assert_eq!(problem["type"], format!("urn:truvia:problem:{name}"));
            assert_eq!(problem["status"], status);
            assert_eq!(problem["code"], name);
            assert!(problem["title"].as_str().is_some_and(|t| !t.is_empty()));
            assert!(problem["detail"].as_str().is_some_and(|d| !d.is_empty()));
            // errors[] only for 422.
            assert_eq!(problem.get("errors").is_some(), status == 422, "{name}");
        }
    }

    #[test]
    fn statuses_without_a_documented_code_are_mapped_generically() {
        assert_eq!(
            ProblemCode::for_status(StatusCode::BAD_GATEWAY),
            ProblemCode::InternalError
        );
        assert_eq!(
            ProblemCode::for_status(StatusCode::LENGTH_REQUIRED),
            ProblemCode::InvalidRequest
        );
        let problem = Problem::for_status(StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(problem.status(), 504);
        assert_eq!(problem.code(), "internal_error");
    }

    #[test]
    fn core_errors_map_one_to_one() {
        let cases = [
            (CoreError::Unauthenticated, 401, "unauthenticated"),
            (CoreError::NotFound, 404, "not_found"),
            (
                CoreError::InvalidState {
                    current: SessionStatus::Expired,
                },
                409,
                "invalid_state",
            ),
            (CoreError::Validation(Vec::new()), 422, "validation_failed"),
            (
                CoreError::RateLimited {
                    retry_after: Duration::from_millis(1),
                },
                429,
                "rate_limited",
            ),
            (CoreError::Unavailable(DATABASE), 503, "service_unavailable"),
            (
                CoreError::Internal("sqlstate 42P01".into()),
                500,
                "internal_error",
            ),
        ];
        for (error, status, code) in cases {
            assert_eq!(error.http_status(), status);
            assert_eq!(error.code(), code);
            let response = ApiError::from(error).into_response();
            assert_eq!(response.status().as_u16(), status);
            let problem = response.extensions().get::<Problem>().unwrap();
            assert_eq!(problem.code(), code);
        }
    }

    #[test]
    fn internal_and_unavailable_never_expose_details() {
        let internal =
            ApiError::from(CoreError::Internal("sqlstate 42P01 (relation)".into())).into_response();
        let text = serde_json::to_string(internal.extensions().get::<Problem>().unwrap()).unwrap();
        assert!(
            !text.contains("42P01") && !text.contains("relation"),
            "{text}"
        );
        let unavailable = ApiError::from(CoreError::Unavailable(DATABASE)).into_response();
        let text =
            serde_json::to_string(unavailable.extensions().get::<Problem>().unwrap()).unwrap();
        assert!(!text.contains(DATABASE), "{text}");
    }

    #[test]
    fn unauthenticated_carries_www_authenticate() {
        let response = ApiError::Unauthenticated.into_response();
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(response.headers()[header::CONTENT_TYPE], PROBLEM_JSON);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1_000)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1_001)), 2);
        assert_eq!(retry_after_secs(Duration::from_millis(59_999)), 60);
        let response = ApiError::RateLimited(Duration::from_millis(2_500)).into_response();
        assert_eq!(response.headers()[header::RETRY_AFTER], "3");
    }

    #[test]
    fn invalid_state_names_the_status_and_validation_lists_errors() {
        let response = ApiError::InvalidState(SessionStatus::InProgress).into_response();
        let problem = body(response.extensions().get::<Problem>().unwrap());
        assert!(problem["detail"].as_str().unwrap().contains("in_progress"));

        let response = ApiError::Validation(vec![FieldError::new(
            "return_url",
            FieldErrorCode::InvalidUrl,
            "must be an absolute https URL",
        )])
        .into_response();
        let problem = body(response.extensions().get::<Problem>().unwrap());
        assert_eq!(
            problem["errors"],
            json!([{"field": "return_url", "code": "invalid_url", "message": "must be an absolute https URL"}])
        );
    }
}
