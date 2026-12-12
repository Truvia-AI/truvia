//! The middleware stack (docs/architecture.md §9, §11): request ids, response headers, the
//! request span, problem+json normalization, panics, the request timeout and the body limit.

use std::any::Any;
use std::time::Duration;

use axum::Router;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{MakeSpan, OnResponse, TraceLayer};
use tracing::Span;
use tracing::field::Empty;
use truvia_domain::ids::RequestId;

use crate::config::HttpConfig;
use crate::problem::{Problem, ProblemCode};

/// The request id header, in both directions.
pub(crate) const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The `route` span field of a request that matched no route.
const UNMATCHED_ROUTE: &str = "<unmatched>";

/// A validated client-supplied `X-Request-Id` (`^[A-Za-z0-9._:-]{1,128}$`). It is recorded
/// as the span field `client_request_id` and nowhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientRequestId(String);

/// Marks a handler's error response that is deliberately not a problem document (the
/// readiness 503, which carries the readiness body).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NotAProblem;

/// Wraps every route and the fallback of `router` in the stack. Listed from the outermost
/// layer inwards.
pub(crate) fn with_middleware<S>(router: Router<S>, config: &HttpConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ServiceBuilder::new()
            // Before anything can log a header.
            .layer(SetSensitiveRequestHeadersLayer::new([
                header::AUTHORIZATION,
                header::PROXY_AUTHORIZATION,
                header::COOKIE,
            ]))
            .layer(middleware::from_fn(assign_request_id))
            .layer(SetResponseHeaderLayer::overriding(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ))
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(RequestSpan)
                    .on_request(())
                    .on_response(LogResponse)
                    .on_body_chunk(())
                    .on_eos(())
                    .on_failure(()),
            )
            .layer(middleware::from_fn(mark_health_probes))
            .layer(middleware::from_fn(normalize_errors))
            .layer(CatchPanicLayer::custom(panic_to_problem))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                config.request_timeout,
            ))
            .layer(RequestBodyLimitLayer::new(config.body_limit)),
    )
}

/// `^[A-Za-z0-9._:-]{1,128}$`, for exactly one header value.
fn client_request_id(headers: &HeaderMap) -> Option<ClientRequestId> {
    let mut values = headers.get_all(&X_REQUEST_ID).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let bytes = value.as_bytes();
    let valid = (1..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if !valid {
        return None;
    }
    value
        .to_str()
        .ok()
        .map(|value| ClientRequestId(value.to_owned()))
}

/// Generates the request id (always server-side), keeps a valid client id for the span only,
/// and returns the id in `X-Request-Id` on every response.
async fn assign_request_id(mut request: Request, next: Next) -> Response {
    let client = client_request_id(request.headers());
    request.headers_mut().remove(&X_REQUEST_ID);
    let request_id = RequestId::new();
    request.extensions_mut().insert(request_id);
    if let Some(client) = client {
        request.extensions_mut().insert(client);
    }
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::try_from(request_id.to_string()) {
        response.headers_mut().insert(X_REQUEST_ID, value);
    }
    response
}

/// The method as logged: standard methods by name, any extension method as `OTHER` (an
/// arbitrary token is client input).
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::PATCH => "PATCH",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

/// The `http_request` span. Only ids, the method and the route template; the fields after
/// authentication are recorded by the authentication middleware.
#[derive(Debug, Clone, Copy)]
struct RequestSpan;

impl<B> MakeSpan<B> for RequestSpan {
    fn make_span(&mut self, request: &axum::http::Request<B>) -> Span {
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map_or(UNMATCHED_ROUTE, MatchedPath::as_str);
        let request_id = request
            .extensions()
            .get::<RequestId>()
            .map(ToString::to_string)
            .unwrap_or_default();
        let span = tracing::info_span!(
            "http_request",
            request_id = %request_id,
            client_request_id = Empty,
            method = method_label(request.method()),
            route = route,
            status = Empty,
            latency_ms = Empty,
            error_code = Empty,
            tenant_id = Empty,
            project_id = Empty,
            environment = Empty,
            api_key_id = Empty,
            session_id = Empty,
        );
        if let Some(ClientRequestId(client)) = request.extensions().get::<ClientRequestId>() {
            span.record("client_request_id", client.as_str());
        }
        span
    }
}

/// Marks the response of a health route (`/health/live`, `/health/ready`), which
/// [`LogResponse`] logs at debug: container probes call them every few seconds.
#[derive(Debug, Clone, Copy)]
struct HealthProbe;

/// Inserts [`HealthProbe`] into the responses of the `/health/*` routes.
async fn mark_health_probes(request: Request, next: Next) -> Response {
    let probe = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| path.as_str().starts_with("/health/"));
    let mut response = next.run(request).await;
    if probe {
        response.extensions_mut().insert(HealthProbe);
    }
    response
}

/// One event per request, when the response head is ready: `error` for a 5xx, `debug` for
/// a successful health probe, `info` otherwise.
#[derive(Debug, Clone, Copy)]
struct LogResponse;

impl<B> OnResponse<B> for LogResponse {
    fn on_response(self, response: &axum::http::Response<B>, latency: Duration, span: &Span) {
        span.record("status", response.status().as_u16());
        span.record(
            "latency_ms",
            u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
        );
        if response.status().is_server_error() {
            tracing::error!(parent: span, "request failed");
        } else if response.extensions().get::<HealthProbe>().is_some() {
            tracing::debug!(parent: span, "request completed");
        } else {
            tracing::info!(parent: span, "request completed");
        }
    }
}

/// Turns every 4xx and 5xx response into problem+json with the request id: the handlers'
/// own problems and everything produced elsewhere (unknown routes, 405, the timeout's 408,
/// the body limit's 413, extractor rejections, panics). Headers such as `Allow`,
/// `Retry-After` and `WWW-Authenticate` are kept.
async fn normalize_errors(request: Request, next: Next) -> Response {
    let request_id = request.extensions().get::<RequestId>().copied();
    let response = next.run(request).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error())
        || response.extensions().get::<NotAProblem>().is_some()
    {
        return response;
    }
    let mut problem = response
        .extensions()
        .get::<Problem>()
        .filter(|problem| problem.status() == status.as_u16())
        .cloned()
        .unwrap_or_else(|| Problem::for_status(status));
    if let Some(request_id) = request_id {
        problem.set_request_id(request_id.to_string());
    }
    Span::current().record("error_code", problem.code());
    let (mut parts, _discarded) = response.into_parts();
    parts
        .headers
        .insert(header::CONTENT_TYPE, crate::problem::PROBLEM_JSON);
    parts.headers.remove(header::CONTENT_LENGTH);
    let body = problem.to_body();
    parts.extensions.insert(problem);
    Response::from_parts(parts, body)
}

/// A panic becomes `500 internal_error`. Only a static panic message is logged: a formatted
/// one may carry values.
fn panic_to_problem(payload: Box<dyn Any + Send + 'static>) -> Response {
    let message = payload
        .downcast_ref::<&'static str>()
        .copied()
        .unwrap_or("<formatted message omitted>");
    tracing::error!(panic = message, "request handler panicked");
    Problem::new(ProblemCode::InternalError).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::routing::{get, post};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(&X_REQUEST_ID, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn client_request_ids_are_validated() {
        let ok = |value: &str| client_request_id(&headers(&[value]));
        assert_eq!(
            ok("abc-123._:Z"),
            Some(ClientRequestId("abc-123._:Z".into()))
        );
        assert!(ok(&"a".repeat(128)).is_some());
        assert!(ok(&"a".repeat(129)).is_none());
        assert!(ok("has space").is_none());
        assert!(ok("semi;colon").is_none());
        assert!(ok("slash/").is_none());
        assert!(ok("").is_none());
        assert!(client_request_id(&headers(&["a", "b"])).is_none());
        assert!(client_request_id(&HeaderMap::new()).is_none());
    }

    #[test]
    fn extension_methods_are_not_logged_verbatim() {
        assert_eq!(method_label(&Method::GET), "GET");
        assert_eq!(method_label(&Method::DELETE), "DELETE");
        assert_eq!(
            method_label(&Method::from_bytes(b"JOHNDOE").unwrap()),
            "OTHER"
        );
    }

    fn app(config: &HttpConfig) -> Router {
        let router = Router::new()
            .route("/panic", get(|| async { panic!("secret internals") }))
            .route(
                "/formatted-panic",
                get(|| async {
                    let value = "PERSONAL";
                    panic!("boom {value}")
                }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    "done"
                }),
            )
            .route("/echo", post(|body: axum::body::Bytes| async move { body }))
            .route("/teapot", get(|| async { StatusCode::IM_A_TEAPOT }));
        with_middleware(router, config)
    }

    async fn send(app: &Router, request: axum::http::Request<Body>) -> (Response<()>, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (Response::from_parts(parts, ()), value)
    }

    fn assert_problem(response: &Response<()>, body: &Value, status: u16, code: &str) {
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        let request_id = response.headers()[&X_REQUEST_ID].to_str().unwrap();
        assert_eq!(body["request_id"], request_id);
        assert_eq!(body["code"], code);
        assert_eq!(body["status"], status);
    }

    fn get_request(path: &str) -> axum::http::Request<Body> {
        axum::http::Request::get(path).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn panics_become_internal_errors_without_details() {
        let app = app(&HttpConfig::default());
        for path in ["/panic", "/formatted-panic"] {
            let (response, body) = send(&app, get_request(path)).await;
            assert_problem(&response, &body, 500, "internal_error");
            let text = body.to_string();
            assert!(
                !text.contains("secret") && !text.contains("PERSONAL"),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn foreign_error_responses_are_normalized() {
        let app = app(&HttpConfig::default());
        let (response, body) = send(&app, get_request("/teapot")).await;
        // 418 has no documented code: a generic 4xx problem, with the status kept.
        assert_problem(&response, &body, 418, "invalid_request");
    }

    #[tokio::test]
    async fn the_timeout_answers_408() {
        let app = app(&HttpConfig::new(Duration::from_millis(50), "test"));
        let (response, body) = send(&app, get_request("/slow")).await;
        assert_problem(&response, &body, 408, "request_timeout");
    }

    #[tokio::test]
    async fn oversized_bodies_answer_413() {
        let app = app(&HttpConfig {
            body_limit: 8,
            ..HttpConfig::default()
        });
        let (response, body) = send(
            &app,
            axum::http::Request::post("/echo")
                .header(header::CONTENT_LENGTH, "9")
                .body(Body::from("123456789"))
                .unwrap(),
        )
        .await;
        assert_problem(&response, &body, 413, "payload_too_large");
        let (response, _) = send(
            &app,
            axum::http::Request::post("/echo")
                .body(Body::from("12345678"))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn every_response_carries_a_fresh_server_request_id() {
        let app = app(&HttpConfig::default());
        let (first, _) = send(
            &app,
            axum::http::Request::post("/echo")
                .header(&X_REQUEST_ID, "client-chosen-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let id = first.headers()[&X_REQUEST_ID].to_str().unwrap().to_owned();
        assert!(id.starts_with("req_") && id.len() == 36, "{id}");
        assert!(
            id[4..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(first.headers().get_all(&X_REQUEST_ID).iter().count(), 1);
        let (second, _) = send(
            &app,
            axum::http::Request::post("/echo")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_ne!(second.headers()[&X_REQUEST_ID].to_str().unwrap(), id);
    }
}
