//! # truvia-api
//!
//! The HTTP adapter (docs/architecture.md §9 and §11, docs/api/v1.md): routing, extraction,
//! DTO mapping and error mapping. Only this crate produces `application/problem+json`, and
//! its public DTOs are separate from domain and persistence types (§12).
//!
//! Dependency rules (docs/architecture.md §3.1):
//!
//! * Depends only on `truvia-core` and `truvia-domain`.
//! * Stays a thin adapter: no SQL, no engine calls, no business rules.
//!
//! ## What every response gets
//!
//! * `X-Request-Id`: a server-generated `req_<uuidv7 hex>`. A client-supplied
//!   `X-Request-Id` matching `^[A-Za-z0-9._:-]{1,128}$` is recorded only as the span field
//!   `client_request_id`; it never replaces the server id.
//! * `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, errors and health
//!   included. No CORS headers.
//! * Errors as RFC 9457 problem+json (`type`, `title`, `status`, `code`, `detail`,
//!   `request_id`, and `errors[]` for 422), including the router's 404 and 405, the
//!   timeout's 408, the body limit's 413 and panics (500). The only non-2xx response that is
//!   not a problem is `GET /health/ready`'s 503, which carries the readiness document.
//!
//! ## Logging (§10, §11)
//!
//! One span per request, `http_request`, with `request_id`, `client_request_id`, `method`,
//! `route` (the matched route template, never the raw path or the query), `status`,
//! `latency_ms`, `error_code`, and after authentication `tenant_id`, `project_id`,
//! `environment` and `api_key_id` or `session_id`. Headers, bodies and query strings are
//! never logged, and `Authorization` and `Cookie` are marked sensitive before anything else
//! sees them.

mod auth;
mod config;
mod extract;
mod middleware;
mod problem;
mod routes;
mod wire;

use std::sync::Arc;

use truvia_core::Core;

pub use crate::config::HttpConfig;

/// What every handler and middleware shares.
#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) core: Arc<Core>,
    pub(crate) config: Arc<HttpConfig>,
}

/// The complete HTTP application: the `/health` and `/v1` routes of docs/api/v1.md with
/// authentication, error normalization, request ids, tracing, the body limit and the
/// request timeout. Serve it with `axum::serve`.
pub fn router(core: Arc<Core>, config: HttpConfig) -> axum::Router {
    routes::router(AppState {
        core,
        config: Arc::new(config),
    })
}
