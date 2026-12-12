//! The routes of docs/api/v1.md and the router's fallbacks.

mod client;
mod engines;
mod health;
mod policies;
mod sessions;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};

use crate::AppState;
use crate::auth::{require_api_key, require_client_token};
use crate::middleware::with_middleware;
use crate::problem::ApiError;

/// The application. Authentication is a `route_layer` per surface, so an unknown path is
/// `404` (not `401`); the 405 fallback is registered after every route, so it applies to all
/// of them and keeps the `Allow` header.
pub(crate) fn router(state: AppState) -> Router {
    let business = Router::new()
        .route("/v1/engines", get(engines::list))
        .route("/v1/policies", post(policies::create).get(policies::list))
        .route("/v1/policies/{policy_id}", get(policies::get))
        .route(
            "/v1/policies/{policy_id}/versions",
            post(policies::publish_version),
        )
        .route(
            "/v1/policies/{policy_id}/versions/{version}",
            get(policies::get_version),
        )
        .route(
            "/v1/verification-sessions",
            post(sessions::create).get(sessions::list),
        )
        .route("/v1/verification-sessions/{session_id}", get(sessions::get))
        .route(
            "/v1/verification-sessions/{session_id}/cancel",
            post(sessions::cancel),
        )
        .route(
            "/v1/verification-sessions/{session_id}/redact",
            post(sessions::redact),
        )
        .route_layer(from_fn_with_state(state.clone(), require_api_key));
    let hosted_page = Router::new()
        .route("/v1/client/session", get(client::get))
        .route("/v1/client/session/start", post(client::start))
        .route("/v1/client/session/complete", post(client::complete))
        .route_layer(from_fn_with_state(state.clone(), require_client_token));
    let body_limit = state.config.body_limit;
    let config = state.config.clone();
    let router = Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .merge(business)
        .merge(hosted_page)
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        // axum's own extractor limit (default 2 MiB), aligned with the layer's.
        .layer(DefaultBodyLimit::max(body_limit));
    with_middleware(router, &config).with_state(state)
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

async fn method_not_allowed() -> ApiError {
    ApiError::MethodNotAllowed
}
