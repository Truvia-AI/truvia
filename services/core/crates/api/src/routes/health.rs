//! `GET /health/live` and `GET /health/ready` (unauthenticated, unversioned).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::middleware::NotAProblem;
use crate::wire::{LiveDto, ReadyDto};

/// The process is up.
pub(super) async fn live(State(state): State<AppState>) -> Response {
    Json(LiveDto::new(&state.config.service, &state.config.version)).into_response()
}

/// `200` unless a critical dependency (PostgreSQL) fails, then `503`; both with the
/// readiness document (`application/json`, not a problem: the dashboard reads it).
pub(super) async fn ready(State(state): State<AppState>) -> Response {
    let readiness = state.core.health.readiness().await;
    let status = if readiness.status.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = ReadyDto::new(&readiness, &state.config.service, &state.config.version);
    let mut response = (status, Json(body)).into_response();
    response.extensions_mut().insert(NotAProblem);
    response
}
