//! `/v1/client/session` (the hosted page, client token). No body is needed: `start` and
//! `complete` accept none, an empty body, or `{}` as JSON.

use axum::Json;
use axum::extract::State;

use crate::AppState;
use crate::extract::{Authenticated, Ctx, NoInput};
use crate::problem::ApiError;
use crate::wire::ClientSessionDto;

/// `GET /v1/client/session`: works until `expires_at`, whatever the status.
pub(super) async fn get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
) -> Result<Json<ClientSessionDto>, ApiError> {
    let session = state.core.client.get(&principal, (), &ctx).await?;
    Ok(Json(session.into()))
}

/// `POST /v1/client/session/start`: `created` → `in_progress`; no-op when `in_progress`.
pub(super) async fn start(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    NoInput: NoInput,
) -> Result<Json<ClientSessionDto>, ApiError> {
    let session = state.core.client.start(&principal, (), &ctx).await?;
    Ok(Json(session.into()))
}

/// `POST /v1/client/session/complete`: runs the checks and records the decision; normally
/// `completed`, possibly still `processing` (the client polls).
pub(super) async fn complete(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    NoInput: NoInput,
) -> Result<Json<ClientSessionDto>, ApiError> {
    let session = state.core.client.complete(&principal, (), &ctx).await?;
    Ok(Json(session.into()))
}
