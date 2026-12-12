//! `/v1/verification-sessions`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use truvia_core::{CreateSession, ListSessions};

use crate::AppState;
use crate::extract::{Authenticated, Ctx, JsonBody, NoInput, SessionIdParam, SessionListQuery};
use crate::problem::ApiError;
use crate::wire::{CreateSessionBody, CreatedSessionDto, List, SessionDto};

/// `POST /v1/verification-sessions` → `201`, with the one-time `client` credential.
pub(super) async fn create(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    JsonBody(body): JsonBody<CreateSessionBody>,
) -> Result<(StatusCode, Json<CreatedSessionDto>), ApiError> {
    let input = CreateSession {
        policy_id: body.policy_id,
        external_ref: body.external_ref,
        return_url: body.return_url,
        metadata: body.metadata,
    };
    let created = state.core.sessions.create(&principal, input, &ctx).await?;
    Ok((StatusCode::CREATED, Json(created.into())))
}

/// `GET /v1/verification-sessions`: newest first, optionally one `external_ref`.
pub(super) async fn list(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    query: SessionListQuery,
) -> Result<Json<List<SessionDto>>, ApiError> {
    let input = ListSessions {
        page: query.page,
        external_ref: query.external_ref,
    };
    let page = state.core.sessions.list(&principal, input, &ctx).await?;
    Ok(Json(List::page(page, SessionDto::from)))
}

/// `GET /v1/verification-sessions/{session_id}`.
pub(super) async fn get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    SessionIdParam(session_id): SessionIdParam,
) -> Result<Json<SessionDto>, ApiError> {
    let session = state
        .core
        .sessions
        .get(&principal, session_id, &ctx)
        .await?;
    Ok(Json(session.into()))
}

/// `POST /v1/verification-sessions/{session_id}/cancel`: `200`, also when already canceled.
pub(super) async fn cancel(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    SessionIdParam(session_id): SessionIdParam,
    NoInput: NoInput,
) -> Result<Json<SessionDto>, ApiError> {
    let session = state
        .core
        .sessions
        .cancel(&principal, session_id, &ctx)
        .await?;
    Ok(Json(session.into()))
}

/// `POST /v1/verification-sessions/{session_id}/redact` → `204`; `404` from then on.
pub(super) async fn redact(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    SessionIdParam(session_id): SessionIdParam,
    NoInput: NoInput,
) -> Result<StatusCode, ApiError> {
    state
        .core
        .sessions
        .redact(&principal, session_id, &ctx)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
