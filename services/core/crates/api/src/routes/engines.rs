//! `GET /v1/engines`.

use axum::Json;
use axum::extract::State;

use crate::AppState;
use crate::extract::{Authenticated, Ctx};
use crate::problem::ApiError;
use crate::wire::{EngineDto, List};

/// Every engine kind, with its availability for the key's environment.
pub(super) async fn list(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
) -> Result<Json<List<EngineDto>>, ApiError> {
    let engines = state.core.engines.list(&principal, (), &ctx).await?;
    Ok(Json(List::complete(
        engines.into_iter().map(EngineDto::from).collect(),
    )))
}
