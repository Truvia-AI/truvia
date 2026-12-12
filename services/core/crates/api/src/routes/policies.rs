//! `/v1/policies`.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use truvia_core::{CreatePolicy, GetPolicyVersion, PublishPolicyVersion};

use crate::AppState;
use crate::extract::{Authenticated, Ctx, JsonBody, PolicyIdParam, PolicyListQuery, VersionParam};
use crate::problem::ApiError;
use crate::wire::{CreatePolicyBody, List, PolicyDto, PublishVersionBody};

/// `POST /v1/policies` → `201`.
pub(super) async fn create(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    JsonBody(body): JsonBody<CreatePolicyBody>,
) -> Result<(StatusCode, Json<PolicyDto>), ApiError> {
    let input = CreatePolicy {
        name: body.name,
        spec: body.spec,
    };
    let policy = state.core.policies.create(&principal, input, &ctx).await?;
    Ok((StatusCode::CREATED, Json(policy.into())))
}

/// `GET /v1/policies`: current versions, newest first.
pub(super) async fn list(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    PolicyListQuery(page): PolicyListQuery,
) -> Result<Json<List<PolicyDto>>, ApiError> {
    let page = state.core.policies.list(&principal, page, &ctx).await?;
    Ok(Json(List::page(page, PolicyDto::from)))
}

/// `GET /v1/policies/{policy_id}`: the current version.
pub(super) async fn get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    PolicyIdParam(policy_id): PolicyIdParam,
) -> Result<Json<PolicyDto>, ApiError> {
    let policy = state.core.policies.get(&principal, policy_id, &ctx).await?;
    Ok(Json(policy.into()))
}

/// `GET /v1/policies/{policy_id}/versions/{version}`.
pub(super) async fn get_version(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    PolicyIdParam(policy_id): PolicyIdParam,
    VersionParam(version): VersionParam,
) -> Result<Json<PolicyDto>, ApiError> {
    let version = version.ok_or(ApiError::NotFound)?;
    let input = GetPolicyVersion { policy_id, version };
    let policy = state
        .core
        .policies
        .get_version(&principal, input, &ctx)
        .await?;
    Ok(Json(policy.into()))
}

/// `POST /v1/policies/{policy_id}/versions` → `201`: publishes `current + 1`.
pub(super) async fn publish_version(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Authenticated(principal): Authenticated,
    PolicyIdParam(policy_id): PolicyIdParam,
    JsonBody(body): JsonBody<PublishVersionBody>,
) -> Result<(StatusCode, Json<PolicyDto>), ApiError> {
    let input = PublishPolicyVersion {
        policy_id,
        spec: body.spec,
    };
    let policy = state
        .core
        .policies
        .publish_version(&principal, input, &ctx)
        .await?;
    Ok((StatusCode::CREATED, Json(policy.into())))
}
