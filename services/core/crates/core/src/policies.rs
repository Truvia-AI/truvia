//! Policies and their immutable versions (docs/architecture.md §5.5; docs/api/v1.md
//! "Policies").

use std::fmt;
use std::sync::Arc;

use serde_json::Value;
use tracing::info;
use truvia_domain::audit::{
    AuditActor, AuditMetadata, AuditTarget, PolicyCreatedMetadata, PolicyVersionCreatedMetadata,
};
use truvia_domain::errors::{FieldError, FieldErrorCode};
use truvia_domain::ids::PolicyId;
use truvia_domain::validation::Name;
use truvia_store::policies::{self, NewPolicy};

use crate::error::CoreError;
use crate::principal::{Principal, RequestCtx};
use crate::shared::{Shared, audit};
use crate::spec;
use crate::views::{Page, PageParams, PolicyView};

/// `POST /v1/policies`: the request body's fields, as submitted. `Debug` shows only which
/// fields are present (request bodies are never logged).
#[derive(Clone, PartialEq)]
pub struct CreatePolicy {
    /// `name`: 1 to 200 characters. `None` (absent or null) is reported as `required`.
    pub name: Option<String>,
    /// `spec`: the raw JSON. It is validated here so that errors carry paths such as
    /// `spec.checks[0].options.mode`.
    pub spec: Option<Value>,
}

/// `POST /v1/policies/{policy_id}/versions`. `Debug` omits the spec.
#[derive(Clone, PartialEq)]
pub struct PublishPolicyVersion {
    /// The policy (path parameter).
    pub policy_id: PolicyId,
    /// `spec`: the raw JSON of the body's `spec` field.
    pub spec: Option<Value>,
}

impl fmt::Debug for CreatePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatePolicy")
            .field("name", &self.name.as_ref().map(|_| "[REDACTED]"))
            .field("spec", &self.spec.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl fmt::Debug for PublishPolicyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishPolicyVersion")
            .field("policy_id", &self.policy_id)
            .field("spec", &self.spec.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// `GET /v1/policies/{policy_id}/versions/{version}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GetPolicyVersion {
    /// The policy.
    pub policy_id: PolicyId,
    /// The version (≥ 1; anything that does not exist is not found).
    pub version: u32,
}

/// Policy use cases. Every method requires an API-key principal and works in its project.
#[derive(Clone)]
pub struct PolicyService {
    shared: Arc<Shared>,
}

impl fmt::Debug for PolicyService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyService").finish_non_exhaustive()
    }
}

impl PolicyService {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Creates a policy with version 1 from a validated, fully expanded spec, with audit
    /// `policy.created` and `policy.version_created` in the same transaction.
    ///
    /// Errors: [`CoreError::Validation`] listing every invalid field of `name` and `spec`.
    pub async fn create(
        &self,
        principal: &Principal,
        input: CreatePolicy,
        ctx: &RequestCtx,
    ) -> Result<PolicyView, CoreError> {
        let api_key = principal.api_key()?;
        let mut errors = Vec::new();
        let name = match input.name.as_deref().map(Name::parse) {
            Some(Ok(name)) => Some(name),
            Some(Err(error)) => {
                errors.push(error);
                None
            }
            None => {
                errors.push(FieldError::new(
                    "name",
                    FieldErrorCode::Required,
                    "is required",
                ));
                None
            }
        };
        let spec = spec::parse(input.spec)
            .map_err(|mut spec_errors| errors.append(&mut spec_errors))
            .ok();
        let (Some(name), Some(spec), true) = (name, spec, errors.is_empty()) else {
            return Err(CoreError::Validation(errors));
        };

        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let record = policies::create(&mut tx, &NewPolicy { name, spec }).await?;
        let actor = AuditActor::ApiKey(api_key);
        let target = AuditTarget::Policy(record.id);
        audit(
            &mut tx,
            actor,
            target,
            AuditMetadata::PolicyCreated(PolicyCreatedMetadata {
                policy_id: record.id,
            }),
            ctx,
        )
        .await?;
        audit(
            &mut tx,
            actor,
            target,
            AuditMetadata::PolicyVersionCreated(PolicyVersionCreatedMetadata {
                policy_id: record.id,
                version: record.version,
            }),
            ctx,
        )
        .await?;
        tx.commit().await?;
        info!(policy_id = %record.id, version = record.version, "policy created");
        Ok(record.into())
    }

    /// Lists the project's policies at their current versions, newest first.
    pub async fn list(
        &self,
        principal: &Principal,
        input: PageParams<PolicyId>,
        _ctx: &RequestCtx,
    ) -> Result<Page<PolicyView, PolicyId>, CoreError> {
        principal.api_key()?;
        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let page = policies::list(&mut tx, input.request()).await?;
        tx.rollback().await?;
        Ok(Page {
            items: page.items.into_iter().map(PolicyView::from).collect(),
            has_more: page.has_more,
            next_cursor: page.next_cursor,
        })
    }

    /// Reads a policy at its current version.
    ///
    /// Errors: [`CoreError::NotFound`] (also for other projects' and tenants' policies).
    pub async fn get(
        &self,
        principal: &Principal,
        input: PolicyId,
        _ctx: &RequestCtx,
    ) -> Result<PolicyView, CoreError> {
        principal.api_key()?;
        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let record = policies::get(&mut tx, input).await?;
        tx.rollback().await?;
        Ok(record.into())
    }

    /// Reads one immutable version, e.g. the one a session pins.
    ///
    /// Errors: [`CoreError::NotFound`] for an unknown policy or version.
    pub async fn get_version(
        &self,
        principal: &Principal,
        input: GetPolicyVersion,
        _ctx: &RequestCtx,
    ) -> Result<PolicyView, CoreError> {
        principal.api_key()?;
        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let record = policies::get_version(&mut tx, input.policy_id, input.version).await?;
        tx.rollback().await?;
        Ok(record.into())
    }

    /// Publishes a new immutable version (`current + 1`) and makes it current, with audit
    /// `policy.version_created`. Existing sessions keep their pinned version.
    ///
    /// Errors: [`CoreError::Validation`] for an invalid spec (checked first);
    /// [`CoreError::NotFound`] for an unknown policy.
    pub async fn publish_version(
        &self,
        principal: &Principal,
        input: PublishPolicyVersion,
        ctx: &RequestCtx,
    ) -> Result<PolicyView, CoreError> {
        let api_key = principal.api_key()?;
        let spec = spec::parse(input.spec).map_err(CoreError::Validation)?;
        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let record = policies::publish_version(&mut tx, input.policy_id, &spec).await?;
        audit(
            &mut tx,
            AuditActor::ApiKey(api_key),
            AuditTarget::Policy(record.id),
            AuditMetadata::PolicyVersionCreated(PolicyVersionCreatedMetadata {
                policy_id: record.id,
                version: record.version,
            }),
            ctx,
        )
        .await?;
        tx.commit().await?;
        info!(policy_id = %record.id, version = record.version, "policy version published");
        Ok(record.into())
    }
}
