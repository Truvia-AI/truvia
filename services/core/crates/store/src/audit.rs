//! The append-only audit log (docs/architecture.md §5.9).
//!
//! Metadata is the domain's typed per-action struct ([`AuditMetadata`]), so an event can
//! only carry Truvia ids, enum values and counts: never `external_ref`, `return_url`,
//! session metadata, bodies, IPs, user agents, error text, signals or reasons.

use serde_json::Value;
use time::OffsetDateTime;
use truvia_domain::audit::{AuditActor, AuditEvent, AuditMetadata, AuditTarget, TargetType};
use truvia_domain::ids::{AuditEventId, ProjectId, RequestId, TenantId};
use uuid::Uuid;

use crate::decode;
use crate::error::StoreError;
use crate::store::TenantTx;

/// An audit event to append in the transaction's tenant. Its `project_id` comes from the
/// transaction's scope: see [`insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewAuditEvent {
    /// Who acted: `ApiKey(key id)`, `Client(session id)`, `System` or `Admin` (§5.9).
    pub actor: AuditActor,
    /// What the action applies to.
    pub target: AuditTarget,
    /// The request that caused it; system actions may have none.
    pub request_id: Option<RequestId>,
    /// The action and its typed metadata.
    pub metadata: AuditMetadata,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: Uuid,
    tenant_id: Uuid,
    project_id: Option<Uuid>,
    actor_type: String,
    actor_id: Option<Uuid>,
    action: String,
    target_type: String,
    target_id: Uuid,
    request_id: Option<Uuid>,
    metadata: Value,
    occurred_at: OffsetDateTime,
}

impl TryFrom<AuditRow> for AuditEvent {
    type Error = StoreError;

    fn try_from(row: AuditRow) -> Result<Self, Self::Error> {
        let actor = AuditActor::from_parts(
            decode::wire(row.actor_type, "audit_events.actor_type")?,
            row.actor_id,
        )
        .map_err(|_| StoreError::invalid_stored("audit_events.actor_id"))?;
        let target = AuditTarget::from_parts(
            decode::wire(row.target_type, "audit_events.target_type")?,
            row.target_id,
        );
        let metadata = AuditMetadata::from_parts(
            decode::wire(row.action, "audit_events.action")?,
            row.metadata,
        )
        .map_err(|_| StoreError::invalid_stored("audit_events.metadata"))?;
        Ok(Self {
            id: AuditEventId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            project_id: row.project_id.map(ProjectId::from_uuid),
            actor,
            target,
            request_id: row.request_id.map(RequestId::from_uuid),
            metadata,
            occurred_at: row.occurred_at,
        })
    }
}

/// The columns of an [`AuditRow`].
macro_rules! audit_columns {
    () => {
        "id, tenant_id, project_id, actor_type, actor_id, action, target_type, target_id,
         request_id, metadata, occurred_at"
    };
}

/// The `project_id` of an event about `target` written in the transaction's scope:
/// project-level targets ([`TargetType::is_project_level`]) need a project-scoped
/// transaction and get its project; tenant-level targets need a tenant-scoped one and get
/// none. Anything else is a misuse (row-level security would reject the row anyway).
fn event_project(tx: &TenantTx<'_>, target: AuditTarget) -> Result<Option<ProjectId>, StoreError> {
    match (
        target.target_type().is_project_level(),
        tx.scope().project_id,
    ) {
        (true, Some(project_id)) => Ok(Some(project_id)),
        (false, None) => Ok(None),
        (true, None) => Err(StoreError::misuse(
            "audit events about project-owned targets need a project-scoped TenantTx",
        )),
        (false, Some(_)) => Err(StoreError::misuse(
            "tenant-level audit events need a tenant-scoped TenantTx",
        )),
    }
}

/// Appends an audit event with `occurred_at = now()` in the transaction's tenant and, for a
/// project-owned target (API key, policy, session), its project. Tenant-level events
/// (tenant, project targets) must be written in a tenant-scoped transaction, the others in a
/// project-scoped one; otherwise [`StoreError::Internal`] (a misuse). The target is not
/// required to be visible: `session.redaction_requested` is written after the session
/// became invisible.
///
/// A client actor may only act on its own session (a database constraint); a violation is
/// an [`StoreError::Internal`] naming the constraint.
pub async fn insert(
    tx: &mut TenantTx<'_>,
    event: &NewAuditEvent,
) -> Result<AuditEvent, StoreError> {
    let project_id = event_project(tx, event.target)?;
    let metadata = event
        .metadata
        .metadata_json()
        .map_err(|_| StoreError::Internal("cannot serialize the audit metadata".into()))?;
    let tenant_id = tx.tenant_id();
    let row: AuditRow = sqlx::query_as(concat!(
        "INSERT INTO audit_events (
             id, tenant_id, project_id, actor_type, actor_id, action, target_type, target_id,
             request_id, metadata, occurred_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
         RETURNING ",
        audit_columns!()
    ))
    .bind(AuditEventId::new().as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.map(ProjectId::as_uuid))
    .bind(event.actor.actor_type().as_str())
    .bind(event.actor.actor_id())
    .bind(event.metadata.action().as_str())
    .bind(event.target.target_type().as_str())
    .bind(event.target.target_id())
    .bind(event.request_id.map(RequestId::as_uuid))
    .bind(metadata)
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// The audit events for one target in the transaction's scope, oldest first: in a project
/// scope only that project's events (API keys, policies, sessions), in a tenant scope only
/// the tenant-level ones (tenant, projects); the filter is explicit on top of row-level
/// security. Events targeting a session are returned only while the session is visible to
/// the transaction (not past `purge_after`), like the session itself.
pub async fn list_for_target(
    tx: &mut TenantTx<'_>,
    target: AuditTarget,
) -> Result<Vec<AuditEvent>, StoreError> {
    let scope = tx.scope();
    // Two static statements, so the project column is an index condition in both.
    let rows: Vec<AuditRow> = match scope.project_id {
        Some(project_id) => {
            sqlx::query_as(concat!(
                "SELECT ",
                audit_columns!(),
                " FROM audit_events AS a
                  WHERE a.tenant_id = $1 AND a.project_id = $2
                    AND a.target_type = $3 AND a.target_id = $4
                    AND (a.target_type <> $5 OR EXISTS (
                        SELECT 1 FROM verification_sessions AS s
                         WHERE s.tenant_id = a.tenant_id AND s.project_id = a.project_id
                           AND s.id = a.target_id AND s.purge_after > now()))
                  ORDER BY a.occurred_at, a.id"
            ))
            .bind(scope.tenant_id.as_uuid())
            .bind(project_id.as_uuid())
            .bind(target.target_type().as_str())
            .bind(target.target_id())
            .bind(TargetType::Session.as_str())
            .fetch_all(tx.conn())
            .await?
        }
        None => {
            sqlx::query_as(concat!(
                "SELECT ",
                audit_columns!(),
                " FROM audit_events AS a
                  WHERE a.tenant_id = $1 AND a.project_id IS NULL
                    AND a.target_type = $2 AND a.target_id = $3
                  ORDER BY a.occurred_at, a.id"
            ))
            .bind(scope.tenant_id.as_uuid())
            .bind(target.target_type().as_str())
            .bind(target.target_id())
            .fetch_all(tx.conn())
            .await?
        }
    };
    rows.into_iter().map(AuditEvent::try_from).collect()
}
