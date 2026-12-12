//! The transactional outbox (docs/architecture.md §5.9): events are inserted in the same
//! transaction as the state change they describe, for future webhook delivery.
//!
//! `truvia_app` may only `INSERT` into `outbox_events` (the future delivery worker gets its
//! own role), so the insert has no `RETURNING` and nothing here reads the table.

use truvia_domain::events::{EventPayload, EventType};
use truvia_domain::ids::EventId;

use crate::decode;
use crate::error::StoreError;
use crate::sessions::Session;
use crate::store::TenantTx;

/// An outbox event: its type and the thin payload `{ session_id, project_id, status }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewOutboxEvent {
    /// The event type.
    pub event_type: EventType,
    /// The thin payload. Its `project_id` must be the transaction's project.
    pub payload: EventPayload,
}

impl NewOutboxEvent {
    /// The event for a session that just entered its current status
    /// ([`EventType::for_status`]): `completed`, `canceled` or `expired`; `None` for
    /// statuses that emit no event.
    #[must_use]
    pub fn for_session(session: &Session) -> Option<Self> {
        EventType::for_status(session.status).map(|event_type| Self {
            event_type,
            payload: EventPayload {
                session_id: session.id,
                project_id: session.project_id,
                status: session.status,
            },
        })
    }
}

/// Inserts an outbox event in the transaction's project with `occurred_at = now()` and
/// returns its id. The session is not required to be visible (a redaction may cancel it).
///
/// Errors: [`StoreError::NotFound`] when the session is not in the transaction's project;
/// [`StoreError::Internal`] when the payload names another project.
pub async fn insert(tx: &mut TenantTx<'_>, event: &NewOutboxEvent) -> Result<EventId, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    if event.payload.project_id != project_id {
        return Err(StoreError::misuse(
            "an outbox payload must name the transaction's project",
        ));
    }
    let id = EventId::new();
    let payload = decode::to_json(&event.payload, "the outbox payload")?;
    sqlx::query(
        "INSERT INTO outbox_events (
             id, tenant_id, project_id, session_id, event_type, payload, occurred_at, attempts)
         VALUES ($1, $2, $3, $4, $5, $6, now(), 0)",
    )
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(event.payload.session_id.as_uuid())
    .bind(event.event_type.as_str())
    .bind(payload)
    .execute(tx.conn())
    .await?;
    Ok(id)
}
