//! Outbox events (docs/architecture.md §5.9).
//!
//! Events are written in the same transaction as the state change they describe, for future
//! webhook delivery. Payloads are **thin**: receivers fetch the session for the decision.

use serde::{Deserialize, Serialize};

use crate::ids::{ProjectId, SessionId};
use crate::session::SessionStatus;

wire_enum! {
    /// The type of an outbox (webhook) event. Open within v1.
    pub enum EventType {
        /// A decision was recorded.
        SessionCompleted => "verification_session.completed",
        /// The session was canceled.
        SessionCanceled => "verification_session.canceled",
        /// The session expired (emitted when expiry is first observed).
        SessionExpired => "verification_session.expired",
        /// Reserved for human review: the current decision was superseded.
        SessionDecisionUpdated => "verification_session.decision_updated",
    }
}

impl EventType {
    /// The event emitted when a session enters `status`, if any. `decision_updated` is not a
    /// status change and is never returned.
    #[must_use]
    pub const fn for_status(status: SessionStatus) -> Option<Self> {
        match status {
            SessionStatus::Completed => Some(Self::SessionCompleted),
            SessionStatus::Canceled => Some(Self::SessionCanceled),
            SessionStatus::Expired => Some(Self::SessionExpired),
            SessionStatus::Created | SessionStatus::InProgress | SessionStatus::Processing => None,
        }
    }

    /// Whether the type is reserved and not emitted yet.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        matches!(self, Self::SessionDecisionUpdated)
    }
}

/// The thin event payload: `{ session_id, project_id, status }`. Never carries the decision,
/// `external_ref`, metadata or any other personal data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPayload {
    /// The session.
    pub session_id: SessionId,
    /// Its project.
    pub project_id: ProjectId,
    /// Its status when the event was recorded.
    pub status: SessionStatus,
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn event_types_use_documented_names() {
        let names: Vec<_> = EventType::ALL.iter().map(|t| t.as_str()).collect();
        assert_eq!(
            names,
            [
                "verification_session.completed",
                "verification_session.canceled",
                "verification_session.expired",
                "verification_session.decision_updated"
            ]
        );
        assert!(EventType::SessionDecisionUpdated.is_reserved());
        assert!(!EventType::SessionCompleted.is_reserved());
    }

    #[test]
    fn terminal_statuses_map_to_events() {
        assert_eq!(
            EventType::for_status(SessionStatus::Completed),
            Some(EventType::SessionCompleted)
        );
        assert_eq!(
            EventType::for_status(SessionStatus::Canceled),
            Some(EventType::SessionCanceled)
        );
        assert_eq!(
            EventType::for_status(SessionStatus::Expired),
            Some(EventType::SessionExpired)
        );
        for status in [
            SessionStatus::Created,
            SessionStatus::InProgress,
            SessionStatus::Processing,
        ] {
            assert_eq!(EventType::for_status(status), None);
        }
    }

    #[test]
    fn payload_matches_the_documented_envelope_data() {
        let payload = EventPayload {
            session_id: SessionId::from_uuid(Uuid::from_u128(1)),
            project_id: ProjectId::from_uuid(Uuid::from_u128(2)),
            status: SessionStatus::Completed,
        };
        let value = serde_json::to_value(payload).unwrap();
        assert_eq!(
            value,
            json!({
                "session_id": "ses_00000000000000000000000000000001",
                "project_id": "prj_00000000000000000000000000000002",
                "status": "completed"
            })
        );
        assert_eq!(
            serde_json::from_value::<EventPayload>(value).unwrap(),
            payload
        );
    }
}
