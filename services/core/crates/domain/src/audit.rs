//! The append-only audit log (docs/architecture.md §5.9).
//!
//! An audit event is `{ id, tenant_id, project_id, actor_type, actor_id, action,
//! target_type, target_id, request_id, metadata, occurred_at }`. `project_id` is set exactly
//! for events about project-owned targets (API keys, policies, sessions), so a project-scoped
//! principal sees only its own project's history and a tenant scope only tenant-level
//! events.
//!
//! Its metadata is a typed per-action struct that rejects unknown fields and holds only
//! Truvia ids, enum values and counts: never `external_ref`, `return_url`, session metadata,
//! bodies, IPs, user agents, error text, signals or reasons.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::decision::DecisionOutcome;
use crate::ids::{
    ApiKeyId, AuditEventId, DecisionId, PolicyId, ProjectId, RequestId, SessionId, TenantId,
};
use crate::session::SessionStatus;

wire_enum! {
    /// A significant action recorded in the audit log.
    pub enum AuditAction {
        /// A tenant was created (bootstrap).
        TenantCreated => "tenant.created",
        /// A project was created (bootstrap).
        ProjectCreated => "project.created",
        /// An API key was created.
        ApiKeyCreated => "api_key.created",
        /// An API key was revoked.
        ApiKeyRevoked => "api_key.revoked",
        /// A policy was created (with version 1).
        PolicyCreated => "policy.created",
        /// A new policy version was published.
        PolicyVersionCreated => "policy.version_created",
        /// A verification session was created.
        SessionCreated => "session.created",
        /// The end user started the session.
        SessionStarted => "session.started",
        /// The end user submitted the session.
        SessionSubmitted => "session.submitted",
        /// The business requested erasure of the session.
        SessionRedactionRequested => "session.redaction_requested",
        /// A decision was recorded.
        SessionCompleted => "session.completed",
        /// The session was canceled.
        SessionCanceled => "session.canceled",
        /// The session expired.
        SessionExpired => "session.expired",
        /// The retention purge deleted session aggregates of the tenant.
        RetentionPurged => "retention.purged",
    }
}

wire_enum! {
    /// Who performed an audited action.
    pub enum ActorType {
        /// A business backend, through an API key (`actor_id` = the key id).
        ApiKey => "api_key",
        /// The hosted page, through a client token (`actor_id` = the session id).
        Client => "client",
        /// Truvia itself (`actor_id` = null).
        System => "system",
        /// An operator through the admin CLI (`actor_id` = null).
        Admin => "admin",
    }
}

wire_enum! {
    /// The kind of resource an audited action applies to.
    pub enum TargetType {
        /// A tenant.
        Tenant => "tenant",
        /// A project.
        Project => "project",
        /// An API key.
        ApiKey => "api_key",
        /// A policy.
        Policy => "policy",
        /// A verification session. Session-scoped audit events are purged with the session.
        Session => "session",
    }
}

impl TargetType {
    /// Whether the target is owned by a project (API keys, policies, sessions). Events about
    /// it carry the project's id and are visible only in that project's scope; the others
    /// (tenants, projects) are tenant-level and visible only in a tenant scope.
    #[must_use]
    pub const fn is_project_level(self) -> bool {
        matches!(self, Self::ApiKey | Self::Policy | Self::Session)
    }
}

/// An actor type and id do not form a valid actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("actor id must be set exactly for api_key and client actors")]
pub struct InvalidActor;

/// Who performed an action. Never an IP, user agent, email or name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum AuditActor {
    /// An API key.
    ApiKey(ApiKeyId),
    /// The hosted page acting for a session.
    Client(SessionId),
    /// Truvia itself.
    System,
    /// An operator.
    Admin,
}

impl AuditActor {
    /// The `actor_type` column.
    #[must_use]
    pub const fn actor_type(self) -> ActorType {
        match self {
            Self::ApiKey(_) => ActorType::ApiKey,
            Self::Client(_) => ActorType::Client,
            Self::System => ActorType::System,
            Self::Admin => ActorType::Admin,
        }
    }

    /// The `actor_id` column: the key id, the session id, or `None`.
    #[must_use]
    pub const fn actor_id(self) -> Option<Uuid> {
        match self {
            Self::ApiKey(id) => Some(id.as_uuid()),
            Self::Client(id) => Some(id.as_uuid()),
            Self::System | Self::Admin => None,
        }
    }

    /// Rebuilds an actor from its columns.
    pub const fn from_parts(
        actor_type: ActorType,
        actor_id: Option<Uuid>,
    ) -> Result<Self, InvalidActor> {
        match (actor_type, actor_id) {
            (ActorType::ApiKey, Some(id)) => Ok(Self::ApiKey(ApiKeyId::from_uuid(id))),
            (ActorType::Client, Some(id)) => Ok(Self::Client(SessionId::from_uuid(id))),
            (ActorType::System, None) => Ok(Self::System),
            (ActorType::Admin, None) => Ok(Self::Admin),
            _ => Err(InvalidActor),
        }
    }
}

/// The resource an action applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum AuditTarget {
    /// A tenant (also the target of `retention.purged`).
    Tenant(TenantId),
    /// A project.
    Project(ProjectId),
    /// An API key.
    ApiKey(ApiKeyId),
    /// A policy.
    Policy(PolicyId),
    /// A session.
    Session(SessionId),
}

impl AuditTarget {
    /// The `target_type` column.
    #[must_use]
    pub const fn target_type(self) -> TargetType {
        match self {
            Self::Tenant(_) => TargetType::Tenant,
            Self::Project(_) => TargetType::Project,
            Self::ApiKey(_) => TargetType::ApiKey,
            Self::Policy(_) => TargetType::Policy,
            Self::Session(_) => TargetType::Session,
        }
    }

    /// The `target_id` column.
    #[must_use]
    pub const fn target_id(self) -> Uuid {
        match self {
            Self::Tenant(id) => id.as_uuid(),
            Self::Project(id) => id.as_uuid(),
            Self::ApiKey(id) => id.as_uuid(),
            Self::Policy(id) => id.as_uuid(),
            Self::Session(id) => id.as_uuid(),
        }
    }

    /// Rebuilds a target from its columns.
    #[must_use]
    pub const fn from_parts(target_type: TargetType, target_id: Uuid) -> Self {
        match target_type {
            TargetType::Tenant => Self::Tenant(TenantId::from_uuid(target_id)),
            TargetType::Project => Self::Project(ProjectId::from_uuid(target_id)),
            TargetType::ApiKey => Self::ApiKey(ApiKeyId::from_uuid(target_id)),
            TargetType::Policy => Self::Policy(PolicyId::from_uuid(target_id)),
            TargetType::Session => Self::Session(SessionId::from_uuid(target_id)),
        }
    }
}

/// Metadata of actions that carry none: `{}`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoMetadata {}

/// `api_key.created`: `{ api_key_id }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyCreatedMetadata {
    /// The new key.
    pub api_key_id: ApiKeyId,
}

/// `api_key.revoked`: `{ api_key_id }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyRevokedMetadata {
    /// The revoked key.
    pub api_key_id: ApiKeyId,
}

/// `policy.created`: `{ policy_id }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCreatedMetadata {
    /// The new policy.
    pub policy_id: PolicyId,
}

/// `policy.version_created`: `{ policy_id, version }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVersionCreatedMetadata {
    /// The policy.
    pub policy_id: PolicyId,
    /// The new version number (≥ 1).
    pub version: u32,
}

/// `session.created`: `{ policy_id, policy_version }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCreatedMetadata {
    /// The pinned policy.
    pub policy_id: PolicyId,
    /// The pinned policy version.
    pub policy_version: u32,
}

/// `session.completed`: `{ decision_id, outcome }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCompletedMetadata {
    /// The recorded decision.
    pub decision_id: DecisionId,
    /// Its outcome.
    pub outcome: DecisionOutcome,
}

/// `session.canceled` and `session.expired`: `{ from_status }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEndedMetadata {
    /// The status before the transition.
    pub from_status: SessionStatus,
}

/// `retention.purged`: `{ sessions }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPurgedMetadata {
    /// How many session aggregates were deleted.
    pub sessions: u64,
}

/// An action together with its typed metadata. The action is implied by the variant, so
/// the two can never disagree.
///
/// Serialized as `{"action": "...", "metadata": {...}}`. Storage keeps the two in separate
/// columns: use [`AuditMetadata::action`] and [`AuditMetadata::metadata_json`] to write and
/// [`AuditMetadata::from_parts`] to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "metadata", deny_unknown_fields)]
pub enum AuditMetadata {
    /// `tenant.created`.
    #[serde(rename = "tenant.created")]
    TenantCreated(NoMetadata),
    /// `project.created`.
    #[serde(rename = "project.created")]
    ProjectCreated(NoMetadata),
    /// `api_key.created`.
    #[serde(rename = "api_key.created")]
    ApiKeyCreated(ApiKeyCreatedMetadata),
    /// `api_key.revoked`.
    #[serde(rename = "api_key.revoked")]
    ApiKeyRevoked(ApiKeyRevokedMetadata),
    /// `policy.created`.
    #[serde(rename = "policy.created")]
    PolicyCreated(PolicyCreatedMetadata),
    /// `policy.version_created`.
    #[serde(rename = "policy.version_created")]
    PolicyVersionCreated(PolicyVersionCreatedMetadata),
    /// `session.created`.
    #[serde(rename = "session.created")]
    SessionCreated(SessionCreatedMetadata),
    /// `session.started`.
    #[serde(rename = "session.started")]
    SessionStarted(NoMetadata),
    /// `session.submitted`.
    #[serde(rename = "session.submitted")]
    SessionSubmitted(NoMetadata),
    /// `session.redaction_requested`.
    #[serde(rename = "session.redaction_requested")]
    SessionRedactionRequested(NoMetadata),
    /// `session.completed`.
    #[serde(rename = "session.completed")]
    SessionCompleted(SessionCompletedMetadata),
    /// `session.canceled`.
    #[serde(rename = "session.canceled")]
    SessionCanceled(SessionEndedMetadata),
    /// `session.expired`.
    #[serde(rename = "session.expired")]
    SessionExpired(SessionEndedMetadata),
    /// `retention.purged`.
    #[serde(rename = "retention.purged")]
    RetentionPurged(RetentionPurgedMetadata),
}

impl AuditMetadata {
    /// The action this metadata belongs to.
    #[must_use]
    pub const fn action(&self) -> AuditAction {
        match self {
            Self::TenantCreated(_) => AuditAction::TenantCreated,
            Self::ProjectCreated(_) => AuditAction::ProjectCreated,
            Self::ApiKeyCreated(_) => AuditAction::ApiKeyCreated,
            Self::ApiKeyRevoked(_) => AuditAction::ApiKeyRevoked,
            Self::PolicyCreated(_) => AuditAction::PolicyCreated,
            Self::PolicyVersionCreated(_) => AuditAction::PolicyVersionCreated,
            Self::SessionCreated(_) => AuditAction::SessionCreated,
            Self::SessionStarted(_) => AuditAction::SessionStarted,
            Self::SessionSubmitted(_) => AuditAction::SessionSubmitted,
            Self::SessionRedactionRequested(_) => AuditAction::SessionRedactionRequested,
            Self::SessionCompleted(_) => AuditAction::SessionCompleted,
            Self::SessionCanceled(_) => AuditAction::SessionCanceled,
            Self::SessionExpired(_) => AuditAction::SessionExpired,
            Self::RetentionPurged(_) => AuditAction::RetentionPurged,
        }
    }

    /// The `metadata` column: the per-action object alone.
    pub fn metadata_json(&self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::TenantCreated(m)
            | Self::ProjectCreated(m)
            | Self::SessionStarted(m)
            | Self::SessionSubmitted(m)
            | Self::SessionRedactionRequested(m) => serde_json::to_value(m),
            Self::ApiKeyCreated(m) => serde_json::to_value(m),
            Self::ApiKeyRevoked(m) => serde_json::to_value(m),
            Self::PolicyCreated(m) => serde_json::to_value(m),
            Self::PolicyVersionCreated(m) => serde_json::to_value(m),
            Self::SessionCreated(m) => serde_json::to_value(m),
            Self::SessionCompleted(m) => serde_json::to_value(m),
            Self::SessionCanceled(m) | Self::SessionExpired(m) => serde_json::to_value(m),
            Self::RetentionPurged(m) => serde_json::to_value(m),
        }
    }

    /// Rebuilds the metadata from the `action` and `metadata` columns, rejecting unknown or
    /// missing fields.
    pub fn from_parts(
        action: AuditAction,
        metadata: serde_json::Value,
    ) -> Result<Self, serde_json::Error> {
        use serde_json::from_value;
        Ok(match action {
            AuditAction::TenantCreated => Self::TenantCreated(from_value(metadata)?),
            AuditAction::ProjectCreated => Self::ProjectCreated(from_value(metadata)?),
            AuditAction::ApiKeyCreated => Self::ApiKeyCreated(from_value(metadata)?),
            AuditAction::ApiKeyRevoked => Self::ApiKeyRevoked(from_value(metadata)?),
            AuditAction::PolicyCreated => Self::PolicyCreated(from_value(metadata)?),
            AuditAction::PolicyVersionCreated => Self::PolicyVersionCreated(from_value(metadata)?),
            AuditAction::SessionCreated => Self::SessionCreated(from_value(metadata)?),
            AuditAction::SessionStarted => Self::SessionStarted(from_value(metadata)?),
            AuditAction::SessionSubmitted => Self::SessionSubmitted(from_value(metadata)?),
            AuditAction::SessionRedactionRequested => {
                Self::SessionRedactionRequested(from_value(metadata)?)
            }
            AuditAction::SessionCompleted => Self::SessionCompleted(from_value(metadata)?),
            AuditAction::SessionCanceled => Self::SessionCanceled(from_value(metadata)?),
            AuditAction::SessionExpired => Self::SessionExpired(from_value(metadata)?),
            AuditAction::RetentionPurged => Self::RetentionPurged(from_value(metadata)?),
        })
    }
}

/// One audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Id.
    pub id: AuditEventId,
    /// The tenant the event belongs to.
    pub tenant_id: TenantId,
    /// The project, for events about project-owned targets
    /// ([`TargetType::is_project_level`]); `None` for tenant-level events.
    #[serde(default)]
    pub project_id: Option<ProjectId>,
    /// Who acted.
    pub actor: AuditActor,
    /// What was acted on.
    pub target: AuditTarget,
    /// The Truvia request id, when the action ran inside a request.
    #[serde(default)]
    pub request_id: Option<RequestId>,
    /// The action and its metadata.
    pub metadata: AuditMetadata,
    /// When the action happened.
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
}

impl AuditEvent {
    /// The action, implied by the metadata.
    #[must_use]
    pub const fn action(&self) -> AuditAction {
        self.metadata.action()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn every_metadata() -> Vec<AuditMetadata> {
        let policy_id = PolicyId::from_uuid(Uuid::from_u128(1));
        let ended = SessionEndedMetadata {
            from_status: SessionStatus::InProgress,
        };
        vec![
            AuditMetadata::TenantCreated(NoMetadata {}),
            AuditMetadata::ProjectCreated(NoMetadata {}),
            AuditMetadata::ApiKeyCreated(ApiKeyCreatedMetadata {
                api_key_id: ApiKeyId::from_uuid(Uuid::from_u128(2)),
            }),
            AuditMetadata::ApiKeyRevoked(ApiKeyRevokedMetadata {
                api_key_id: ApiKeyId::from_uuid(Uuid::from_u128(2)),
            }),
            AuditMetadata::PolicyCreated(PolicyCreatedMetadata { policy_id }),
            AuditMetadata::PolicyVersionCreated(PolicyVersionCreatedMetadata {
                policy_id,
                version: 2,
            }),
            AuditMetadata::SessionCreated(SessionCreatedMetadata {
                policy_id,
                policy_version: 1,
            }),
            AuditMetadata::SessionStarted(NoMetadata {}),
            AuditMetadata::SessionSubmitted(NoMetadata {}),
            AuditMetadata::SessionRedactionRequested(NoMetadata {}),
            AuditMetadata::SessionCompleted(SessionCompletedMetadata {
                decision_id: DecisionId::from_uuid(Uuid::from_u128(3)),
                outcome: DecisionOutcome::UnableToVerify,
            }),
            AuditMetadata::SessionCanceled(ended),
            AuditMetadata::SessionExpired(ended),
            AuditMetadata::RetentionPurged(RetentionPurgedMetadata { sessions: 12 }),
        ]
    }

    #[test]
    fn every_action_has_one_metadata_variant() {
        let actions: Vec<_> = every_metadata().iter().map(AuditMetadata::action).collect();
        assert_eq!(actions, AuditAction::ALL);
    }

    #[test]
    fn metadata_round_trips_through_separate_columns() {
        for metadata in every_metadata() {
            let action = metadata.action();
            let column = metadata.metadata_json().unwrap();
            let stored = action.as_str().to_owned();
            let back = AuditMetadata::from_parts(stored.parse().unwrap(), column).unwrap();
            assert_eq!(back, metadata, "{action}");
        }
    }

    #[test]
    fn metadata_columns_match_the_architecture_table() {
        let columns: Vec<_> = every_metadata()
            .iter()
            .map(|m| (m.action().as_str(), m.metadata_json().unwrap()))
            .collect();
        let policy = "pol_00000000000000000000000000000001";
        assert_eq!(
            columns,
            vec![
                ("tenant.created", json!({})),
                ("project.created", json!({})),
                (
                    "api_key.created",
                    json!({"api_key_id": "key_00000000000000000000000000000002"})
                ),
                (
                    "api_key.revoked",
                    json!({"api_key_id": "key_00000000000000000000000000000002"})
                ),
                ("policy.created", json!({"policy_id": policy})),
                (
                    "policy.version_created",
                    json!({"policy_id": policy, "version": 2})
                ),
                (
                    "session.created",
                    json!({"policy_id": policy, "policy_version": 1})
                ),
                ("session.started", json!({})),
                ("session.submitted", json!({})),
                ("session.redaction_requested", json!({})),
                (
                    "session.completed",
                    json!({"decision_id": "dec_00000000000000000000000000000003", "outcome": "unable_to_verify"})
                ),
                ("session.canceled", json!({"from_status": "in_progress"})),
                ("session.expired", json!({"from_status": "in_progress"})),
                ("retention.purged", json!({"sessions": 12})),
            ]
        );
    }

    #[test]
    fn metadata_rejects_unknown_and_missing_fields() {
        let error =
            AuditMetadata::from_parts(AuditAction::SessionStarted, json!({"ip": "1.2.3.4"}));
        assert!(error.is_err());
        assert!(
            AuditMetadata::from_parts(
                AuditAction::SessionCompleted,
                json!({"decision_id": "dec_00000000000000000000000000000003"})
            )
            .is_err()
        );
        assert!(
            AuditMetadata::from_parts(
                AuditAction::RetentionPurged,
                json!({"sessions": 1, "external_ref": "user_1"})
            )
            .is_err()
        );
        assert!(
            AuditMetadata::from_parts(AuditAction::RetentionPurged, json!({"sessions": -1}))
                .is_err()
        );
    }

    #[test]
    fn tagged_serialization_rejects_unknown_fields() {
        let metadata = AuditMetadata::RetentionPurged(RetentionPurgedMetadata { sessions: 3 });
        let value = serde_json::to_value(metadata).unwrap();
        assert_eq!(
            value,
            json!({"action": "retention.purged", "metadata": {"sessions": 3}})
        );
        assert_eq!(
            serde_json::from_value::<AuditMetadata>(value).unwrap(),
            metadata
        );
        assert!(
            serde_json::from_value::<AuditMetadata>(
                json!({"action": "retention.purged", "metadata": {"sessions": 3}, "extra": 1})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<AuditMetadata>(
                json!({"action": "retention.purged", "metadata": {"sessions": 3, "extra": 1}})
            )
            .is_err()
        );
    }

    #[test]
    fn actors_map_to_columns_and_back() {
        let key = ApiKeyId::from_uuid(Uuid::from_u128(5));
        let session = SessionId::from_uuid(Uuid::from_u128(6));
        for actor in [
            AuditActor::ApiKey(key),
            AuditActor::Client(session),
            AuditActor::System,
            AuditActor::Admin,
        ] {
            let rebuilt = AuditActor::from_parts(actor.actor_type(), actor.actor_id()).unwrap();
            assert_eq!(rebuilt, actor);
        }
        assert_eq!(AuditActor::ApiKey(key).actor_id(), Some(key.as_uuid()));
        assert_eq!(AuditActor::System.actor_id(), None);
        assert_eq!(
            AuditActor::from_parts(ActorType::ApiKey, None),
            Err(InvalidActor)
        );
        assert_eq!(
            AuditActor::from_parts(ActorType::System, Some(Uuid::nil())),
            Err(InvalidActor)
        );
        let names: Vec<_> = ActorType::ALL.iter().map(|a| a.as_str()).collect();
        assert_eq!(names, ["api_key", "client", "system", "admin"]);
    }

    #[test]
    fn only_api_keys_policies_and_sessions_are_project_level() {
        let project_level: Vec<_> = TargetType::ALL
            .iter()
            .filter(|t| t.is_project_level())
            .map(|t| t.as_str())
            .collect();
        assert_eq!(project_level, ["api_key", "policy", "session"]);
    }

    #[test]
    fn targets_map_to_columns_and_back() {
        let uuid = Uuid::from_u128(9);
        for target_type in TargetType::ALL {
            let target = AuditTarget::from_parts(*target_type, uuid);
            assert_eq!(target.target_type(), *target_type);
            assert_eq!(target.target_id(), uuid);
        }
    }

    #[test]
    fn audit_event_serializes_without_personal_data_fields() {
        let tenant = TenantId::from_uuid(Uuid::from_u128(1));
        let event = AuditEvent {
            id: AuditEventId::from_uuid(Uuid::from_u128(2)),
            tenant_id: tenant,
            project_id: None,
            actor: AuditActor::System,
            target: AuditTarget::Tenant(tenant),
            request_id: None,
            metadata: AuditMetadata::RetentionPurged(RetentionPurgedMetadata { sessions: 4 }),
            occurred_at: OffsetDateTime::UNIX_EPOCH,
        };
        assert_eq!(event.action(), AuditAction::RetentionPurged);
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(
            value,
            json!({
                "id": "aud_00000000000000000000000000000002",
                "tenant_id": "ten_00000000000000000000000000000001",
                "project_id": null,
                "actor": {"type": "system"},
                "target": {"type": "tenant", "id": "ten_00000000000000000000000000000001"},
                "request_id": null,
                "metadata": {"action": "retention.purged", "metadata": {"sessions": 4}},
                "occurred_at": "1970-01-01T00:00:00Z"
            })
        );
        assert_eq!(serde_json::from_value::<AuditEvent>(value).unwrap(), event);
    }
}
