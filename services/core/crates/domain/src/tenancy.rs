//! Tenants, projects and environments (docs/architecture.md §5.3).
//!
//! A tenant is the isolation boundary. A project belongs to one tenant and is bound to one
//! environment, which is stored **only** on the project. API keys act on exactly one project.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ids::{ProjectId, TenantId};
use crate::validation::Name;

wire_enum! {
    /// The environment a project (and therefore its API keys and sessions) belongs to.
    pub enum Environment {
        /// Production traffic. Return URLs must be `https`.
        Live => "live",
        /// Integration testing. Return URLs may also use `http` on loopback hosts.
        Test => "test",
    }
}

wire_enum! {
    /// Whether a tenant's credentials authenticate.
    pub enum TenantStatus {
        /// Credentials authenticate.
        Active => "active",
        /// Credentials stop authenticating.
        Suspended => "suspended",
    }
}

/// A customer organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    /// Id.
    pub id: TenantId,
    /// Display name.
    pub name: Name,
    /// Status; only `active` tenants' credentials authenticate.
    pub status: TenantStatus,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Tenant {
    /// Whether the tenant's credentials may authenticate.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == TenantStatus::Active
    }
}

/// An application within a tenant, bound to one environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// Id.
    pub id: ProjectId,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Display name.
    pub name: Name,
    /// The project's environment; the only place it is stored.
    pub environment: Environment,
    /// Creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// 2026-12-12T10:00:00Z
    fn ten_am() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_797_069_600).unwrap()
    }

    #[test]
    fn enums_use_documented_wire_names() {
        assert_eq!(Environment::ALL, &[Environment::Live, Environment::Test]);
        assert_eq!(Environment::Live.as_str(), "live");
        assert_eq!("test".parse::<Environment>().unwrap(), Environment::Test);
        assert!("production".parse::<Environment>().is_err());
        assert_eq!(TenantStatus::Suspended.to_string(), "suspended");
        assert_eq!(
            TenantStatus::try_from(String::from("active")).unwrap(),
            TenantStatus::Active
        );
    }

    #[test]
    fn tenant_activity_follows_status() {
        let mut tenant = Tenant {
            id: TenantId::new(),
            name: Name::parse("Acme").unwrap(),
            status: TenantStatus::Active,
            created_at: ten_am(),
        };
        assert!(tenant.is_active());
        tenant.status = TenantStatus::Suspended;
        assert!(!tenant.is_active());
    }

    #[test]
    fn project_serializes_with_rfc3339_timestamps() {
        let project = Project {
            id: ProjectId::from_uuid(uuid::Uuid::nil()),
            tenant_id: TenantId::from_uuid(uuid::Uuid::nil()),
            name: Name::parse("Web").unwrap(),
            environment: Environment::Test,
            created_at: ten_am(),
        };
        let value = serde_json::to_value(&project).unwrap();
        assert_eq!(
            value,
            json!({
                "id": "prj_00000000000000000000000000000000",
                "tenant_id": "ten_00000000000000000000000000000000",
                "name": "Web",
                "environment": "test",
                "created_at": "2026-12-12T10:00:00Z"
            })
        );
        assert_eq!(serde_json::from_value::<Project>(value).unwrap(), project);
    }
}
