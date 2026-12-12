//! Who is calling, and the request they are calling in (docs/architecture.md §3.2, §9).

use truvia_domain::audit::AuditActor;
use truvia_domain::ids::{ApiKeyId, ProjectId, RequestId, SessionId, TenantId};
use truvia_domain::tenancy::Environment;
use truvia_engines::ResolveContext;
use truvia_store::Scope;

use crate::error::CoreError;

/// An authenticated caller: always one tenant and one project, with the project's
/// environment. Produced by [`crate::AuthService`]; every use case works inside its scope,
/// and resources of other scopes are [`CoreError::NotFound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Principal {
    /// The tenant.
    pub tenant_id: TenantId,
    /// The project.
    pub project_id: ProjectId,
    /// The project's environment (engine bindings and return-URL rules depend on it).
    pub environment: Environment,
    /// The credential that authenticated.
    pub actor: Actor,
}

/// Who acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Actor {
    /// A business backend, through an API key.
    ApiKey(ApiKeyId),
    /// The hosted page, through the session's client token.
    Client(SessionId),
    /// An operator (the admin CLI; dashboard users later).
    Admin,
    /// Truvia itself.
    System,
}

impl Actor {
    /// The audit-log actor.
    #[must_use]
    pub const fn audit_actor(self) -> AuditActor {
        match self {
            Self::ApiKey(id) => AuditActor::ApiKey(id),
            Self::Client(id) => AuditActor::Client(id),
            Self::Admin => AuditActor::Admin,
            Self::System => AuditActor::System,
        }
    }
}

impl Principal {
    /// The store scope of the principal's project.
    pub(crate) const fn scope(&self) -> Scope {
        Scope::project(self.tenant_id, self.project_id)
    }

    /// What engine resolution depends on.
    pub(crate) const fn resolve_context(&self) -> ResolveContext {
        ResolveContext {
            environment: self.environment,
            project_id: self.project_id,
        }
    }

    /// The API key of a business-API principal. Any other actor is rejected as
    /// unauthenticated: the business API is reachable with API keys only.
    pub(crate) const fn api_key(&self) -> Result<ApiKeyId, CoreError> {
        match self.actor {
            Actor::ApiKey(id) => Ok(id),
            Actor::Client(_) | Actor::Admin | Actor::System => Err(CoreError::Unauthenticated),
        }
    }

    /// The session of a hosted-page principal. Any other actor is rejected as
    /// unauthenticated: the client API is reachable with client tokens only.
    pub(crate) const fn client_session(&self) -> Result<SessionId, CoreError> {
        match self.actor {
            Actor::Client(id) => Ok(id),
            Actor::ApiKey(_) | Actor::Admin | Actor::System => Err(CoreError::Unauthenticated),
        }
    }
}

/// Per-request context passed to every use case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestCtx {
    /// The Truvia-generated request id (`X-Request-Id`), recorded in audit events and passed
    /// to engines. Never taken from a caller.
    pub request_id: RequestId,
}

impl RequestCtx {
    /// The context of the request `request_id`.
    #[must_use]
    pub const fn new(request_id: RequestId) -> Self {
        Self { request_id }
    }

    /// A context with a fresh request id, for work that no HTTP request triggered (admin
    /// commands, the periodic purge).
    #[must_use]
    pub fn generate() -> Self {
        Self::new(RequestId::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(actor: Actor) -> Principal {
        Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Test,
            actor,
        }
    }

    #[test]
    fn actors_map_onto_audit_actors() {
        let key = ApiKeyId::new();
        let session = SessionId::new();
        assert_eq!(Actor::ApiKey(key).audit_actor(), AuditActor::ApiKey(key));
        assert_eq!(
            Actor::Client(session).audit_actor(),
            AuditActor::Client(session)
        );
        assert_eq!(Actor::Admin.audit_actor(), AuditActor::Admin);
        assert_eq!(Actor::System.audit_actor(), AuditActor::System);
    }

    #[test]
    fn services_accept_only_their_actor_kind() {
        let key = ApiKeyId::new();
        let session = SessionId::new();
        assert_eq!(principal(Actor::ApiKey(key)).api_key(), Ok(key));
        assert_eq!(
            principal(Actor::Client(session)).client_session(),
            Ok(session)
        );
        for actor in [Actor::Client(session), Actor::Admin, Actor::System] {
            assert_eq!(principal(actor).api_key(), Err(CoreError::Unauthenticated));
        }
        for actor in [Actor::ApiKey(key), Actor::Admin, Actor::System] {
            assert_eq!(
                principal(actor).client_session(),
                Err(CoreError::Unauthenticated)
            );
        }
    }

    #[test]
    fn scope_and_resolve_context_follow_the_principal() {
        let p = principal(Actor::Admin);
        assert_eq!(p.scope(), Scope::project(p.tenant_id, p.project_id));
        assert_eq!(p.resolve_context().environment, Environment::Test);
        assert_eq!(p.resolve_context().project_id, p.project_id);
        assert_ne!(
            RequestCtx::generate().request_id,
            RequestCtx::generate().request_id
        );
    }
}
