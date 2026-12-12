//! `GET /v1/engines`: the engine kinds this deployment knows and whether each can run for the
//! principal's environment (docs/api/v1.md "Engines").

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use futures::future::join_all;
use truvia_domain::engine::EngineKind;

use crate::error::CoreError;
use crate::principal::{Principal, RequestCtx};
use crate::shared::{Shared, availability_of};
use crate::views::EngineView;

/// The engine catalog.
#[derive(Clone)]
pub struct EngineCatalog {
    shared: Arc<Shared>,
}

impl fmt::Debug for EngineCatalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineCatalog").finish_non_exhaustive()
    }
}

impl EngineCatalog {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Every engine kind, in [`EngineKind::ALL`] order, with the provider bound for the
    /// principal's environment (or none), its availability (`unavailable` when unbound or
    /// when the engine does not answer in time) and the kind's `max_assurance`. Requires an
    /// API-key principal. Availability is queried concurrently.
    pub async fn list(
        &self,
        principal: &Principal,
        _input: (),
        _ctx: &RequestCtx,
    ) -> Result<Vec<EngineView>, CoreError> {
        principal.api_key()?;
        let mut bound: HashMap<_, _> = self
            .shared
            .resolver
            .bindings(&principal.resolve_context())
            .into_iter()
            .filter_map(|(kind, engine)| engine.map(|engine| (kind, engine)))
            .collect();
        let engines: Vec<_> = EngineKind::ALL
            .iter()
            .map(|kind| (*kind, bound.remove(kind)))
            .collect();
        let availability = join_all(
            engines
                .iter()
                .map(|(_, engine)| availability_of(engine.as_ref())),
        )
        .await;
        Ok(engines
            .into_iter()
            .zip(availability)
            .map(|((kind, engine), availability)| EngineView {
                kind,
                availability,
                provider: engine.map(|engine| engine.descriptor().provider_id.clone()),
                max_assurance: kind.max_assurance(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use truvia_domain::engine::AssuranceLevel;
    use truvia_domain::ids::{ApiKeyId, ProjectId, SessionId, TenantId};
    use truvia_domain::tenancy::Environment;
    use truvia_engines::testing::{MockEngine, StaticResolver};
    use truvia_engines::{Availability, VerificationEngine};

    use super::*;
    use crate::principal::Actor;
    use crate::test_support;

    fn principal(environment: Environment, actor: Actor) -> Principal {
        Principal {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment,
            actor,
        }
    }

    #[tokio::test]
    async fn every_kind_is_listed_in_order_with_its_binding() {
        let liveness: Arc<dyn VerificationEngine> =
            Arc::new(MockEngine::new(EngineKind::FaceLiveness));
        let voice_down: Arc<dyn VerificationEngine> = Arc::new(
            MockEngine::new(EngineKind::Voice).with_availability(Availability::Unavailable),
        );
        let live_only: Arc<dyn VerificationEngine> =
            Arc::new(MockEngine::new(EngineKind::Document));
        let resolver = StaticResolver::new()
            .with_engine(liveness)
            .with_engine(voice_down)
            .with_engine_for(Environment::Live, live_only);
        let core = test_support::core(Arc::new(resolver), Vec::new());
        let ctx = RequestCtx::generate();

        let test = principal(Environment::Test, Actor::ApiKey(ApiKeyId::new()));
        let engines = core.engines.list(&test, (), &ctx).await.unwrap();
        let kinds: Vec<_> = engines.iter().map(|engine| engine.kind).collect();
        assert_eq!(kinds, EngineKind::ALL);
        assert_eq!(engines[0].availability, Availability::Available);
        assert_eq!(
            engines[0].provider.as_ref().map(|id| id.as_str()),
            Some("mock:face_liveness")
        );
        assert_eq!(engines[0].max_assurance, AssuranceLevel::Substantial);
        assert_eq!(engines[1].provider, None, "document is bound for live only");
        assert_eq!(engines[1].availability, Availability::Unavailable);
        assert_eq!(engines[2].availability, Availability::Unavailable);
        assert!(engines[2].provider.is_some());
        assert_eq!(engines[3].max_assurance, AssuranceLevel::None);
        assert_eq!(engines[5].max_assurance, AssuranceLevel::Low);

        let live = principal(Environment::Live, Actor::ApiKey(ApiKeyId::new()));
        let engines = core.engines.list(&live, (), &ctx).await.unwrap();
        assert_eq!(
            engines[1].provider.as_ref().map(|id| id.as_str()),
            Some("mock:document")
        );
        assert_eq!(engines[1].availability, Availability::Available);
    }

    #[tokio::test]
    async fn nothing_bound_means_every_kind_is_unavailable() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let p = principal(Environment::Test, Actor::ApiKey(ApiKeyId::new()));
        let engines = core
            .engines
            .list(&p, (), &RequestCtx::generate())
            .await
            .unwrap();
        assert_eq!(engines.len(), EngineKind::ALL.len());
        assert!(
            engines.iter().all(|engine| engine.provider.is_none()
                && engine.availability == Availability::Unavailable)
        );
    }

    #[tokio::test]
    async fn the_catalog_requires_an_api_key_principal() {
        let core = test_support::core(test_support::resolver(), Vec::new());
        let p = principal(Environment::Test, Actor::Client(SessionId::new()));
        assert_eq!(
            core.engines.list(&p, (), &RequestCtx::generate()).await,
            Err(CoreError::Unauthenticated)
        );
    }
}
