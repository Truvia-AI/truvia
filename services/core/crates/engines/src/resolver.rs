//! Engine resolution (docs/architecture.md §3.2, §7).
//!
//! `truvia-core` resolves an engine per check through [`EngineResolver::resolve`]. Bindings are
//! keyed by `(environment, kind)`; the v0.1 resolver ignores `project_id`. Engines stay
//! tenant-blind: future per-project credentials are resolved into the engine instance, never
//! passed as tenant identity.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use truvia_domain::engine::EngineKind;
use truvia_domain::ids::ProjectId;
use truvia_domain::tenancy::Environment;

use crate::bindings::{EngineBinding, EngineBindings};
use crate::engine::VerificationEngine;

/// What a resolution may depend on: the principal's environment and project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResolveContext {
    /// The project's environment; bindings are keyed by it.
    pub environment: Environment,
    /// The project. Ignored in v0.1; reserved for per-project provider bindings.
    pub project_id: ProjectId,
}

/// Resolves the engine bound to an engine kind.
pub trait EngineResolver: Send + Sync {
    /// The engine bound to `kind` in this context, or `None` when the kind is not bound (its
    /// checks then report `engine_unavailable`).
    fn resolve(
        &self,
        kind: EngineKind,
        ctx: &ResolveContext,
    ) -> Option<Arc<dyn VerificationEngine>>;

    /// Every known engine kind, in `EngineKind::ALL` order, with its engine if bound (for
    /// `GET /v1/engines`). The default resolves each kind.
    fn bindings(
        &self,
        ctx: &ResolveContext,
    ) -> Vec<(EngineKind, Option<Arc<dyn VerificationEngine>>)> {
        EngineKind::ALL
            .iter()
            .map(|&kind| (kind, self.resolve(kind, ctx)))
            .collect()
    }
}

/// The deployment's resolver: a map from `(environment, kind)` to an engine instance, built
/// from `TRUVIA_ENGINES` by `truvia-server` (which owns the provider crates) with
/// [`ConfiguredResolver::from_bindings`]. An empty resolver binds nothing.
#[derive(Clone, Default)]
pub struct ConfiguredResolver {
    engines: HashMap<(Environment, EngineKind), Arc<dyn VerificationEngine>>,
}

impl ConfiguredResolver {
    /// A resolver that binds nothing (`TRUVIA_ENGINES` empty).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a resolver from parsed bindings, calling `build` once per binding to construct
    /// its engine. A suffix-less binding shares one engine instance between both
    /// environments.
    ///
    /// Each engine's descriptor must report the binding's kind and exactly its
    /// `provider:implementation` as `provider_id`; otherwise the result is a
    /// [`ResolverError`]. Errors returned by `build` are passed through unchanged, so the
    /// caller can name the binding (see [`EngineBinding::position`]).
    pub fn from_bindings<E, F>(bindings: &EngineBindings, mut build: F) -> Result<Self, E>
    where
        E: From<ResolverError>,
        F: FnMut(&EngineBinding) -> Result<Arc<dyn VerificationEngine>, E>,
    {
        let mut resolver = Self::new();
        for binding in bindings {
            let engine = build(binding)?;
            let descriptor = engine.descriptor();
            if descriptor.kind != binding.kind() {
                return Err(ResolverError::KindMismatch {
                    position: binding.position(),
                    expected: binding.kind(),
                    actual: descriptor.kind,
                }
                .into());
            }
            if descriptor.provider_id != *binding.provider_id() {
                return Err(ResolverError::ProviderMismatch {
                    position: binding.position(),
                }
                .into());
            }
            for &environment in binding.environments() {
                resolver.bind(environment, Arc::clone(&engine))?;
            }
        }
        Ok(resolver)
    }

    /// Binds `engine` to its descriptor's kind in `environment`. Fails if that pair is already
    /// bound.
    pub fn bind(
        &mut self,
        environment: Environment,
        engine: Arc<dyn VerificationEngine>,
    ) -> Result<(), ResolverError> {
        let kind = engine.descriptor().kind;
        if self.engines.contains_key(&(environment, kind)) {
            return Err(ResolverError::Duplicate { environment, kind });
        }
        self.engines.insert((environment, kind), engine);
        Ok(())
    }

    /// The number of bound `(environment, kind)` pairs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.engines.len()
    }

    /// Whether nothing is bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.engines.is_empty()
    }
}

impl EngineResolver for ConfiguredResolver {
    fn resolve(
        &self,
        kind: EngineKind,
        ctx: &ResolveContext,
    ) -> Option<Arc<dyn VerificationEngine>> {
        self.engines.get(&(ctx.environment, kind)).cloned()
    }
}

impl fmt::Debug for ConfiguredResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bound: Vec<_> = self
            .engines
            .iter()
            .map(|((environment, kind), engine)| {
                (
                    environment.as_str(),
                    kind.as_str(),
                    engine.descriptor().provider_id.as_str(),
                )
            })
            .collect();
        bound.sort_unstable();
        f.debug_struct("ConfiguredResolver")
            .field("engines", &bound)
            .finish()
    }
}

/// A resolver could not be built. Messages contain only positions, engine kinds and
/// environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResolverError {
    /// The `(environment, kind)` pair is already bound.
    #[error("{kind} is already bound for the {environment} environment")]
    Duplicate {
        /// The environment.
        environment: Environment,
        /// The engine kind.
        kind: EngineKind,
    },
    /// The engine built for a binding reports another kind.
    #[error(
        "the engine built for TRUVIA_ENGINES entry {position} reports the kind {actual} instead of {expected}"
    )]
    KindMismatch {
        /// 1-based position of the binding.
        position: usize,
        /// The binding's kind.
        expected: EngineKind,
        /// The kind the engine reports.
        actual: EngineKind,
    },
    /// The engine built for a binding reports a provider id other than the binding's.
    #[error(
        "the engine built for TRUVIA_ENGINES entry {position} reports a provider id other than the entry's"
    )]
    ProviderMismatch {
        /// 1-based position of the binding.
        position: usize,
    },
}

#[cfg(test)]
mod tests {
    use truvia_domain::engine::ProviderId;

    use super::*;
    use crate::testing::MockEngine;

    fn ctx(environment: Environment) -> ResolveContext {
        ResolveContext {
            environment,
            project_id: ProjectId::new(),
        }
    }

    fn mock_for(binding: &EngineBinding) -> Arc<dyn VerificationEngine> {
        Arc::new(MockEngine::new(binding.kind()).with_provider_id(binding.provider_id().clone()))
    }

    fn provider_of(engine: Option<Arc<dyn VerificationEngine>>) -> Option<String> {
        engine.map(|engine| engine.descriptor().provider_id.as_str().to_owned())
    }

    fn build(spec: &str) -> ConfiguredResolver {
        let bindings = EngineBindings::parse(spec).unwrap();
        ConfiguredResolver::from_bindings(&bindings, |binding| {
            Ok::<_, ResolverError>(mock_for(binding))
        })
        .unwrap()
    }

    #[test]
    fn an_empty_resolver_binds_nothing() {
        let resolver = build("");
        assert!(resolver.is_empty());
        for environment in Environment::ALL {
            let listed = resolver.bindings(&ctx(*environment));
            let kinds: Vec<_> = listed.iter().map(|(kind, _)| *kind).collect();
            assert_eq!(kinds, EngineKind::ALL);
            assert!(listed.iter().all(|(_, engine)| engine.is_none()));
        }
    }

    #[test]
    fn resolution_selects_the_environment() {
        let resolver = build(
            "face_liveness@live=inference:live-face, face_liveness@test=inference:test-face, document=inference:doc",
        );
        assert_eq!(resolver.len(), 4);
        let live = ctx(Environment::Live);
        let test = ctx(Environment::Test);
        assert_eq!(
            provider_of(resolver.resolve(EngineKind::FaceLiveness, &live)).as_deref(),
            Some("inference:live-face")
        );
        assert_eq!(
            provider_of(resolver.resolve(EngineKind::FaceLiveness, &test)).as_deref(),
            Some("inference:test-face")
        );
        assert_eq!(
            provider_of(resolver.resolve(EngineKind::Document, &live)).as_deref(),
            Some("inference:doc")
        );
        assert!(resolver.resolve(EngineKind::Voice, &live).is_none());

        // A suffix-less binding shares one engine instance between both environments.
        let live_doc = resolver.resolve(EngineKind::Document, &live).unwrap();
        let test_doc = resolver.resolve(EngineKind::Document, &test).unwrap();
        assert!(Arc::ptr_eq(&live_doc, &test_doc));

        // The project is ignored in v0.1.
        let other_project = ResolveContext {
            environment: Environment::Live,
            project_id: ProjectId::new(),
        };
        assert_eq!(
            provider_of(resolver.resolve(EngineKind::FaceLiveness, &other_project)).as_deref(),
            Some("inference:live-face")
        );
    }

    #[test]
    fn bindings_list_every_kind_in_order() {
        let resolver = build("voice@test=inference:voice,media=inference:media");
        let listed: Vec<_> = resolver
            .bindings(&ctx(Environment::Test))
            .into_iter()
            .map(|(kind, engine)| (kind.as_str(), provider_of(engine)))
            .collect();
        assert_eq!(
            listed,
            [
                ("face_liveness", None),
                ("document", None),
                ("voice", Some("inference:voice".to_owned())),
                ("media", Some("inference:media".to_owned())),
                ("bot_device", None),
                ("challenge", None),
            ]
        );
        let live: Vec<_> = resolver
            .bindings(&ctx(Environment::Live))
            .into_iter()
            .filter_map(|(kind, engine)| engine.map(|_| kind))
            .collect();
        assert_eq!(live, [EngineKind::Media]);
    }

    #[test]
    fn factory_errors_pass_through() {
        #[derive(Debug, PartialEq)]
        enum BuildError {
            UnknownProvider(usize),
            Resolver(ResolverError),
        }
        impl From<ResolverError> for BuildError {
            fn from(error: ResolverError) -> Self {
                Self::Resolver(error)
            }
        }
        let bindings = EngineBindings::parse("voice=inference:v,media=acme:m").unwrap();
        let result = ConfiguredResolver::from_bindings(&bindings, |binding| {
            if binding.provider() == "inference" {
                Ok(mock_for(binding))
            } else {
                Err(BuildError::UnknownProvider(binding.position()))
            }
        });
        assert_eq!(result.unwrap_err(), BuildError::UnknownProvider(2));
    }

    #[test]
    fn engines_must_match_their_binding() {
        let bindings = EngineBindings::parse("voice=inference:v, media=inference:m").unwrap();
        let wrong_kind = ConfiguredResolver::from_bindings(&bindings, |binding| {
            let kind = if binding.position() == 2 {
                EngineKind::Document
            } else {
                binding.kind()
            };
            Ok::<_, ResolverError>(Arc::new(
                MockEngine::new(kind).with_provider_id(binding.provider_id().clone()),
            ))
        });
        let error = wrong_kind.unwrap_err();
        assert_eq!(
            error,
            ResolverError::KindMismatch {
                position: 2,
                expected: EngineKind::Media,
                actual: EngineKind::Document,
            }
        );
        assert!(error.to_string().contains("entry 2"));

        let wrong_provider = ConfiguredResolver::from_bindings(&bindings, |binding| {
            Ok::<_, ResolverError>(Arc::new(
                MockEngine::new(binding.kind())
                    .with_provider_id(ProviderId::parse("inference:other").unwrap()),
            ))
        });
        assert_eq!(
            wrong_provider.unwrap_err(),
            ResolverError::ProviderMismatch { position: 1 }
        );
    }

    #[test]
    fn manual_binding_rejects_duplicates() {
        let mut resolver = ConfiguredResolver::new();
        resolver
            .bind(
                Environment::Live,
                Arc::new(MockEngine::new(EngineKind::Voice)),
            )
            .unwrap();
        resolver
            .bind(
                Environment::Test,
                Arc::new(MockEngine::new(EngineKind::Voice)),
            )
            .unwrap();
        assert_eq!(
            resolver.bind(
                Environment::Live,
                Arc::new(MockEngine::new(EngineKind::Voice))
            ),
            Err(ResolverError::Duplicate {
                environment: Environment::Live,
                kind: EngineKind::Voice,
            })
        );
        let debug = format!("{resolver:?}");
        assert!(debug.contains("mock:voice"), "{debug}");
    }
}
