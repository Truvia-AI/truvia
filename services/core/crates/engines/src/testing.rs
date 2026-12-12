//! Test doubles: [`MockEngine`], [`StaticResolver`] and [`StaticProbe`].
//!
//! Compiled only with the `testing` feature (enabled by dev-dependencies) or in this crate's
//! own unit tests, so the release binary never contains them (docs/architecture.md §7). They
//! produce scripted results and must never be wired into a running server.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use truvia_domain::check::CheckOutcome;
use truvia_domain::engine::{EngineKind, ProviderId};
use truvia_domain::evidence::EvidenceKind;
use truvia_domain::tenancy::Environment;

use crate::engine::{
    Availability, EngineAssessment, EngineDescriptor, EngineError, EngineRequest,
    ImplementationRef, VerificationEngine, evidence_formats,
};
use crate::probe::{ProbeReport, ProviderProbe};
use crate::resolver::{EngineResolver, ResolveContext};

/// The implementation version a [`MockEngine`] reports by default.
pub const MOCK_VERSION: &str = "mock";

/// A scriptable engine.
///
/// By default it passes at its kind's assurance ceiling, without scores or signals, naming
/// its descriptor's provider id and [`MOCK_VERSION`] as the implementation. Its descriptor
/// reports the provider id `mock:<kind>`, does not require evidence, and accepts the kind's
/// [`evidence_formats`]. The response, delay and availability can be scripted up front with
/// the `with_*` builders or changed later with the `set_*` methods. Every request it receives
/// is recorded, including requests that are later cut off by a timeout.
pub struct MockEngine {
    descriptor: EngineDescriptor,
    script: Mutex<Script>,
    requests: Mutex<Vec<EngineRequest>>,
}

#[derive(Clone)]
struct Script {
    response: Response,
    delay: Duration,
    availability: Availability,
}

#[derive(Clone)]
enum Response {
    DefaultPass,
    Assessment(EngineAssessment),
    Error(EngineError),
}

impl MockEngine {
    /// A passing engine of `kind`.
    #[must_use]
    pub fn new(kind: EngineKind) -> Self {
        Self {
            descriptor: EngineDescriptor {
                kind,
                provider_id: default_provider_id(kind),
                requires_evidence: false,
                accepted_evidence: evidence_formats(kind).to_vec(),
            },
            script: Mutex::new(Script {
                response: Response::DefaultPass,
                delay: Duration::ZERO,
                availability: Availability::Available,
            }),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Sets the descriptor's provider id (and so the default implementation id).
    #[must_use]
    pub fn with_provider_id(mut self, provider_id: ProviderId) -> Self {
        self.descriptor.provider_id = provider_id;
        self
    }

    /// Sets whether the descriptor requires evidence.
    #[must_use]
    pub fn with_requires_evidence(mut self, requires_evidence: bool) -> Self {
        self.descriptor.requires_evidence = requires_evidence;
        self
    }

    /// Sets the descriptor's accepted evidence formats.
    #[must_use]
    pub fn with_accepted_evidence(mut self, accepted: Vec<EvidenceKind>) -> Self {
        self.descriptor.accepted_evidence = accepted;
        self
    }

    /// Answers every request with `assessment` (validated by the orchestrator as usual).
    #[must_use]
    pub fn with_assessment(self, assessment: EngineAssessment) -> Self {
        self.set_assessment(assessment);
        self
    }

    /// Fails every request with `error`.
    #[must_use]
    pub fn with_error(self, error: EngineError) -> Self {
        self.set_error(error);
        self
    }

    /// Waits `delay` (on the tokio clock, so `tokio::time::pause` applies) before answering.
    #[must_use]
    pub fn with_delay(self, delay: Duration) -> Self {
        self.set_delay(delay);
        self
    }

    /// Reports `availability`.
    #[must_use]
    pub fn with_availability(self, availability: Availability) -> Self {
        self.set_availability(availability);
        self
    }

    /// From now on, answers with `assessment`.
    pub fn set_assessment(&self, assessment: EngineAssessment) {
        self.script().response = Response::Assessment(assessment);
    }

    /// From now on, fails with `error`.
    pub fn set_error(&self, error: EngineError) {
        self.script().response = Response::Error(error);
    }

    /// From now on, passes with the default assessment.
    pub fn set_default_pass(&self) {
        self.script().response = Response::DefaultPass;
    }

    /// From now on, waits `delay` before answering.
    pub fn set_delay(&self, delay: Duration) {
        self.script().delay = delay;
    }

    /// From now on, reports `availability`.
    pub fn set_availability(&self, availability: Availability) {
        self.script().availability = availability;
    }

    /// The default assessment of this engine: a pass at the kind's ceiling.
    #[must_use]
    pub fn default_assessment(&self) -> EngineAssessment {
        passing_assessment(self.descriptor.kind, self.descriptor.provider_id.as_str())
    }

    /// Every request received so far, in arrival order.
    #[must_use]
    pub fn requests(&self) -> Vec<EngineRequest> {
        lock(&self.requests).clone()
    }

    /// The number of requests received so far.
    #[must_use]
    pub fn request_count(&self) -> usize {
        lock(&self.requests).len()
    }

    fn script(&self) -> MutexGuard<'_, Script> {
        lock(&self.script)
    }
}

#[async_trait]
impl VerificationEngine for MockEngine {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    async fn availability(&self) -> Availability {
        self.script().availability
    }

    async fn evaluate(&self, request: EngineRequest) -> Result<EngineAssessment, EngineError> {
        lock(&self.requests).push(request);
        let Script {
            response, delay, ..
        } = self.script().clone();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        match response {
            Response::DefaultPass => Ok(self.default_assessment()),
            Response::Assessment(assessment) => Ok(assessment),
            Response::Error(error) => Err(error),
        }
    }
}

impl fmt::Debug for MockEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockEngine")
            .field("descriptor", &self.descriptor)
            .field("request_count", &self.request_count())
            .finish_non_exhaustive()
    }
}

/// A valid passing assessment for `kind`: `pass` at the kind's assurance ceiling, no scores,
/// no signals, implementation `{ id: implementation_id, version: "mock" }`.
#[must_use]
pub fn passing_assessment(kind: EngineKind, implementation_id: &str) -> EngineAssessment {
    EngineAssessment {
        outcome: CheckOutcome::Pass,
        risk_score: None,
        confidence: None,
        assurance: kind.max_assurance(),
        signals: Vec::new(),
        implementation: ImplementationRef::new(implementation_id, MOCK_VERSION),
    }
}

fn default_provider_id(kind: EngineKind) -> ProviderId {
    match ProviderId::parse(&format!("mock:{kind}")) {
        Ok(id) => id,
        // Kind wire names are short lowercase ASCII with underscores, so `mock:<kind>` always
        // matches the provider id grammar (a unit test covers every kind).
        Err(_) => unreachable!("`mock:<kind>` is a valid provider id"),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicking test thread must not poison the double for the others.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A resolver with fixed bindings, for tests.
///
/// [`StaticResolver::with_engine`] binds an engine for every environment;
/// [`StaticResolver::with_engine_for`] binds one for a single environment and takes
/// precedence. Later bindings of the same key replace earlier ones. The project is ignored.
#[derive(Clone, Default)]
pub struct StaticResolver {
    everywhere: HashMap<EngineKind, Arc<dyn VerificationEngine>>,
    per_environment: HashMap<(Environment, EngineKind), Arc<dyn VerificationEngine>>,
}

impl StaticResolver {
    /// A resolver that binds nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds `engine` to its descriptor's kind in every environment.
    #[must_use]
    pub fn with_engine(mut self, engine: Arc<dyn VerificationEngine>) -> Self {
        self.everywhere.insert(engine.descriptor().kind, engine);
        self
    }

    /// Binds `engine` to its descriptor's kind in `environment` only.
    #[must_use]
    pub fn with_engine_for(
        mut self,
        environment: Environment,
        engine: Arc<dyn VerificationEngine>,
    ) -> Self {
        self.per_environment
            .insert((environment, engine.descriptor().kind), engine);
        self
    }
}

impl EngineResolver for StaticResolver {
    fn resolve(
        &self,
        kind: EngineKind,
        ctx: &ResolveContext,
    ) -> Option<Arc<dyn VerificationEngine>> {
        self.per_environment
            .get(&(ctx.environment, kind))
            .or_else(|| self.everywhere.get(&kind))
            .cloned()
    }
}

impl fmt::Debug for StaticResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticResolver")
            .field("everywhere", &self.everywhere)
            .field("per_environment", &self.per_environment)
            .finish()
    }
}

/// A provider probe with a scripted report, for readiness tests.
#[derive(Debug)]
pub struct StaticProbe {
    name: &'static str,
    report: Mutex<ProbeReport>,
}

impl StaticProbe {
    /// A probe named `name` that always returns `report`.
    #[must_use]
    pub fn new(name: &'static str, report: ProbeReport) -> Self {
        Self {
            name,
            report: Mutex::new(report),
        }
    }

    /// From now on, returns `report`.
    pub fn set_report(&self, report: ProbeReport) {
        *lock(&self.report) = report;
    }
}

#[async_trait]
impl ProviderProbe for StaticProbe {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn probe(&self) -> ProbeReport {
        *lock(&self.report)
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::ids::{CheckId, ProjectId, RequestId};
    use truvia_domain::policy::CheckOptions;

    use super::*;
    use crate::probe::ProbeError;

    fn request(kind: EngineKind) -> EngineRequest {
        EngineRequest::new(
            CheckId::new(),
            Vec::new(),
            CheckOptions::default_for(kind),
            RequestId::new(),
        )
        .unwrap()
    }

    #[test]
    fn default_provider_ids_are_valid_for_every_kind() {
        for kind in EngineKind::ALL {
            let engine = MockEngine::new(*kind);
            assert_eq!(
                engine.descriptor().provider_id.as_str(),
                format!("mock:{kind}")
            );
            assert_eq!(
                engine.descriptor().accepted_evidence,
                evidence_formats(*kind)
            );
            assert!(!engine.descriptor().requires_evidence);
        }
    }

    #[tokio::test]
    async fn mock_engine_follows_its_script_and_records_requests() {
        let engine = MockEngine::new(EngineKind::Voice);
        assert_eq!(engine.availability().await, Availability::Available);
        let first = request(EngineKind::Voice);
        let pass = engine.evaluate(first.clone()).await.unwrap();
        assert_eq!(pass, passing_assessment(EngineKind::Voice, "mock:voice"));
        assert_eq!(pass.assurance, EngineKind::Voice.max_assurance());

        engine.set_error(EngineError::Unavailable);
        engine.set_availability(Availability::Unavailable);
        let second = request(EngineKind::Voice);
        assert_eq!(
            engine.evaluate(second.clone()).await,
            Err(EngineError::Unavailable)
        );
        assert_eq!(engine.availability().await, Availability::Unavailable);

        engine.set_default_pass();
        assert!(engine.evaluate(request(EngineKind::Voice)).await.is_ok());
        assert_eq!(engine.request_count(), 3);
        assert_eq!(engine.requests()[..2], [first, second]);
    }

    #[tokio::test(start_paused = true)]
    async fn mock_engine_delays_on_the_tokio_clock() {
        let engine = MockEngine::new(EngineKind::Media).with_delay(Duration::from_secs(30));
        let started = tokio::time::Instant::now();
        assert!(engine.evaluate(request(EngineKind::Media)).await.is_ok());
        assert!(started.elapsed() >= Duration::from_secs(30));
    }

    #[test]
    fn static_resolver_prefers_environment_bindings() {
        let everywhere: Arc<dyn VerificationEngine> = Arc::new(MockEngine::new(EngineKind::Voice));
        let live_only: Arc<dyn VerificationEngine> = Arc::new(
            MockEngine::new(EngineKind::Voice)
                .with_provider_id(ProviderId::parse("mock:live-voice").unwrap()),
        );
        let resolver = StaticResolver::new()
            .with_engine(everywhere)
            .with_engine_for(Environment::Live, live_only);
        let ctx = |environment| ResolveContext {
            environment,
            project_id: ProjectId::new(),
        };
        let provider = |environment| {
            resolver
                .resolve(EngineKind::Voice, &ctx(environment))
                .map(|engine| engine.descriptor().provider_id.as_str().to_owned())
        };
        assert_eq!(
            provider(Environment::Live).as_deref(),
            Some("mock:live-voice")
        );
        assert_eq!(provider(Environment::Test).as_deref(), Some("mock:voice"));
        assert!(
            resolver
                .resolve(EngineKind::Media, &ctx(Environment::Live))
                .is_none()
        );
        assert_eq!(
            resolver.bindings(&ctx(Environment::Test)).len(),
            EngineKind::ALL.len()
        );
    }

    #[tokio::test]
    async fn static_probe_returns_its_report() {
        let probe = StaticProbe::new("inference", ProbeReport::ok(2, None));
        assert_eq!(probe.name(), "inference");
        assert_eq!(probe.probe().await, ProbeReport::ok(2, None));
        probe.set_report(ProbeReport::failed(ProbeError::Unauthenticated, None));
        assert!(!probe.probe().await.is_ok());
    }
}
