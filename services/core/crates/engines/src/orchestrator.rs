//! The engine orchestrator (docs/architecture.md §5.6, §7).
//!
//! It receives planned checks, each with its resolved engine, and never consults a registry
//! or the database. Every dispatched check runs concurrently under the engine timeout; every
//! assessment is validated, and any violation becomes `engine_error` (fail closed).

use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt as _;
use time::OffsetDateTime;
use tokio::time::Instant;
use truvia_domain::check::{CheckErrorKind, CheckKey, CheckResult, CheckState, CheckStatus};
use truvia_domain::engine::{EngineKind, ProviderId};
use truvia_domain::evidence::EvidenceRef;
use truvia_domain::ids::{CheckId, RequestId};
use truvia_domain::policy::CheckOptions;

use crate::engine::{EngineAssessment, EngineRequest, VerificationEngine};

/// One session check to run, with the engine resolved for it.
#[derive(Clone)]
pub struct PlannedCheck {
    /// The session check.
    pub check_id: CheckId,
    /// Its policy key.
    pub key: CheckKey,
    /// Its engine kind.
    pub kind: EngineKind,
    /// The resolved engine; `None` when the kind is not bound.
    pub engine: Option<Arc<dyn VerificationEngine>>,
    /// The evidence bound to this check (at most 16), in binding order.
    pub evidence: Vec<EvidenceRef>,
    /// The check's options, validated and with defaults filled in. Their kind must be
    /// `kind`.
    pub options: CheckOptions,
}

/// Whether the orchestrator runs a planned check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dispatch {
    /// The check runs. An unbound check also runs: it errors immediately with
    /// `engine_unavailable`.
    Run,
    /// The engine requires evidence and none is bound. The check is not run and stays
    /// `pending`, which reads as `check_missing`.
    NotDispatched,
}

impl PlannedCheck {
    /// The dispatch rule (docs/architecture.md §5.7): a check whose bound engine requires
    /// evidence and that has none is not dispatched; every other check is. `truvia-core`
    /// uses it to mark the dispatched checks `running` before calling
    /// [`Orchestrator::run`], which applies the same rule.
    #[must_use]
    pub fn dispatch(&self) -> Dispatch {
        match &self.engine {
            Some(engine) if engine.descriptor().requires_evidence && self.evidence.is_empty() => {
                Dispatch::NotDispatched
            }
            _ => Dispatch::Run,
        }
    }
}

impl fmt::Debug for PlannedCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Evidence is summarized: URIs must never reach logs.
        f.debug_struct("PlannedCheck")
            .field("check_id", &self.check_id)
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("engine", &self.engine)
            .field("evidence_count", &self.evidence.len())
            .field("options", &self.options)
            .finish()
    }
}

/// How a dispatched check ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// The engine returned a valid assessment.
    Completed(CheckResult),
    /// The check failed to run.
    Errored {
        /// Why.
        error: CheckErrorKind,
        /// The bound engine's provider id (from its descriptor), or `None` when no engine was
        /// bound.
        provider: Option<ProviderId>,
    },
}

/// The run of one dispatched check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRun {
    /// The session check.
    pub check_id: CheckId,
    /// When the orchestrator started the check.
    pub started_at: OffsetDateTime,
    /// When the check ended; also the result's `completed_at`.
    pub completed_at: OffsetDateTime,
    /// How it ended.
    pub outcome: RunOutcome,
}

impl CheckRun {
    /// The check's state for the evaluator.
    #[must_use]
    pub fn state(&self) -> CheckState {
        match &self.outcome {
            RunOutcome::Completed(result) => CheckState::Completed(result.clone()),
            RunOutcome::Errored { error, .. } => CheckState::Errored(*error),
        }
    }

    /// The persisted check status: `completed` or `errored`.
    #[must_use]
    pub const fn status(&self) -> CheckStatus {
        match self.outcome {
            RunOutcome::Completed(_) => CheckStatus::Completed,
            RunOutcome::Errored { .. } => CheckStatus::Errored,
        }
    }

    /// The provider to persist with the check: the implementation that produced a result, or
    /// the bound provider of an errored check.
    #[must_use]
    pub fn provider_id(&self) -> Option<&ProviderId> {
        match &self.outcome {
            RunOutcome::Completed(result) => Some(result.provider.id()),
            RunOutcome::Errored { provider, .. } => provider.as_ref(),
        }
    }
}

/// Runs planned checks concurrently, each under the engine timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Orchestrator {
    engine_timeout: Duration,
}

impl Orchestrator {
    /// An orchestrator imposing `engine_timeout` (`TRUVIA_ENGINE_TIMEOUT_MS`) on every check.
    #[must_use]
    pub const fn new(engine_timeout: Duration) -> Self {
        Self { engine_timeout }
    }

    /// The per-check timeout.
    #[must_use]
    pub const fn engine_timeout(&self) -> Duration {
        self.engine_timeout
    }

    /// Runs every dispatched check of `plan` concurrently and returns their runs in plan
    /// order. Checks that are not dispatched ([`PlannedCheck::dispatch`]) produce no run.
    ///
    /// Per check:
    ///
    /// * no engine → `engine_unavailable` (provider `None`);
    /// * the engine's descriptor kind, or the options' kind, differs from the check's kind →
    ///   `engine_error`, without calling the engine;
    /// * more than 16 evidence references → `invalid_evidence`, without calling the engine;
    /// * no answer within the engine timeout → `timeout`;
    /// * [`EngineError`](crate::EngineError) → its [`CheckErrorKind`]; a panicking engine →
    ///   `engine_error`;
    /// * an assessment that fails [`EngineAssessment::validate`] → `engine_error`.
    ///
    /// Errored runs of a bound engine carry its descriptor's provider id. A completed run's
    /// `CheckResult.provider` comes from the assessment's `implementation`, and its
    /// `completed_at` is stamped here. One log event is written per planned check, holding
    /// only the check id, kind, provider id, status, error (with a static cause) and
    /// duration.
    ///
    /// Dropping the returned future cancels every check still running.
    pub async fn run(&self, plan: Vec<PlannedCheck>, request_id: RequestId) -> Vec<CheckRun> {
        let mut dispatched = Vec::with_capacity(plan.len());
        for check in plan {
            match check.dispatch() {
                Dispatch::Run => dispatched.push(self.run_check(check, request_id)),
                Dispatch::NotDispatched => log_not_dispatched(&check),
            }
        }
        futures::future::join_all(dispatched).await
    }

    async fn run_check(&self, check: PlannedCheck, request_id: RequestId) -> CheckRun {
        let PlannedCheck {
            check_id,
            kind,
            engine,
            evidence,
            options,
            ..
        } = check;
        let started_at = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let attempt = match &engine {
            None => Attempt::failed(CheckErrorKind::EngineUnavailable, "unbound"),
            Some(engine) => {
                self.attempt(engine, kind, check_id, evidence, options, request_id)
                    .await
            }
        };
        // The wall clock may step backwards; a run never ends before it starts.
        let completed_at = OffsetDateTime::now_utc().max(started_at);
        let provider = engine
            .as_ref()
            .map(|engine| engine.descriptor().provider_id.clone());
        let (outcome, cause) = match attempt {
            Attempt::Assessed(assessment) => match assessment.validate(kind, completed_at) {
                Ok(result) => (RunOutcome::Completed(result), None),
                Err(violation) => (
                    RunOutcome::Errored {
                        error: CheckErrorKind::EngineError,
                        provider,
                    },
                    Some(violation.as_str()),
                ),
            },
            Attempt::Failed { error, cause } => {
                (RunOutcome::Errored { error, provider }, Some(cause))
            }
        };
        let run = CheckRun {
            check_id,
            started_at,
            completed_at,
            outcome,
        };
        log_run(&run, kind, clock.elapsed(), cause);
        run
    }

    async fn attempt(
        &self,
        engine: &Arc<dyn VerificationEngine>,
        kind: EngineKind,
        check_id: CheckId,
        evidence: Vec<EvidenceRef>,
        options: CheckOptions,
        request_id: RequestId,
    ) -> Attempt {
        if engine.descriptor().kind != kind {
            return Attempt::failed(CheckErrorKind::EngineError, "engine_kind_mismatch");
        }
        if options.kind() != kind {
            return Attempt::failed(CheckErrorKind::EngineError, "options_kind_mismatch");
        }
        let Ok(request) = EngineRequest::new(check_id, evidence, options, request_id) else {
            return Attempt::failed(CheckErrorKind::InvalidEvidence, "too_much_evidence");
        };
        // The call itself sits inside the future, so a panic while building the engine's
        // future is caught as well.
        let evaluation =
            AssertUnwindSafe(async move { engine.evaluate(request).await }).catch_unwind();
        match tokio::time::timeout(self.engine_timeout, evaluation).await {
            Err(_elapsed) => Attempt::failed(CheckErrorKind::Timeout, "timeout"),
            Ok(Err(_panic)) => Attempt::failed(CheckErrorKind::EngineError, "panic"),
            Ok(Ok(Err(error))) => Attempt::failed(error.check_error_kind(), error.cause()),
            Ok(Ok(Ok(assessment))) => Attempt::Assessed(assessment),
        }
    }
}

enum Attempt {
    Assessed(EngineAssessment),
    Failed {
        error: CheckErrorKind,
        cause: &'static str,
    },
}

impl Attempt {
    const fn failed(error: CheckErrorKind, cause: &'static str) -> Self {
        Self::Failed { error, cause }
    }
}

/// The one log event of a run. Fields: check id, kind, provider id, status, error and its
/// static cause, duration. Never evidence, results, signals or provider text.
fn log_run(run: &CheckRun, kind: EngineKind, elapsed: Duration, cause: Option<&'static str>) {
    let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let provider = run.provider_id().map(ProviderId::as_str);
    match &run.outcome {
        RunOutcome::Completed(_) => tracing::info!(
            check_id = %run.check_id,
            kind = kind.as_str(),
            provider,
            status = "completed",
            duration_ms,
            "engine check completed"
        ),
        // Expected while a kind is unbound (every check, today): not a warning.
        RunOutcome::Errored { error, .. } if *error == CheckErrorKind::EngineUnavailable => {
            tracing::info!(
                check_id = %run.check_id,
                kind = kind.as_str(),
                provider,
                status = "errored",
                error = error.as_str(),
                cause,
                duration_ms,
                "engine check errored"
            );
        }
        RunOutcome::Errored { error, .. } => tracing::warn!(
            check_id = %run.check_id,
            kind = kind.as_str(),
            provider,
            status = "errored",
            error = error.as_str(),
            cause,
            duration_ms,
            "engine check errored"
        ),
    }
}

fn log_not_dispatched(check: &PlannedCheck) {
    let provider = check
        .engine
        .as_ref()
        .map(|engine| engine.descriptor().provider_id.as_str());
    tracing::info!(
        check_id = %check.check_id,
        kind = check.kind.as_str(),
        provider,
        status = "not_dispatched",
        "engine check not dispatched: no evidence bound"
    );
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use tokio::sync::Barrier;
    use truvia_domain::check::CheckOutcome;
    use truvia_domain::engine::{AssuranceLevel, Confidence, RiskScore};
    use truvia_domain::evidence::{EvidenceKind, EvidenceUri, Sha256Digest};
    use truvia_domain::ids::EvidenceId;
    use truvia_domain::signal::Severity;

    use super::*;
    use crate::engine::{EngineDescriptor, EngineError, EngineSignal, ImplementationRef};
    use crate::testing::MockEngine;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn evidence() -> EvidenceRef {
        EvidenceRef::new(
            EvidenceKind::Image,
            "selfie",
            EvidenceUri::new(EvidenceId::new()),
            "image/jpeg",
            Sha256Digest::from_bytes([1; 32]),
            2_048,
        )
        .unwrap()
    }

    fn planned(kind: EngineKind, engine: Option<Arc<dyn VerificationEngine>>) -> PlannedCheck {
        PlannedCheck {
            check_id: CheckId::new(),
            key: CheckKey::default_for(kind),
            kind,
            engine,
            evidence: vec![evidence()],
            options: CheckOptions::default_for(kind),
        }
    }

    fn mock(kind: EngineKind) -> Arc<MockEngine> {
        Arc::new(MockEngine::new(kind))
    }

    fn assessment() -> EngineAssessment {
        EngineAssessment {
            outcome: CheckOutcome::Fail,
            risk_score: Some(0.72),
            confidence: Some(0.9),
            assurance: AssuranceLevel::None,
            signals: vec![EngineSignal {
                code: "face.presentation_attack_suspected".to_owned(),
                severity: Severity::High,
                confidence: Some(0.8),
            }],
            implementation: ImplementationRef::new("mock:impl-v2", "2.0.1"),
        }
    }

    async fn run_one(check: PlannedCheck) -> CheckRun {
        let mut runs = Orchestrator::new(TIMEOUT)
            .run(vec![check], RequestId::new())
            .await;
        assert_eq!(runs.len(), 1);
        runs.remove(0)
    }

    fn errored(run: &CheckRun) -> (CheckErrorKind, Option<&str>) {
        match &run.outcome {
            RunOutcome::Errored { error, provider } => {
                (*error, provider.as_ref().map(ProviderId::as_str))
            }
            RunOutcome::Completed(_) => panic!("expected an errored run, got {run:?}"),
        }
    }

    // ---- dispatch rule ---------------------------------------------------------------

    #[test]
    fn dispatch_rule() {
        let requiring: Arc<dyn VerificationEngine> =
            Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_requires_evidence(true));
        let not_requiring: Arc<dyn VerificationEngine> =
            Arc::new(MockEngine::new(EngineKind::FaceLiveness));
        let cases = [
            (None, false, Dispatch::Run),
            (None, true, Dispatch::Run),
            (Some(Arc::clone(&requiring)), false, Dispatch::NotDispatched),
            (Some(Arc::clone(&requiring)), true, Dispatch::Run),
            (Some(Arc::clone(&not_requiring)), false, Dispatch::Run),
            (Some(Arc::clone(&not_requiring)), true, Dispatch::Run),
        ];
        for (index, (engine, with_evidence, expected)) in cases.into_iter().enumerate() {
            let mut check = planned(EngineKind::FaceLiveness, engine);
            if !with_evidence {
                check.evidence.clear();
            }
            assert_eq!(check.dispatch(), expected, "case {index}");
        }
    }

    #[tokio::test]
    async fn not_dispatched_checks_produce_no_run_and_are_never_called() {
        let engine =
            Arc::new(MockEngine::new(EngineKind::FaceLiveness).with_requires_evidence(true));
        let mut skipped = planned(EngineKind::FaceLiveness, Some(engine.clone()));
        skipped.evidence.clear();
        let unbound = planned(EngineKind::Voice, None);
        let unbound_id = unbound.check_id;
        let runs = Orchestrator::new(TIMEOUT)
            .run(vec![skipped, unbound], RequestId::new())
            .await;
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].check_id, unbound_id);
        assert_eq!(engine.request_count(), 0);
    }

    // ---- outcomes, stamping and requests ----------------------------------------------

    #[tokio::test]
    async fn a_valid_assessment_completes_and_stamps_the_implementation() {
        let engine = Arc::new(
            MockEngine::new(EngineKind::FaceLiveness)
                .with_provider_id(ProviderId::parse("mock:binding").unwrap())
                .with_assessment(assessment()),
        );
        let check = planned(EngineKind::FaceLiveness, Some(engine.clone()));
        let run = run_one(check).await;
        let RunOutcome::Completed(result) = &run.outcome else {
            panic!("expected a completed run, got {run:?}");
        };
        assert_eq!(result.outcome, CheckOutcome::Fail);
        assert_eq!(result.risk_score, Some(RiskScore::new(0.72).unwrap()));
        assert_eq!(result.confidence, Some(Confidence::new(0.9).unwrap()));
        assert_eq!(result.signals.len(), 1);
        // The provider comes from the assessment, never from the descriptor.
        assert_eq!(result.provider.id().as_str(), "mock:impl-v2");
        assert_eq!(result.provider.version(), "2.0.1");
        assert_eq!(
            run.provider_id().map(ProviderId::as_str),
            Some("mock:impl-v2")
        );
        // completed_at is stamped by the orchestrator.
        assert_eq!(result.completed_at, run.completed_at);
        assert!(run.started_at <= run.completed_at);
        assert_eq!(run.status(), CheckStatus::Completed);
        assert_eq!(run.state(), CheckState::Completed(result.clone()));
    }

    #[tokio::test]
    async fn the_engine_receives_the_check_evidence_options_and_request_id() {
        let engine = mock(EngineKind::Document);
        let mut check = planned(EngineKind::Document, Some(engine.clone()));
        check.evidence = vec![evidence(), evidence()];
        let expected_evidence = check.evidence.clone();
        let check_id = check.check_id;
        let request_id = RequestId::new();
        let runs = Orchestrator::new(TIMEOUT)
            .run(vec![check], request_id)
            .await;
        assert_eq!(runs.len(), 1);
        let requests = engine.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].check_id(), check_id);
        assert_eq!(requests[0].evidence(), expected_evidence.as_slice());
        assert_eq!(
            requests[0].options(),
            CheckOptions::default_for(EngineKind::Document)
        );
        assert_eq!(requests[0].request_id(), request_id);
    }

    #[tokio::test]
    async fn unbound_checks_report_engine_unavailable_without_provider() {
        let run = run_one(planned(EngineKind::Challenge, None)).await;
        assert_eq!(errored(&run), (CheckErrorKind::EngineUnavailable, None));
        assert_eq!(run.status(), CheckStatus::Errored);
        assert_eq!(
            run.state(),
            CheckState::Errored(CheckErrorKind::EngineUnavailable)
        );
        assert_eq!(run.provider_id(), None);
    }

    #[tokio::test]
    async fn engine_errors_map_to_check_errors_with_the_descriptor_provider() {
        let cases = [
            (EngineError::Unavailable, CheckErrorKind::EngineUnavailable),
            (
                EngineError::InvalidEvidence,
                CheckErrorKind::InvalidEvidence,
            ),
            (EngineError::Timeout, CheckErrorKind::Timeout),
            (
                EngineError::Internal("bad_status"),
                CheckErrorKind::EngineError,
            ),
        ];
        for (error, expected) in cases {
            let engine = MockEngine::new(EngineKind::Voice)
                .with_provider_id(ProviderId::parse("inference:voice-x").unwrap())
                .with_error(error);
            let run = run_one(planned(EngineKind::Voice, Some(Arc::new(engine)))).await;
            assert_eq!(
                errored(&run),
                (expected, Some("inference:voice-x")),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn every_validation_failure_is_an_engine_error() {
        type Mutation = fn(&mut EngineAssessment);
        let mutations: [Mutation; 10] = [
            |a| a.risk_score = Some(f64::NAN),
            |a| a.risk_score = Some(1.5),
            |a| a.confidence = Some(-0.01),
            |a| a.signals = vec![a.signals[0].clone(); 51],
            |a| a.signals[0].code = "face.unknown_condition".to_owned(),
            |a| a.signals[0].confidence = Some(f64::INFINITY),
            |a| a.assurance = AssuranceLevel::High,
            |a| a.implementation.id = "Not A Provider".to_owned(),
            |a| a.implementation.id = format!("mock:{}", "x".repeat(60)),
            |a| a.implementation.version = "v".repeat(65),
        ];
        for (index, mutate) in mutations.into_iter().enumerate() {
            let mut bad = assessment();
            mutate(&mut bad);
            let engine = MockEngine::new(EngineKind::FaceLiveness).with_assessment(bad);
            let run = run_one(planned(EngineKind::FaceLiveness, Some(Arc::new(engine)))).await;
            assert_eq!(
                errored(&run),
                (CheckErrorKind::EngineError, Some("mock:face_liveness")),
                "mutation {index}"
            );
        }
    }

    #[tokio::test]
    async fn assurance_ceilings_depend_on_the_kind() {
        let mut low = assessment();
        low.outcome = CheckOutcome::Pass;
        low.signals.clear();
        low.assurance = AssuranceLevel::Low;
        let challenge = MockEngine::new(EngineKind::Challenge).with_assessment(low.clone());
        let run = run_one(planned(EngineKind::Challenge, Some(Arc::new(challenge)))).await;
        assert!(matches!(run.outcome, RunOutcome::Completed(_)), "{run:?}");

        let media = MockEngine::new(EngineKind::Media).with_assessment(low);
        let run = run_one(planned(EngineKind::Media, Some(Arc::new(media)))).await;
        assert_eq!(errored(&run).0, CheckErrorKind::EngineError);
    }

    #[tokio::test]
    async fn an_engine_of_another_kind_is_never_called() {
        let engine = mock(EngineKind::Document);
        let run = run_one(planned(EngineKind::FaceLiveness, Some(engine.clone()))).await;
        assert_eq!(
            errored(&run),
            (CheckErrorKind::EngineError, Some("mock:document"))
        );
        assert_eq!(engine.request_count(), 0);
    }

    #[tokio::test]
    async fn options_of_another_kind_are_never_sent() {
        let engine = mock(EngineKind::FaceLiveness);
        let mut check = planned(EngineKind::FaceLiveness, Some(engine.clone()));
        check.options = CheckOptions::default_for(EngineKind::Voice);
        let run = run_one(check).await;
        assert_eq!(errored(&run).0, CheckErrorKind::EngineError);
        assert_eq!(engine.request_count(), 0);
    }

    #[tokio::test]
    async fn more_than_sixteen_evidence_references_are_invalid_evidence() {
        let engine = mock(EngineKind::FaceLiveness);
        let mut check = planned(EngineKind::FaceLiveness, Some(engine.clone()));
        check.evidence = vec![evidence(); 17];
        let run = run_one(check).await;
        assert_eq!(
            errored(&run),
            (CheckErrorKind::InvalidEvidence, Some("mock:face_liveness"))
        );
        assert_eq!(engine.request_count(), 0);
    }

    #[tokio::test]
    async fn a_panicking_engine_is_an_engine_error() {
        struct PanickingEngine(EngineDescriptor);

        #[async_trait]
        impl VerificationEngine for PanickingEngine {
            fn descriptor(&self) -> &EngineDescriptor {
                &self.0
            }

            async fn evaluate(&self, _: EngineRequest) -> Result<EngineAssessment, EngineError> {
                panic!("engine bug");
            }
        }

        let healthy = mock(EngineKind::Voice);
        let panicking = Arc::new(PanickingEngine(
            MockEngine::new(EngineKind::FaceLiveness)
                .descriptor()
                .clone(),
        ));
        let runs = Orchestrator::new(TIMEOUT)
            .run(
                vec![
                    planned(EngineKind::FaceLiveness, Some(panicking)),
                    planned(EngineKind::Voice, Some(healthy)),
                ],
                RequestId::new(),
            )
            .await;
        assert_eq!(
            errored(&runs[0]),
            (CheckErrorKind::EngineError, Some("mock:face_liveness"))
        );
        assert!(matches!(runs[1].outcome, RunOutcome::Completed(_)));
    }

    // ---- concurrency, timeouts and ordering ---------------------------------------------

    /// Completes only once every engine sharing the barrier has been called.
    struct BarrierEngine {
        descriptor: EngineDescriptor,
        barrier: Arc<Barrier>,
    }

    #[async_trait]
    impl VerificationEngine for BarrierEngine {
        fn descriptor(&self) -> &EngineDescriptor {
            &self.descriptor
        }

        async fn evaluate(&self, _: EngineRequest) -> Result<EngineAssessment, EngineError> {
            self.barrier.wait().await;
            let mut done = assessment();
            done.implementation = ImplementationRef::new("mock:barrier", "1");
            Ok(done)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn all_checks_overlap() {
        let barrier = Arc::new(Barrier::new(3));
        let plan: Vec<_> = [
            EngineKind::FaceLiveness,
            EngineKind::Document,
            EngineKind::Voice,
        ]
        .into_iter()
        .map(|kind| {
            let engine = BarrierEngine {
                descriptor: MockEngine::new(kind).descriptor().clone(),
                barrier: Arc::clone(&barrier),
            };
            planned(kind, Some(Arc::new(engine)))
        })
        .collect();
        // Run sequentially, the first engine would wait at the barrier until it timed out.
        let runs = Orchestrator::new(TIMEOUT).run(plan, RequestId::new()).await;
        assert_eq!(runs.len(), 3);
        for run in &runs {
            assert!(matches!(run.outcome, RunOutcome::Completed(_)), "{run:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn checks_run_concurrently_under_their_own_timeout() {
        let fast = MockEngine::new(EngineKind::FaceLiveness).with_delay(Duration::from_secs(3));
        let slow = MockEngine::new(EngineKind::Document)
            .with_provider_id(ProviderId::parse("inference:slow-doc").unwrap())
            .with_delay(Duration::from_secs(60));
        let medium = MockEngine::new(EngineKind::Voice).with_delay(Duration::from_secs(9));
        let plan = vec![
            planned(EngineKind::FaceLiveness, Some(Arc::new(fast))),
            planned(EngineKind::Document, Some(Arc::new(slow))),
            planned(EngineKind::Voice, Some(Arc::new(medium))),
        ];
        let started = Instant::now();
        let runs = Orchestrator::new(TIMEOUT).run(plan, RequestId::new()).await;
        // The slowest check is cut off at the timeout; sequential execution would take
        // 3 + 10 + 9 seconds.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= TIMEOUT && elapsed < TIMEOUT + Duration::from_secs(1),
            "{elapsed:?}"
        );
        assert!(matches!(runs[0].outcome, RunOutcome::Completed(_)));
        assert_eq!(
            errored(&runs[1]),
            (CheckErrorKind::Timeout, Some("inference:slow-doc"))
        );
        assert!(matches!(runs[2].outcome, RunOutcome::Completed(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_answering_at_the_timeout_boundary_times_out() {
        let engine =
            MockEngine::new(EngineKind::Voice).with_delay(TIMEOUT + Duration::from_millis(1));
        let run = run_one(planned(EngineKind::Voice, Some(Arc::new(engine)))).await;
        assert_eq!(errored(&run), (CheckErrorKind::Timeout, Some("mock:voice")));

        let engine =
            MockEngine::new(EngineKind::Voice).with_delay(TIMEOUT - Duration::from_millis(1));
        let run = run_one(planned(EngineKind::Voice, Some(Arc::new(engine)))).await;
        assert!(matches!(run.outcome, RunOutcome::Completed(_)), "{run:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn runs_come_back_in_plan_order() {
        let kinds = [
            (EngineKind::FaceLiveness, 5),
            (EngineKind::Document, 1),
            (EngineKind::Voice, 3),
            (EngineKind::Media, 0),
            (EngineKind::Challenge, 2),
        ];
        let mut plan: Vec<_> = kinds
            .into_iter()
            .map(|(kind, delay)| {
                let engine = MockEngine::new(kind).with_delay(Duration::from_secs(delay));
                planned(kind, Some(Arc::new(engine)))
            })
            .collect();
        plan.insert(2, planned(EngineKind::BotDevice, None));
        let expected: Vec<_> = plan.iter().map(|check| check.check_id).collect();
        let runs = Orchestrator::new(TIMEOUT).run(plan, RequestId::new()).await;
        let actual: Vec<_> = runs.iter().map(|run| run.check_id).collect();
        assert_eq!(actual, expected);
        assert_eq!(errored(&runs[2]), (CheckErrorKind::EngineUnavailable, None));
    }

    #[tokio::test]
    async fn an_empty_plan_produces_no_runs() {
        let runs = Orchestrator::new(TIMEOUT)
            .run(Vec::new(), RequestId::new())
            .await;
        assert!(runs.is_empty());
        assert_eq!(Orchestrator::new(TIMEOUT).engine_timeout(), TIMEOUT);
    }

    #[test]
    fn planned_check_debug_never_prints_evidence_uris() {
        let check = planned(
            EngineKind::FaceLiveness,
            Some(mock(EngineKind::FaceLiveness)),
        );
        let uri = check.evidence[0].uri().to_string();
        let debug = format!("{check:?}");
        assert!(!debug.contains(&uri), "{debug}");
        assert!(debug.contains("evidence_count: 1"), "{debug}");
        assert!(debug.contains("mock:face_liveness"), "{debug}");
    }
}
