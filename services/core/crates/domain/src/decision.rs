//! Decisions and policy evaluation (docs/architecture.md §5.8).
//!
//! [`evaluate`] is the pure, deterministic evaluator, version [`EVALUATOR_VERSION`]. It never
//! applies policy defaults: it consumes the expanded [`PolicySpec`] pinned by the session.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::check::{CheckErrorKind, CheckEvaluation, CheckKey, CheckOutcome, CheckState};
use crate::engine::{AssuranceLevel, EngineKind, RiskLevel, RiskScore};
use crate::ids::CheckId;
use crate::policy::PolicySpec;

/// The evaluator version recorded on every decision it produces. Any change that could alter
/// an outcome for an existing spec requires a new version.
pub const EVALUATOR_VERSION: &str = "1";

wire_enum! {
    /// A decision's outcome. Ordered by severity:
    /// `verified < review_required < unable_to_verify < rejected`. Anything other than
    /// `verified` means *not verified*.
    #[derive(PartialOrd, Ord)]
    pub enum DecisionOutcome {
        /// Every required check passed and nothing raised the outcome.
        Verified => "verified",
        /// A human should review the session.
        ReviewRequired => "review_required",
        /// The evidence was insufficient to decide.
        UnableToVerify => "unable_to_verify",
        /// A required check caused a rejection.
        Rejected => "rejected",
    }
}

impl DecisionOutcome {
    /// Severity rank: 0 (`verified`) to 3 (`rejected`).
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::ReviewRequired => 1,
            Self::UnableToVerify => 2,
            Self::Rejected => 3,
        }
    }

    /// Whether a decision with this outcome is final. Only `review_required` decisions can be
    /// superseded (by a future reviewer decision).
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::ReviewRequired)
    }
}

wire_enum! {
    /// Why a decision has its outcome (docs/api/v1.md). Open within v1.
    pub enum ReasonCode {
        /// Every required check passed; nothing raised the outcome.
        RequiredChecksPassed => "required_checks_passed",
        /// A required check never produced a result.
        CheckMissing => "check_missing",
        /// A required check's engine is not available.
        EngineUnavailable => "engine_unavailable",
        /// A required check failed to run (timeout, invalid evidence, engine error).
        CheckErrored => "check_errored",
        /// A required check's outcome was `fail`.
        CheckFailed => "check_failed",
        /// A required check's outcome was `inconclusive`.
        CheckInconclusive => "check_inconclusive",
        /// An advisory check failed (raises at most to `review_required`).
        AdvisoryCheckFailed => "advisory_check_failed",
        /// An advisory check received invalid evidence.
        AdvisoryCheckErrored => "advisory_check_errored",
        /// A required check's risk score reached `reject_threshold`.
        RiskAboveRejectThreshold => "risk_above_reject_threshold",
        /// A check's risk score reached `review_threshold`.
        RiskAboveReviewThreshold => "risk_above_review_threshold",
        /// All required checks passed below the policy's `min_assurance`.
        AssuranceBelowMinimum => "assurance_below_minimum",
    }
}

wire_enum! {
    /// Who recorded a decision. Open within v1 (`reviewer` is planned).
    pub enum DecidedBy {
        /// The evaluator, automatically.
        System => "system",
    }
}

/// One reason: `{ code, check_id, key, engine }`. The check fields are `None` for
/// decision-level reasons (`assurance_below_minimum`, `required_checks_passed`), and
/// `check_id` is also `None` for a policy check that has no evaluation at all.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Reason {
    /// The reason code.
    pub code: ReasonCode,
    /// The session check, when known.
    #[serde(default)]
    pub check_id: Option<CheckId>,
    /// The policy check key.
    #[serde(default)]
    pub key: Option<CheckKey>,
    /// The policy check's engine kind.
    #[serde(default)]
    pub engine: Option<EngineKind>,
}

/// The highest reported risk score and its band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// The highest risk score any completed check reported.
    pub score: RiskScore,
    /// Its band.
    pub level: RiskLevel,
}

impl RiskAssessment {
    /// The assessment for a score.
    #[must_use]
    pub fn from_score(score: RiskScore) -> Self {
        Self {
            score,
            level: score.level(),
        }
    }
}

/// The evaluator's output, before it is persisted as a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionDraft {
    /// The most severe candidate outcome.
    pub outcome: DecisionOutcome,
    /// The highest risk score over completed checks, or `None`.
    pub risk: Option<RiskAssessment>,
    /// The computed assurance if `verified`, else `none`.
    pub assurance: AssuranceLevel,
    /// Deduplicated reasons; `reasons[0]` explains the outcome.
    pub reasons: Vec<Reason>,
    /// [`EVALUATOR_VERSION`].
    pub evaluator_version: String,
}

/// A candidate outcome and the reason that implies it.
type Candidate = (DecisionOutcome, Reason);

/// Evaluates `policy` against the checks' states (evaluator version `"1"`).
///
/// 1. Iterates `policy.checks`, the only source of key, `required` and thresholds. Each
///    check's evaluation is looked up by key; a check without one counts as `Pending`, and
///    evaluations whose key is not in the policy are ignored.
/// 2. Required checks: `Pending`/`Running` → `unable_to_verify` (`check_missing`);
///    `Errored(engine_unavailable)` → `on_engine_unavailable`; any other error →
///    `unable_to_verify` (`check_errored`); `fail` → `on_check_failed`; `inconclusive` →
///    `on_check_inconclusive`. Whatever the outcome, a risk score at or above a set
///    `reject_threshold` → `rejected`, otherwise at or above `review_threshold` →
///    `review_required`.
/// 3. Advisory checks: `fail` → `review_required` (`advisory_check_failed`);
///    `Errored(invalid_evidence)` → `review_required` (`advisory_check_errored`); a risk score
///    at or above `review_threshold` → `review_required`. Nothing else has an effect.
/// 4. Assurance is the maximum over required checks that passed. If every required check
///    passed below `min_assurance` → `review_required` (`assurance_below_minimum`). It is
///    `review_required`, not `unable_to_verify`: turning one of those passes into an
///    `inconclusive` or a `fail` mapped to `review` must never give a less severe outcome.
/// 5. The outcome is the most severe candidate; none means `verified`
///    (`required_checks_passed`).
/// 6. `risk` is the maximum score over completed checks; `assurance` is reported only when
///    `verified`.
/// 7. Reasons are deduplicated and sorted by (implied severity descending, code, key).
///
/// Two fail-closed refinements apply only to inputs that a consistent session cannot
/// produce: an evaluation matches a policy check only if its engine kind matches too, and a
/// policy without any required check (rejected by validation) can never be `verified`.
#[must_use]
pub fn evaluate(policy: &PolicySpec, evaluations: &[CheckEvaluation]) -> DecisionDraft {
    let rules = &policy.decision;
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut max_risk: Option<RiskScore> = None;
    let mut assurance = AssuranceLevel::None;
    let mut every_required_passed = true;

    for check in &policy.checks {
        let evaluation = evaluations
            .iter()
            .find(|evaluation| evaluation.key == check.key && evaluation.engine == check.engine);
        let state = evaluation.map_or(&CheckState::Pending, |evaluation| &evaluation.state);
        let reason = |code| Reason {
            code,
            check_id: evaluation.map(|evaluation| evaluation.check_id),
            key: Some(check.key.clone()),
            engine: Some(check.engine),
        };
        let result = state.result();
        let score = result.and_then(|result| result.risk_score);
        if let Some(score) = score {
            max_risk = Some(max_risk.map_or(score, |current| current.max(score)));
        }

        if check.required {
            let state_candidate = match state {
                CheckState::Pending | CheckState::Running => {
                    Some((DecisionOutcome::UnableToVerify, ReasonCode::CheckMissing))
                }
                CheckState::Errored(CheckErrorKind::EngineUnavailable) => Some((
                    rules.on_engine_unavailable.outcome(),
                    ReasonCode::EngineUnavailable,
                )),
                CheckState::Errored(
                    CheckErrorKind::Timeout
                    | CheckErrorKind::InvalidEvidence
                    | CheckErrorKind::EngineError,
                ) => Some((DecisionOutcome::UnableToVerify, ReasonCode::CheckErrored)),
                CheckState::Completed(result) => match result.outcome {
                    CheckOutcome::Pass => None,
                    CheckOutcome::Fail => {
                        Some((rules.on_check_failed.outcome(), ReasonCode::CheckFailed))
                    }
                    CheckOutcome::Inconclusive => Some((
                        rules.on_check_inconclusive.outcome(),
                        ReasonCode::CheckInconclusive,
                    )),
                },
            };
            if let Some((outcome, code)) = state_candidate {
                candidates.push((outcome, reason(code)));
            }
            if let Some(score) = score {
                let value = score.get();
                if rules
                    .reject_threshold
                    .is_some_and(|threshold| value >= threshold)
                {
                    candidates.push((
                        DecisionOutcome::Rejected,
                        reason(ReasonCode::RiskAboveRejectThreshold),
                    ));
                } else if value >= rules.review_threshold {
                    candidates.push((
                        DecisionOutcome::ReviewRequired,
                        reason(ReasonCode::RiskAboveReviewThreshold),
                    ));
                }
            }
            match result {
                Some(result) if result.outcome == CheckOutcome::Pass => {
                    assurance = assurance.max(result.assurance);
                }
                _ => every_required_passed = false,
            }
        } else {
            if result.is_some_and(|result| result.outcome == CheckOutcome::Fail) {
                candidates.push((
                    DecisionOutcome::ReviewRequired,
                    reason(ReasonCode::AdvisoryCheckFailed),
                ));
            }
            if matches!(state, CheckState::Errored(CheckErrorKind::InvalidEvidence)) {
                candidates.push((
                    DecisionOutcome::ReviewRequired,
                    reason(ReasonCode::AdvisoryCheckErrored),
                ));
            }
            if score.is_some_and(|score| score.get() >= rules.review_threshold) {
                candidates.push((
                    DecisionOutcome::ReviewRequired,
                    reason(ReasonCode::RiskAboveReviewThreshold),
                ));
            }
        }
    }

    if every_required_passed && assurance < rules.min_assurance {
        candidates.push((
            DecisionOutcome::ReviewRequired,
            decision_level(ReasonCode::AssuranceBelowMinimum),
        ));
    }
    // Fail closed on an invalid policy without required checks (see the function docs).
    if !policy.checks.iter().any(|check| check.required) {
        candidates.push((
            DecisionOutcome::UnableToVerify,
            decision_level(ReasonCode::CheckMissing),
        ));
    }

    let outcome = candidates
        .iter()
        .map(|(outcome, _)| *outcome)
        .max()
        .unwrap_or(DecisionOutcome::Verified);
    if candidates.is_empty() {
        candidates.push((
            DecisionOutcome::Verified,
            decision_level(ReasonCode::RequiredChecksPassed),
        ));
    }
    candidates.sort_by(compare_candidates);
    candidates.dedup();

    DecisionDraft {
        outcome,
        risk: max_risk.map(RiskAssessment::from_score),
        assurance: if outcome == DecisionOutcome::Verified {
            assurance
        } else {
            AssuranceLevel::None
        },
        reasons: candidates.into_iter().map(|(_, reason)| reason).collect(),
        evaluator_version: EVALUATOR_VERSION.to_owned(),
    }
}

fn decision_level(code: ReasonCode) -> Reason {
    Reason {
        code,
        check_id: None,
        key: None,
        engine: None,
    }
}

/// Severity of the implied outcome (descending), then code, then key; engine and check id
/// make the order total, so it never depends on the input order.
fn compare_candidates(a: &Candidate, b: &Candidate) -> Ordering {
    b.0.cmp(&a.0)
        .then_with(|| a.1.code.as_str().cmp(b.1.code.as_str()))
        .then_with(|| a.1.key.cmp(&b.1.key))
        .then_with(|| {
            a.1.engine
                .map(EngineKind::as_str)
                .cmp(&b.1.engine.map(EngineKind::as_str))
        })
        .then_with(|| a.1.check_id.cmp(&b.1.check_id))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::OffsetDateTime;

    use super::*;
    use crate::check::CheckResult;
    use crate::engine::{ProviderId, ProviderRef};
    use crate::policy::{
        CheckOptions, CheckSpec, DecisionRules, OnCheckFailed, OnCheckInconclusive,
        OnEngineUnavailable, SessionSettings,
    };

    const LIVENESS: EngineKind = EngineKind::FaceLiveness;
    const DEVICE: EngineKind = EngineKind::BotDevice;

    fn check(key: &str, engine: EngineKind, required: bool) -> CheckSpec {
        CheckSpec {
            key: CheckKey::parse(key).unwrap(),
            engine,
            required,
            options: CheckOptions::default_for(engine),
        }
    }

    /// `liveness` (face_liveness, required) + `device` (bot_device, advisory).
    fn policy() -> PolicySpec {
        PolicySpec {
            checks: vec![
                check("liveness", LIVENESS, true),
                check("device", DEVICE, false),
            ],
            decision: DecisionRules::default(),
            session: SessionSettings::default(),
        }
    }

    fn id(n: u128) -> CheckId {
        CheckId::from_uuid(uuid::Uuid::from_u128(n))
    }

    fn completed(
        outcome: CheckOutcome,
        risk: Option<f64>,
        assurance: AssuranceLevel,
    ) -> CheckState {
        CheckState::Completed(CheckResult {
            outcome,
            risk_score: risk.map(|r| RiskScore::new(r).unwrap()),
            confidence: None,
            assurance,
            signals: vec![],
            provider: ProviderRef::new(ProviderId::parse("inference:test").unwrap(), "1").unwrap(),
            completed_at: OffsetDateTime::UNIX_EPOCH,
        })
    }

    fn pass(assurance: AssuranceLevel) -> CheckState {
        completed(CheckOutcome::Pass, None, assurance)
    }

    fn eval(key: &str, engine: EngineKind, n: u128, state: CheckState) -> CheckEvaluation {
        CheckEvaluation {
            check_id: id(n),
            key: CheckKey::parse(key).unwrap(),
            engine,
            state,
        }
    }

    fn liveness(state: CheckState) -> CheckEvaluation {
        eval("liveness", LIVENESS, 1, state)
    }

    fn device(state: CheckState) -> CheckEvaluation {
        eval("device", DEVICE, 2, state)
    }

    fn codes(draft: &DecisionDraft) -> Vec<ReasonCode> {
        draft.reasons.iter().map(|reason| reason.code).collect()
    }

    #[test]
    fn outcome_severity_order() {
        use DecisionOutcome::{Rejected, ReviewRequired, UnableToVerify, Verified};
        assert!(
            Verified < ReviewRequired
                && ReviewRequired < UnableToVerify
                && UnableToVerify < Rejected
        );
        let ranks: Vec<_> = DecisionOutcome::ALL.iter().map(|o| o.severity()).collect();
        assert_eq!(ranks, [0, 1, 2, 3]);
        assert!(!ReviewRequired.is_final());
        assert!(Verified.is_final() && Rejected.is_final() && UnableToVerify.is_final());
    }

    #[test]
    fn all_required_passed_is_verified() {
        let draft = evaluate(
            &policy(),
            &[
                liveness(pass(AssuranceLevel::Substantial)),
                device(pass(AssuranceLevel::None)),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
        assert_eq!(draft.assurance, AssuranceLevel::Substantial);
        assert_eq!(draft.risk, None);
        assert_eq!(
            draft.reasons,
            [Reason {
                code: ReasonCode::RequiredChecksPassed,
                check_id: None,
                key: None,
                engine: None
            }]
        );
        assert_eq!(draft.evaluator_version, "1");
    }

    #[test]
    fn no_engines_bound_is_unable_to_verify() {
        // docs/api/v1.md: with no engines bound the decision is unable_to_verify.
        let spec = PolicySpec {
            checks: vec![check("face_liveness", LIVENESS, true)],
            ..policy()
        };
        let draft = evaluate(
            &spec,
            &[eval(
                "face_liveness",
                LIVENESS,
                7,
                CheckState::Errored(CheckErrorKind::EngineUnavailable),
            )],
        );
        assert_eq!(draft.outcome, DecisionOutcome::UnableToVerify);
        assert_eq!(draft.assurance, AssuranceLevel::None);
        assert_eq!(draft.risk, None);
        assert_eq!(
            serde_json::to_value(&draft.reasons).unwrap(),
            json!([{
                "code": "engine_unavailable",
                "check_id": id(7).to_string(),
                "key": "face_liveness",
                "engine": "face_liveness"
            }])
        );
    }

    #[test]
    fn required_states_map_to_candidates() {
        use DecisionOutcome::{Rejected, ReviewRequired, UnableToVerify};
        let cases = [
            (
                CheckState::Pending,
                UnableToVerify,
                ReasonCode::CheckMissing,
            ),
            (
                CheckState::Running,
                UnableToVerify,
                ReasonCode::CheckMissing,
            ),
            (
                CheckState::Errored(CheckErrorKind::EngineUnavailable),
                UnableToVerify,
                ReasonCode::EngineUnavailable,
            ),
            (
                CheckState::Errored(CheckErrorKind::Timeout),
                UnableToVerify,
                ReasonCode::CheckErrored,
            ),
            (
                CheckState::Errored(CheckErrorKind::InvalidEvidence),
                UnableToVerify,
                ReasonCode::CheckErrored,
            ),
            (
                CheckState::Errored(CheckErrorKind::EngineError),
                UnableToVerify,
                ReasonCode::CheckErrored,
            ),
            (
                completed(CheckOutcome::Fail, None, AssuranceLevel::None),
                Rejected,
                ReasonCode::CheckFailed,
            ),
            (
                completed(CheckOutcome::Inconclusive, None, AssuranceLevel::None),
                ReviewRequired,
                ReasonCode::CheckInconclusive,
            ),
        ];
        for (state, outcome, code) in cases {
            let draft = evaluate(&policy(), &[liveness(state.clone())]);
            assert_eq!(draft.outcome, outcome, "{state:?}");
            assert_eq!(codes(&draft), [code], "{state:?}");
            assert_eq!(draft.reasons[0].check_id, Some(id(1)));
            assert_eq!(
                draft.reasons[0].key.as_ref().map(CheckKey::as_str),
                Some("liveness")
            );
            assert_eq!(draft.reasons[0].engine, Some(LIVENESS));
        }
    }

    #[test]
    fn policy_settings_choose_the_candidate_outcome() {
        let mut spec = policy();
        spec.decision.on_check_failed = OnCheckFailed::Review;
        spec.decision.on_check_inconclusive = OnCheckInconclusive::UnableToVerify;
        spec.decision.on_engine_unavailable = OnEngineUnavailable::Review;
        let outcome = |state| evaluate(&spec, &[liveness(state)]).outcome;
        assert_eq!(
            outcome(completed(CheckOutcome::Fail, None, AssuranceLevel::None)),
            DecisionOutcome::ReviewRequired
        );
        assert_eq!(
            outcome(completed(
                CheckOutcome::Inconclusive,
                None,
                AssuranceLevel::None
            )),
            DecisionOutcome::UnableToVerify
        );
        assert_eq!(
            outcome(CheckState::Errored(CheckErrorKind::EngineUnavailable)),
            DecisionOutcome::ReviewRequired
        );
        spec.decision.on_check_inconclusive = OnCheckInconclusive::Reject;
        assert_eq!(
            evaluate(
                &spec,
                &[liveness(completed(
                    CheckOutcome::Inconclusive,
                    None,
                    AssuranceLevel::None
                ))]
            )
            .outcome,
            DecisionOutcome::Rejected
        );
    }

    #[test]
    fn missing_evaluations_count_as_pending_and_strays_are_ignored() {
        let draft = evaluate(&policy(), &[device(pass(AssuranceLevel::None))]);
        assert_eq!(draft.outcome, DecisionOutcome::UnableToVerify);
        assert_eq!(
            draft.reasons,
            [Reason {
                code: ReasonCode::CheckMissing,
                check_id: None,
                key: Some(CheckKey::parse("liveness").unwrap()),
                engine: Some(LIVENESS)
            }]
        );

        let stray = eval(
            "stray",
            EngineKind::Media,
            9,
            completed(CheckOutcome::Fail, Some(1.0), AssuranceLevel::None),
        );
        let draft = evaluate(
            &policy(),
            &[liveness(pass(AssuranceLevel::Substantial)), stray],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
        assert_eq!(draft.risk, None, "stray evaluations do not contribute risk");
    }

    #[test]
    fn evaluations_with_a_mismatched_engine_do_not_count() {
        let wrong_engine = eval(
            "liveness",
            EngineKind::Document,
            1,
            pass(AssuranceLevel::Substantial),
        );
        let draft = evaluate(&policy(), &[wrong_engine]);
        assert_eq!(draft.outcome, DecisionOutcome::UnableToVerify);
        assert_eq!(codes(&draft), [ReasonCode::CheckMissing]);
    }

    #[test]
    fn the_first_evaluation_for_a_key_wins() {
        let draft = evaluate(
            &policy(),
            &[
                liveness(pass(AssuranceLevel::Substantial)),
                liveness(completed(CheckOutcome::Fail, None, AssuranceLevel::None)),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
    }

    #[test]
    fn required_risk_applies_whatever_the_outcome() {
        let mut spec = policy();
        let risky = |risk| {
            liveness(completed(
                CheckOutcome::Pass,
                Some(risk),
                AssuranceLevel::Substantial,
            ))
        };
        // No reject_threshold: risk never rejects; at or above review raises to review.
        assert_eq!(
            evaluate(&spec, &[risky(0.49)]).outcome,
            DecisionOutcome::Verified
        );
        let draft = evaluate(&spec, &[risky(0.5)]);
        assert_eq!(draft.outcome, DecisionOutcome::ReviewRequired);
        assert_eq!(codes(&draft), [ReasonCode::RiskAboveReviewThreshold]);
        assert_eq!(
            evaluate(&spec, &[risky(1.0)]).outcome,
            DecisionOutcome::ReviewRequired
        );

        spec.decision.reject_threshold = Some(0.85);
        let draft = evaluate(&spec, &[risky(0.85)]);
        assert_eq!(draft.outcome, DecisionOutcome::Rejected);
        assert_eq!(
            codes(&draft),
            [ReasonCode::RiskAboveRejectThreshold],
            "reject replaces review"
        );
        assert_eq!(
            evaluate(&spec, &[risky(0.84)]).outcome,
            DecisionOutcome::ReviewRequired
        );

        // A set reject_threshold overrides on_check_failed: review.
        spec.decision.on_check_failed = OnCheckFailed::Review;
        let draft = evaluate(
            &spec,
            &[liveness(completed(
                CheckOutcome::Fail,
                Some(0.9),
                AssuranceLevel::None,
            ))],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Rejected);
        assert_eq!(
            codes(&draft),
            [
                ReasonCode::RiskAboveRejectThreshold,
                ReasonCode::CheckFailed
            ]
        );
    }

    #[test]
    fn advisory_checks_only_raise_to_review() {
        let mut spec = policy();
        spec.decision.reject_threshold = Some(0.85);
        let base = liveness(pass(AssuranceLevel::Substantial));
        let cases = [
            (
                completed(CheckOutcome::Fail, None, AssuranceLevel::None),
                vec![ReasonCode::AdvisoryCheckFailed],
            ),
            (
                CheckState::Errored(CheckErrorKind::InvalidEvidence),
                vec![ReasonCode::AdvisoryCheckErrored],
            ),
            (
                completed(CheckOutcome::Pass, Some(0.99), AssuranceLevel::None),
                vec![ReasonCode::RiskAboveReviewThreshold],
            ),
            (
                completed(CheckOutcome::Fail, Some(0.6), AssuranceLevel::None),
                vec![
                    ReasonCode::AdvisoryCheckFailed,
                    ReasonCode::RiskAboveReviewThreshold,
                ],
            ),
        ];
        for (state, expected) in cases {
            let draft = evaluate(&spec, &[base.clone(), device(state.clone())]);
            assert_eq!(draft.outcome, DecisionOutcome::ReviewRequired, "{state:?}");
            assert_eq!(codes(&draft), expected, "{state:?}");
            assert_eq!(draft.assurance, AssuranceLevel::None);
        }
        for no_effect in [
            CheckState::Pending,
            CheckState::Running,
            completed(CheckOutcome::Inconclusive, Some(0.1), AssuranceLevel::None),
            CheckState::Errored(CheckErrorKind::EngineUnavailable),
            CheckState::Errored(CheckErrorKind::Timeout),
            CheckState::Errored(CheckErrorKind::EngineError),
        ] {
            let draft = evaluate(&spec, &[base.clone(), device(no_effect.clone())]);
            assert_eq!(draft.outcome, DecisionOutcome::Verified, "{no_effect:?}");
        }
    }

    #[test]
    fn advisory_checks_never_contribute_assurance() {
        let spec = PolicySpec {
            checks: vec![
                check("challenge", EngineKind::Challenge, true),
                check("liveness", LIVENESS, false),
            ],
            decision: DecisionRules {
                min_assurance: AssuranceLevel::Low,
                ..DecisionRules::default()
            },
            session: SessionSettings::default(),
        };
        let draft = evaluate(
            &spec,
            &[
                eval(
                    "challenge",
                    EngineKind::Challenge,
                    1,
                    pass(AssuranceLevel::Low),
                ),
                eval("liveness", LIVENESS, 2, pass(AssuranceLevel::Substantial)),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
        assert_eq!(draft.assurance, AssuranceLevel::Low);
    }

    #[test]
    fn assurance_below_minimum_requires_review_alongside_other_candidates() {
        let mut spec = policy();
        spec.decision.min_assurance = AssuranceLevel::Substantial;
        let draft = evaluate(
            &spec,
            &[
                liveness(completed(
                    CheckOutcome::Pass,
                    Some(0.7),
                    AssuranceLevel::Low,
                )),
                device(completed(CheckOutcome::Fail, None, AssuranceLevel::None)),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::ReviewRequired);
        // All three imply review_required, so they sort by code.
        assert_eq!(
            codes(&draft),
            [
                ReasonCode::AdvisoryCheckFailed,
                ReasonCode::AssuranceBelowMinimum,
                ReasonCode::RiskAboveReviewThreshold
            ]
        );
        assert_eq!(draft.reasons[1].key, None);
        assert_eq!(draft.assurance, AssuranceLevel::None);
        assert_eq!(
            draft.risk,
            Some(RiskAssessment {
                score: RiskScore::new(0.7).unwrap(),
                level: RiskLevel::High
            })
        );
    }

    #[test]
    fn assurance_rule_needs_every_required_check_to_pass() {
        let mut spec = policy();
        spec.decision.min_assurance = AssuranceLevel::Substantial;
        let draft = evaluate(&spec, &[liveness(CheckState::Running)]);
        assert_eq!(codes(&draft), [ReasonCode::CheckMissing]);
    }

    #[test]
    fn verified_may_report_no_assurance_when_the_minimum_is_none() {
        let spec = PolicySpec {
            checks: vec![check("bot_device", DEVICE, true)],
            decision: DecisionRules {
                min_assurance: AssuranceLevel::None,
                ..DecisionRules::default()
            },
            session: SessionSettings::default(),
        };
        let draft = evaluate(
            &spec,
            &[eval("bot_device", DEVICE, 1, pass(AssuranceLevel::None))],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
        assert_eq!(draft.assurance, AssuranceLevel::None);
    }

    #[test]
    fn reported_risk_is_the_maximum_over_completed_checks() {
        let draft = evaluate(
            &policy(),
            &[
                liveness(completed(
                    CheckOutcome::Pass,
                    Some(0.12),
                    AssuranceLevel::Substantial,
                )),
                device(completed(
                    CheckOutcome::Inconclusive,
                    Some(0.31),
                    AssuranceLevel::None,
                )),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Verified);
        assert_eq!(
            draft.risk,
            Some(RiskAssessment {
                score: RiskScore::new(0.31).unwrap(),
                level: RiskLevel::Medium
            })
        );
    }

    #[test]
    fn reasons_are_sorted_by_severity_code_and_key() {
        let spec = PolicySpec {
            checks: vec![
                check("zeta", LIVENESS, true),
                check("alpha", EngineKind::Document, true),
                check("mid", EngineKind::Voice, true),
                check("dev", DEVICE, false),
            ],
            decision: DecisionRules {
                reject_threshold: Some(0.9),
                min_assurance: AssuranceLevel::None,
                ..DecisionRules::default()
            },
            session: SessionSettings::default(),
        };
        let draft = evaluate(
            &spec,
            &[
                eval(
                    "zeta",
                    LIVENESS,
                    1,
                    completed(CheckOutcome::Fail, Some(0.95), AssuranceLevel::None),
                ),
                eval(
                    "alpha",
                    EngineKind::Document,
                    2,
                    CheckState::Errored(CheckErrorKind::Timeout),
                ),
                eval(
                    "dev",
                    DEVICE,
                    4,
                    completed(CheckOutcome::Fail, Some(0.6), AssuranceLevel::None),
                ),
            ],
        );
        assert_eq!(draft.outcome, DecisionOutcome::Rejected);
        let summary: Vec<_> = draft
            .reasons
            .iter()
            .map(|r| {
                (
                    r.code.as_str(),
                    r.key.as_ref().map(|k| k.as_str().to_owned()),
                )
            })
            .collect();
        let key = |k: &str| Some(k.to_owned());
        assert_eq!(
            summary,
            [
                ("check_failed", key("zeta")),
                ("risk_above_reject_threshold", key("zeta")),
                ("check_errored", key("alpha")),
                ("check_missing", key("mid")),
                ("advisory_check_failed", key("dev")),
                ("risk_above_review_threshold", key("dev")),
            ]
        );
    }

    #[test]
    fn same_code_sorts_by_key_and_duplicates_are_removed() {
        let spec = PolicySpec {
            checks: vec![
                check("b", LIVENESS, true),
                check("a", EngineKind::Document, true),
            ],
            ..policy()
        };
        let draft = evaluate(&spec, &[]);
        let keys: Vec<_> = draft
            .reasons
            .iter()
            .map(|r| r.key.as_ref().map(CheckKey::as_str))
            .collect();
        assert_eq!(keys, [Some("a"), Some("b")]);

        // A (invalid) policy repeating a check yields one reason, not two.
        let repeated = PolicySpec {
            checks: vec![check("a", LIVENESS, true), check("a", LIVENESS, true)],
            ..policy()
        };
        assert_eq!(evaluate(&repeated, &[]).reasons.len(), 1);
    }

    #[test]
    fn a_policy_without_required_checks_never_verifies() {
        let spec = PolicySpec {
            checks: vec![check("device", DEVICE, false)],
            decision: DecisionRules {
                min_assurance: AssuranceLevel::None,
                ..DecisionRules::default()
            },
            session: SessionSettings::default(),
        };
        let draft = evaluate(&spec, &[device(pass(AssuranceLevel::None))]);
        assert_eq!(draft.outcome, DecisionOutcome::UnableToVerify);
        assert_eq!(draft.reasons, [decision_level(ReasonCode::CheckMissing)]);
        let empty = PolicySpec {
            checks: vec![],
            ..spec
        };
        assert_eq!(
            evaluate(&empty, &[]).outcome,
            DecisionOutcome::UnableToVerify
        );
    }

    #[test]
    fn a_weak_pass_is_never_less_severe_than_the_same_check_failing_or_inconclusive() {
        // A required pass below min_assurance gives review_required. Turning it into a fail
        // mapped to review, or an inconclusive (default review), must not soften that.
        let mut spec = policy();
        spec.decision.min_assurance = AssuranceLevel::Substantial;
        spec.decision.on_check_failed = OnCheckFailed::Review;
        let passed = evaluate(&spec, &[liveness(pass(AssuranceLevel::Low))]);
        let failed = evaluate(
            &spec,
            &[liveness(completed(
                CheckOutcome::Fail,
                None,
                AssuranceLevel::None,
            ))],
        );
        let inconclusive = evaluate(
            &spec,
            &[liveness(completed(
                CheckOutcome::Inconclusive,
                None,
                AssuranceLevel::None,
            ))],
        );
        assert_eq!(passed.outcome, DecisionOutcome::ReviewRequired);
        assert_eq!(
            passed.reasons,
            [decision_level(ReasonCode::AssuranceBelowMinimum)]
        );
        assert!(failed.outcome >= passed.outcome);
        assert!(inconclusive.outcome >= passed.outcome);

        spec.decision.on_check_failed = OnCheckFailed::Reject;
        let rejected = evaluate(
            &spec,
            &[liveness(completed(
                CheckOutcome::Fail,
                None,
                AssuranceLevel::None,
            ))],
        );
        assert_eq!(rejected.outcome, DecisionOutcome::Rejected);
    }

    #[test]
    fn identical_inputs_give_identical_drafts() {
        let evaluations = [
            liveness(completed(
                CheckOutcome::Inconclusive,
                Some(0.7),
                AssuranceLevel::Low,
            )),
            device(CheckState::Errored(CheckErrorKind::InvalidEvidence)),
        ];
        let mut reversed = evaluations.clone();
        reversed.reverse();
        let first = evaluate(&policy(), &evaluations);
        assert_eq!(first, evaluate(&policy(), &evaluations));
        assert_eq!(first, evaluate(&policy(), &reversed));
    }

    #[test]
    fn draft_serializes_with_wire_names() {
        let draft = evaluate(&policy(), &[liveness(pass(AssuranceLevel::Substantial))]);
        assert_eq!(
            serde_json::to_value(&draft).unwrap(),
            json!({
                "outcome": "verified",
                "risk": null,
                "assurance": "substantial",
                "reasons": [{"code": "required_checks_passed", "check_id": null, "key": null, "engine": null}],
                "evaluator_version": "1"
            })
        );
        let value = serde_json::to_value(&draft).unwrap();
        assert_eq!(
            serde_json::from_value::<DecisionDraft>(value).unwrap(),
            draft
        );
        assert_eq!(DecidedBy::System.as_str(), "system");
    }
}
