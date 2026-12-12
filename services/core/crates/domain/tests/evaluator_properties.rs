//! Property tests for the decision evaluator (docs/architecture.md §5.8).
//!
//! The generators build valid policies (any engine-kind subset, default and custom keys,
//! thresholds including exact boundaries, every `on_*` setting, `min_assurance` up to the
//! required checks' ceiling) and per-check states, randomly dropping evaluations and adding
//! stray evaluations whose keys are not in the policy.

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cmp::Reverse;
use std::collections::HashSet;

use proptest::prelude::*;
use proptest::sample::{Index, select};
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use time::OffsetDateTime;
use truvia_domain::check::{
    CheckErrorKind, CheckEvaluation, CheckKey, CheckOutcome, CheckResult, CheckState,
};
use truvia_domain::decision::{
    DecisionOutcome, EVALUATOR_VERSION, Reason, ReasonCode, RiskAssessment, evaluate,
};
use truvia_domain::engine::{AssuranceLevel, EngineKind, ProviderId, ProviderRef, RiskScore};
use truvia_domain::ids::CheckId;
use truvia_domain::policy::{
    CheckOptions, CheckSpec, DEFAULT_REVIEW_THRESHOLD, DecisionRules, OnCheckFailed,
    OnCheckInconclusive, OnEngineUnavailable, PolicySpec, SessionSettings,
};
use uuid::Uuid;

const CASES: u32 = 1024;

// ---------------------------------------------------------------------------------------
// Scenario model
// ---------------------------------------------------------------------------------------

/// A policy plus one optional state per policy check (`None`: the evaluation was dropped),
/// plus stray evaluations whose keys are not in the policy.
#[derive(Debug, Clone)]
struct Scenario {
    policy: PolicySpec,
    states: Vec<Option<CheckState>>,
    strays: Vec<CheckEvaluation>,
}

impl Scenario {
    /// The state the evaluator must use for policy check `index`: a dropped evaluation
    /// counts as `Pending`.
    fn state(&self, index: usize) -> &CheckState {
        self.states[index].as_ref().unwrap_or(&CheckState::Pending)
    }

    fn evaluations_where(&self, keep: impl Fn(&CheckSpec) -> bool) -> Vec<CheckEvaluation> {
        self.policy
            .checks
            .iter()
            .zip(&self.states)
            .enumerate()
            .filter(|(_, (check, _))| keep(check))
            .filter_map(|(index, (check, state))| {
                Some(CheckEvaluation {
                    check_id: check_id(index),
                    key: check.key.clone(),
                    engine: check.engine,
                    state: state.clone()?,
                })
            })
            .collect()
    }

    /// The evaluations of policy checks, in policy order.
    fn evaluations(&self) -> Vec<CheckEvaluation> {
        self.evaluations_where(|_| true)
    }

    /// Strays first, then the policy checks' evaluations.
    fn all_evaluations(&self) -> Vec<CheckEvaluation> {
        let mut all = self.strays.clone();
        all.extend(self.evaluations());
        all
    }

    /// Applies one worsening step. Returns the changed scenario and the index of the changed
    /// policy check, or `None` when no check qualifies.
    fn worsen(&self, worsening: Worsening) -> Option<(Self, usize)> {
        let mut next = self.clone();
        let pick = |which: Index, qualifies: &dyn Fn(usize) -> bool| {
            let candidates: Vec<usize> = (0..self.states.len()).filter(|i| qualifies(*i)).collect();
            (!candidates.is_empty()).then(|| candidates[which.index(candidates.len())])
        };
        match worsening {
            Worsening::RaiseRisk { which, target } => {
                let index = pick(which, &|i| {
                    self.state(i)
                        .result()
                        .is_some_and(|result| result.risk_score.is_some())
                })?;
                let Some(CheckState::Completed(result)) = &mut next.states[index] else {
                    return None;
                };
                let old = result.risk_score?.get();
                let rules = &self.policy.decision;
                let raised = match target {
                    RaiseTarget::Fraction(fraction) => old + (1.0 - old) * fraction,
                    RaiseTarget::ReviewThreshold => rules.review_threshold,
                    RaiseTarget::RejectThreshold => rules.reject_threshold.unwrap_or(1.0),
                    RaiseTarget::Max => 1.0,
                };
                result.risk_score = Some(RiskScore::new(raised.clamp(old, 1.0)).unwrap());
                Some((next, index))
            }
            Worsening::DowngradePass { which, to } => {
                let index = pick(which, &|i| {
                    self.state(i)
                        .result()
                        .is_some_and(|result| result.outcome == CheckOutcome::Pass)
                })?;
                let Some(CheckState::Completed(result)) = &mut next.states[index] else {
                    return None;
                };
                result.outcome = to;
                Some((next, index))
            }
            Worsening::BreakAdvisory {
                which,
                invalid_evidence,
            } => {
                let index = pick(which, &|i| !self.policy.checks[i].required)?;
                let broken = if invalid_evidence {
                    CheckState::Errored(CheckErrorKind::InvalidEvidence)
                } else if let Some(result) = self.state(index).result() {
                    CheckState::Completed(CheckResult {
                        outcome: CheckOutcome::Fail,
                        ..result.clone()
                    })
                } else {
                    completed(CheckOutcome::Fail, None, AssuranceLevel::None)
                };
                next.states[index] = Some(broken);
                Some((next, index))
            }
        }
    }
}

/// One step of "worse evidence" as §5.8 defines it.
#[derive(Debug, Clone, Copy)]
enum Worsening {
    /// Raise a completed check's risk score.
    RaiseRisk { which: Index, target: RaiseTarget },
    /// Turn a pass into an inconclusive or a fail.
    DowngradePass { which: Index, to: CheckOutcome },
    /// Turn an advisory check into a fail or `invalid_evidence`.
    BreakAdvisory {
        which: Index,
        invalid_evidence: bool,
    },
}

#[derive(Debug, Clone, Copy)]
enum RaiseTarget {
    /// Move the fraction of the way from the current score to 1.
    Fraction(f64),
    ReviewThreshold,
    RejectThreshold,
    Max,
}

fn check_id(index: usize) -> CheckId {
    CheckId::from_uuid(Uuid::from_u128(u128::try_from(index).unwrap() + 1))
}

fn completed(
    outcome: CheckOutcome,
    risk_score: Option<RiskScore>,
    assurance: AssuranceLevel,
) -> CheckState {
    CheckState::Completed(CheckResult {
        outcome,
        risk_score,
        confidence: None,
        assurance,
        signals: Vec::new(),
        provider: ProviderRef::new(ProviderId::parse("test-double").unwrap(), "0").unwrap(),
        completed_at: OffsetDateTime::UNIX_EPOCH,
    })
}

/// The outcome a reason implies under `policy` (the severity used to sort reasons).
fn implied(policy: &PolicySpec, reason: &Reason) -> DecisionOutcome {
    let rules = &policy.decision;
    match reason.code {
        ReasonCode::RequiredChecksPassed => DecisionOutcome::Verified,
        ReasonCode::CheckMissing | ReasonCode::CheckErrored => DecisionOutcome::UnableToVerify,
        ReasonCode::EngineUnavailable => rules.on_engine_unavailable.outcome(),
        ReasonCode::CheckFailed => rules.on_check_failed.outcome(),
        ReasonCode::CheckInconclusive => rules.on_check_inconclusive.outcome(),
        ReasonCode::AssuranceBelowMinimum
        | ReasonCode::AdvisoryCheckFailed
        | ReasonCode::AdvisoryCheckErrored
        | ReasonCode::RiskAboveReviewThreshold => DecisionOutcome::ReviewRequired,
        ReasonCode::RiskAboveRejectThreshold => DecisionOutcome::Rejected,
    }
}

// ---------------------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------------------

fn assurance_up_to(ceiling: AssuranceLevel) -> impl Strategy<Value = AssuranceLevel> {
    let levels: Vec<AssuranceLevel> = AssuranceLevel::ALL
        .iter()
        .copied()
        .filter(|level| *level <= ceiling)
        .collect();
    select(levels)
}

/// `0 < review ≤ 1`; `reject` is `None` or within `[review, 1]`, boundaries included.
fn thresholds() -> impl Strategy<Value = (f64, Option<f64>)> {
    let review = prop_oneof![
        Just(DEFAULT_REVIEW_THRESHOLD),
        Just(1.0),
        Just(f64::MIN_POSITIVE),
        1e-9..=1.0f64,
    ];
    let reject_position = prop_oneof![
        Just(None),
        Just(Some(0.0)),
        Just(Some(1.0)),
        (0.0..=1.0f64).prop_map(Some),
    ];
    (review, reject_position).prop_map(|(review, position)| {
        let reject = position.map(|position: f64| {
            if position >= 1.0 {
                1.0
            } else {
                (review + (1.0 - review) * position).clamp(review, 1.0)
            }
        });
        (review, reject)
    })
}

/// Valid expanded policies.
fn policy() -> impl Strategy<Value = PolicySpec> {
    let kinds = EngineKind::ALL.len();
    let checks = (
        Just(EngineKind::ALL.to_vec()).prop_shuffle(),
        1..=kinds,
        prop::collection::vec(any::<bool>(), kinds),
        prop::collection::vec(prop::option::of("[a-z]{1,8}"), kinds),
        any::<Index>(),
    );
    let rules = (
        thresholds(),
        select(OnCheckFailed::ALL),
        select(OnCheckInconclusive::ALL),
        select(OnEngineUnavailable::ALL),
        any::<Index>(),
    );
    (checks, rules).prop_map(
        |(
            (kinds, len, required, prefixes, forced),
            ((review, reject), on_failed, on_inconclusive, on_unavailable, assurance),
        )| {
            let mut checks: Vec<CheckSpec> = kinds
                .into_iter()
                .take(len)
                .zip(required.into_iter().zip(prefixes))
                .enumerate()
                .map(|(index, (engine, (required, prefix)))| CheckSpec {
                    // Custom keys end in `_<digit>`, so they never collide with each other
                    // or with a default key (an engine kind).
                    key: prefix.map_or_else(
                        || CheckKey::default_for(engine),
                        |prefix| CheckKey::parse(&format!("{prefix}_{index}")).unwrap(),
                    ),
                    engine,
                    required,
                    options: CheckOptions::default_for(engine),
                })
                .collect();
            if !checks.iter().any(|check| check.required) {
                let index = forced.index(checks.len());
                checks[index].required = true;
            }
            let ceiling = checks
                .iter()
                .filter(|check| check.required)
                .map(|check| check.engine.max_assurance())
                .max()
                .unwrap_or_default();
            let allowed: Vec<AssuranceLevel> = AssuranceLevel::ALL
                .iter()
                .copied()
                .filter(|level| *level <= ceiling)
                .collect();
            PolicySpec {
                checks,
                decision: DecisionRules {
                    review_threshold: review,
                    reject_threshold: reject,
                    on_check_failed: on_failed,
                    on_check_inconclusive: on_inconclusive,
                    on_engine_unavailable: on_unavailable,
                    min_assurance: allowed[assurance.index(allowed.len())],
                },
                session: SessionSettings::default(),
            }
        },
    )
}

/// Scores biased towards 0, 1 and exactly at (and just below) each threshold.
fn risk_score(review: f64, reject: Option<f64>) -> impl Strategy<Value = Option<RiskScore>> {
    let mut boundaries = vec![0.0, 1.0, review, review.next_down()];
    if let Some(reject) = reject {
        boundaries.extend([reject, reject.next_down()]);
    }
    prop_oneof![
        1 => Just(None),
        2 => select(boundaries).prop_map(Some),
        2 => (0.0..=1.0f64).prop_map(Some),
    ]
    .prop_map(|score| score.map(|value| RiskScore::new(value).unwrap()))
}

/// Any state an evaluation of a check of kind `engine` can be in.
fn any_state(
    engine: EngineKind,
    review: f64,
    reject: Option<f64>,
) -> impl Strategy<Value = CheckState> {
    let outcome = prop_oneof![
        2 => Just(CheckOutcome::Pass),
        1 => Just(CheckOutcome::Fail),
        1 => Just(CheckOutcome::Inconclusive),
    ];
    prop_oneof![
        1 => Just(CheckState::Pending),
        1 => Just(CheckState::Running),
        2 => select(CheckErrorKind::ALL).prop_map(CheckState::Errored),
        6 => (outcome, risk_score(review, reject), assurance_up_to(engine.max_assurance()))
            .prop_map(|(outcome, score, assurance)| completed(outcome, score, assurance)),
    ]
}

/// A pass below the review threshold, usually at the kind's ceiling.
fn passing_state(engine: EngineKind, review: f64) -> impl Strategy<Value = CheckState> {
    let score = prop_oneof![
        Just(None),
        (0.0..review).prop_map(|value| Some(RiskScore::new(value).unwrap())),
    ];
    let assurance = prop_oneof![
        3 => Just(engine.max_assurance()),
        1 => assurance_up_to(engine.max_assurance()),
    ];
    (score, assurance)
        .prop_map(|(score, assurance)| completed(CheckOutcome::Pass, score, assurance))
}

fn check_state(
    engine: EngineKind,
    review: f64,
    reject: Option<f64>,
    mostly_passing: bool,
) -> BoxedStrategy<Option<CheckState>> {
    if mostly_passing {
        prop_oneof![
            8 => passing_state(engine, review).prop_map(Some),
            1 => any_state(engine, review, reject).prop_map(Some),
            1 => Just(None),
        ]
        .boxed()
    } else {
        prop_oneof![
            1 => Just(None),
            5 => any_state(engine, review, reject).prop_map(Some),
        ]
        .boxed()
    }
}

fn scenario() -> impl Strategy<Value = Scenario> {
    (policy(), any::<bool>())
        .prop_flat_map(|(policy, mostly_passing)| {
            let review = policy.decision.review_threshold;
            let reject = policy.decision.reject_threshold;
            let states: Vec<_> = policy
                .checks
                .iter()
                .map(|check| check_state(check.engine, review, reject, mostly_passing))
                .collect();
            let stray = select(EngineKind::ALL).prop_flat_map(move |engine| {
                any_state(engine, review, reject).prop_map(move |state| (engine, state))
            });
            (Just(policy), states, prop::collection::vec(stray, 0..=2))
        })
        .prop_map(|(policy, states, strays)| {
            let strays = strays
                .into_iter()
                .enumerate()
                .map(|(index, (engine, state))| CheckEvaluation {
                    check_id: check_id(1_000 + index),
                    // `x` keeps stray keys out of both key shapes the policy generator uses.
                    key: CheckKey::parse(&format!("stray_x{index}")).unwrap(),
                    engine,
                    state,
                })
                .collect();
            Scenario {
                policy,
                states,
                strays,
            }
        })
}

/// A scenario plus all of its evaluations in a random order.
fn shuffled_scenario() -> impl Strategy<Value = (Scenario, Vec<CheckEvaluation>)> {
    scenario().prop_flat_map(|scenario| {
        let all = scenario.all_evaluations();
        (Just(scenario), Just(all).prop_shuffle())
    })
}

fn worsening() -> impl Strategy<Value = Worsening> {
    let target = prop_oneof![
        (0.0..=1.0f64).prop_map(RaiseTarget::Fraction),
        Just(RaiseTarget::ReviewThreshold),
        Just(RaiseTarget::RejectThreshold),
        Just(RaiseTarget::Max),
    ];
    prop_oneof![
        (any::<Index>(), target).prop_map(|(which, target)| Worsening::RaiseRisk { which, target }),
        (
            any::<Index>(),
            prop_oneof![Just(CheckOutcome::Inconclusive), Just(CheckOutcome::Fail)],
        )
            .prop_map(|(which, to)| Worsening::DowngradePass { which, to }),
        (any::<Index>(), any::<bool>()).prop_map(|(which, invalid_evidence)| {
            Worsening::BreakAdvisory {
                which,
                invalid_evidence,
            }
        }),
    ]
}

// ---------------------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    #[test]
    fn generated_policies_are_valid(policy in policy()) {
        prop_assert_eq!(policy.validate(), Ok(()));
    }

    /// `verified` ⇒ every required check passed, every score is below `review_threshold`,
    /// no advisory check failed or had invalid evidence, and assurance ≥ `min_assurance`.
    /// The converse holds too: with nothing raising the outcome, the outcome is `verified`.
    #[test]
    fn verified_exactly_when_nothing_raises_the_outcome(s in scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        let rules = &s.policy.decision;
        let mut every_required_passed = true;
        let mut every_score_below_review = true;
        let mut advisory_clean = true;
        let mut assurance = AssuranceLevel::None;
        for (index, check) in s.policy.checks.iter().enumerate() {
            let state = s.state(index);
            let result = state.result();
            if result
                .and_then(|result| result.risk_score)
                .is_some_and(|score| score.get() >= rules.review_threshold)
            {
                every_score_below_review = false;
            }
            if check.required {
                match result {
                    Some(result) if result.outcome == CheckOutcome::Pass => {
                        assurance = assurance.max(result.assurance);
                    }
                    _ => every_required_passed = false,
                }
            } else if result.is_some_and(|result| result.outcome == CheckOutcome::Fail)
                || *state == CheckState::Errored(CheckErrorKind::InvalidEvidence)
            {
                advisory_clean = false;
            }
        }
        let expect_verified = every_required_passed
            && every_score_below_review
            && advisory_clean
            && assurance >= rules.min_assurance;

        prop_assert_eq!(draft.outcome == DecisionOutcome::Verified, expect_verified);
        if expect_verified {
            prop_assert_eq!(draft.assurance, assurance);
            prop_assert_eq!(
                draft.reasons,
                vec![Reason {
                    code: ReasonCode::RequiredChecksPassed,
                    check_id: None,
                    key: None,
                    engine: None,
                }]
            );
        } else {
            prop_assert_eq!(draft.assurance, AssuranceLevel::None);
        }
    }

    /// `rejected` ⇒ a required check caused it.
    #[test]
    fn rejected_is_caused_by_a_required_check(s in scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        if draft.outcome == DecisionOutcome::Rejected {
            for reason in &draft.reasons {
                if implied(&s.policy, reason) == DecisionOutcome::Rejected {
                    let check = reason.key.as_ref().and_then(|key| s.policy.check(key));
                    prop_assert!(check.is_some_and(|check| check.required), "{:?}", reason);
                    prop_assert!(matches!(
                        reason.code,
                        ReasonCode::CheckFailed
                            | ReasonCode::CheckInconclusive
                            | ReasonCode::RiskAboveRejectThreshold
                    ));
                }
            }
            let required_only = evaluate(&s.policy, &s.evaluations_where(|check| check.required));
            prop_assert_eq!(required_only.outcome, DecisionOutcome::Rejected);
        }
    }

    /// An advisory check only ever adds `review_required`, and never improves an outcome.
    #[test]
    fn advisory_checks_only_add_review_required(s in scenario()) {
        let full = evaluate(&s.policy, &s.all_evaluations());
        let required_only = evaluate(&s.policy, &s.evaluations_where(|check| check.required));
        prop_assert!(
            full.outcome == required_only.outcome
                || (required_only.outcome == DecisionOutcome::Verified
                    && full.outcome == DecisionOutcome::ReviewRequired),
            "required only: {:?}, with advisory checks: {:?}",
            required_only.outcome,
            full.outcome
        );
        for reason in &full.reasons {
            let check = reason.key.as_ref().and_then(|key| s.policy.check(key));
            if check.is_some_and(|check| !check.required) {
                prop_assert_eq!(implied(&s.policy, reason), DecisionOutcome::ReviewRequired);
            }
        }
    }

    /// Making evidence worse never yields a less severe outcome, for every policy
    /// configuration. This includes downgrading a required pass when every required check
    /// passed below `min_assurance` (see
    /// `worsening_generator_reaches_more_severe_outcomes_and_assurance_downgrades`).
    #[test]
    fn worse_evidence_never_gives_a_less_severe_outcome(
        s in scenario(),
        worsening in worsening(),
    ) {
        if let Some((worse, _)) = s.worsen(worsening) {
            let before = evaluate(&s.policy, &s.all_evaluations());
            let after = evaluate(&worse.policy, &worse.all_evaluations());
            prop_assert!(
                after.outcome >= before.outcome,
                "{:?} made the outcome less severe: {:?} -> {:?}",
                worsening,
                before.outcome,
                after.outcome
            );
        }
    }

    /// The same inputs give the same decision, including reason order, whatever the order of
    /// the evaluations and whatever stray evaluations are present.
    #[test]
    fn same_inputs_give_the_same_decision((s, shuffled) in shuffled_scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        prop_assert_eq!(&draft, &evaluate(&s.policy.clone(), &s.all_evaluations()));
        prop_assert_eq!(&draft, &evaluate(&s.policy, &shuffled));
        prop_assert_eq!(&draft, &evaluate(&s.policy, &s.evaluations()));
        prop_assert_eq!(draft.evaluator_version.as_str(), EVALUATOR_VERSION);
    }

    /// Reasons are unique and sorted by (implied severity descending, code, key), so
    /// `reasons[0]` explains the outcome; check fields are set exactly for check reasons.
    #[test]
    fn reasons_are_sorted_unique_and_explain_the_outcome(s in scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        prop_assert!(!draft.reasons.is_empty());
        prop_assert_eq!(implied(&s.policy, &draft.reasons[0]), draft.outcome);
        let sort_key = |reason: &Reason| {
            (Reverse(implied(&s.policy, reason)), reason.code.as_str(), reason.key.clone())
        };
        for pair in draft.reasons.windows(2) {
            prop_assert!(sort_key(&pair[0]) < sort_key(&pair[1]), "{:?}", draft.reasons);
        }
        for reason in &draft.reasons {
            match reason.code {
                ReasonCode::RequiredChecksPassed | ReasonCode::AssuranceBelowMinimum => {
                    prop_assert_eq!((reason.check_id, &reason.key, reason.engine), (None, &None, None));
                }
                _ => {
                    let position = reason
                        .key
                        .as_ref()
                        .and_then(|key| s.policy.checks.iter().position(|check| &check.key == key));
                    prop_assert!(position.is_some(), "{:?}", reason);
                    let index = position.unwrap();
                    prop_assert_eq!(reason.engine, Some(s.policy.checks[index].engine));
                    prop_assert_eq!(reason.check_id, s.states[index].is_some().then(|| check_id(index)));
                }
            }
        }
    }

    /// `risk` is the highest score over the policy's completed checks, with its band.
    #[test]
    fn reported_risk_is_the_highest_score(s in scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        let highest = (0..s.policy.checks.len())
            .filter_map(|index| s.state(index).result()?.risk_score)
            .max();
        prop_assert_eq!(draft.risk, highest.map(RiskAssessment::from_score));
        if let Some(risk) = draft.risk {
            prop_assert_eq!(risk.level, risk.score.level());
        }
    }

    /// A required check whose evaluation was dropped is reported as missing and blocks
    /// `verified`.
    #[test]
    fn dropped_required_evaluations_are_reported_missing(s in scenario()) {
        let draft = evaluate(&s.policy, &s.all_evaluations());
        for (index, check) in s.policy.checks.iter().enumerate() {
            if check.required && s.states[index].is_none() {
                prop_assert!(draft.outcome >= DecisionOutcome::UnableToVerify);
                let missing = Reason {
                    code: ReasonCode::CheckMissing,
                    check_id: None,
                    key: Some(check.key.clone()),
                    engine: Some(check.engine),
                };
                prop_assert!(draft.reasons.contains(&missing), "{:?}", draft.reasons);
            }
        }
    }
}

/// Guards the generators: a fixed-seed sample must reach every outcome and every reason code,
/// so the properties above are not vacuous.
#[test]
fn generators_reach_every_outcome_and_reason_code() {
    let mut runner = TestRunner::deterministic();
    let strategy = scenario();
    let mut outcomes = HashSet::new();
    let mut codes = HashSet::new();
    for _ in 0..4_000 {
        let scenario = strategy.new_tree(&mut runner).unwrap().current();
        let draft = evaluate(&scenario.policy, &scenario.all_evaluations());
        outcomes.insert(draft.outcome);
        codes.extend(draft.reasons.iter().map(|reason| reason.code));
    }
    assert_eq!(outcomes.len(), DecisionOutcome::ALL.len(), "{outcomes:?}");
    assert_eq!(codes.len(), ReasonCode::ALL.len(), "{codes:?}");
}

/// Guards the worsening generator: it must make outcomes more severe, and it must reach the
/// case where every required check passed below `min_assurance` and one of those passes is
/// downgraded. An `unable_to_verify` assurance rule would make exactly that case less severe,
/// so `worse_evidence_never_gives_a_less_severe_outcome` must exercise it.
#[test]
fn worsening_generator_reaches_more_severe_outcomes_and_assurance_downgrades() {
    let mut runner = TestRunner::deterministic();
    let strategy = (scenario(), worsening());
    let mut more_severe = 0;
    let mut assurance_downgrades = 0;
    for _ in 0..4_000 {
        let (scenario, worsening) = strategy.new_tree(&mut runner).unwrap().current();
        let Some((worse, index)) = scenario.worsen(worsening) else {
            continue;
        };
        let before = evaluate(&scenario.policy, &scenario.all_evaluations());
        let after = evaluate(&worse.policy, &worse.all_evaluations());
        assert!(
            after.outcome >= before.outcome,
            "{worsening:?} made the outcome less severe: {:?} -> {:?}",
            before.outcome,
            after.outcome
        );
        if after.outcome > before.outcome {
            more_severe += 1;
        }
        if matches!(worsening, Worsening::DowngradePass { .. })
            && scenario.policy.checks[index].required
            && before
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::AssuranceBelowMinimum)
        {
            assurance_downgrades += 1;
        }
    }
    assert!(more_severe > 0, "no worsening made an outcome more severe");
    assert!(
        assurance_downgrades > 0,
        "no required pass below min_assurance was ever downgraded"
    );
}
