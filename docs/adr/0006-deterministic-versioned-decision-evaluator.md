# Decisions come from a pure, deterministic, versioned evaluator

Decisions must be auditable and traceable, so a pure, deterministic evaluator computes each one from the session's pinned policy version (stored fully expanded, so the evaluator applies no defaults) and the state of each check, and the decision records that policy version, a snapshot of its inputs and the evaluator version, so it can be reproduced and explained from its own record. The outcome is the most severe candidate (`rejected` > `unable_to_verify` > `review_required` > `verified`), and worse evidence must never yield a less severe outcome. That invariant is why an assurance shortfall, where every required check passed but assurance is below the policy's minimum, yields `review_required` and not `unable_to_verify`.

## Considered Options

- **Assurance shortfall as `unable_to_verify`.** Rejected because it breaks monotonicity: with every required check passed below the minimum assurance, turning one pass into an inconclusive or a fail that the policy maps to review would yield `review_required`, a softer outcome for worse evidence.
- **Rejecting on a high risk score by default, or on an advisory check.** Rejected: the requirements forbid treating any individual signal as proof of fraud, so only a required check can cause `rejected`, and its risk score can do so only when the policy sets a reject threshold.

## Consequences

- An evaluator change must not alter the outcome for a policy that does not use a new field, and a new policy field defaults to the behavior from before it existed. Risk-level bands are tied to the evaluator version, and the multi-check combination rules that `high` assurance needs are reserved for a new one.
- Decisions are append-only. `verified`, `rejected` and `unable_to_verify` are final, and a `review_required` decision can only be superseded, by a later reviewer decision. Human review, although the requirements list it among the planned engines, is this decision-level step, not an engine kind.
