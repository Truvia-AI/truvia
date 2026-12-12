//! The verification session lifecycle (docs/architecture.md §5.6).
//!
//! [`transition`] is the state machine as a pure function of the current status and an event.
//! The store applies every transition with a conditional
//! `UPDATE … WHERE status = ANY($allowed_from) … RETURNING` (see
//! [`SessionEvent::allowed_from`]), and the database clock decides the time-based guards.

use crate::decision::DecisionOutcome;

wire_enum! {
    /// Lifecycle status of a verification session.
    pub enum SessionStatus {
        /// Created by the business; the end user has not started.
        Created => "created",
        /// The end user started the session on the hosted page.
        InProgress => "in_progress",
        /// Submitted; checks are running or awaiting finalization.
        Processing => "processing",
        /// A decision is recorded. Terminal.
        Completed => "completed",
        /// Canceled through the API (or redacted while active). Terminal.
        Canceled => "canceled",
        /// Not submitted before `expires_at`. Terminal.
        Expired => "expired",
    }
}

impl SessionStatus {
    /// Whether the status is terminal: `completed`, `canceled` or `expired`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Canceled | Self::Expired)
    }

    /// Whether the session can still be started or submitted and expires lazily:
    /// `created` or `in_progress`.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Created | Self::InProgress)
    }
}

/// Something that happens to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionEvent {
    /// The client starts the session (`POST /v1/client/session/start`).
    Start,
    /// The client submits the session (`POST /v1/client/session/complete`).
    Complete,
    /// The decision is recorded (T2 of completion).
    RecordDecision,
    /// The processing deadline passed; recovery finalizes the session.
    DeadlinePassed,
    /// The business cancels (or redacts) the session.
    Cancel,
    /// `now ≥ expires_at` was observed.
    Expire,
    /// A reviewer supersedes the current decision (future human review).
    SupersedeDecision {
        /// Outcome of the session's current decision.
        current_outcome: DecisionOutcome,
    },
}

/// An allowed event's effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transition {
    /// Persist the new status. `To(Completed)` from `completed` (decision supersession)
    /// keeps the status and replaces the current decision.
    To(SessionStatus),
    /// Idempotent success: nothing changes; return the current state.
    NoOp,
}

/// The event is not allowed in the current status (`409 invalid_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{event:?} is not allowed for a session in status {from}")]
pub struct InvalidTransition {
    /// The session's current status.
    pub from: SessionStatus,
    /// The rejected event.
    pub event: SessionEvent,
}

/// The §5.6 transition table:
///
/// | From \ Event  | start         | complete     | record decision | deadline passed | cancel      | expire     | supersede decision     |
/// |---------------|---------------|--------------|-----------------|-----------------|-------------|------------|------------------------|
/// | `created`     | → in_progress | ✗            | ✗               | —               | → canceled  | → expired  | ✗                      |
/// | `in_progress` | no-op         | → processing | ✗               | —               | → canceled  | → expired  | ✗                      |
/// | `processing`  | ✗             | no-op        | → completed     | → completed     | ✗           | ✗          | ✗                      |
/// | `completed`   | ✗             | no-op        | ✗               | —               | ✗           | ✗          | if `review_required`   |
/// | `canceled`    | ✗             | ✗            | ✗               | —               | no-op       | ✗          | ✗                      |
/// | `expired`     | ✗             | ✗            | ✗               | —               | ✗           | ✗          | ✗                      |
///
/// ✗ is [`InvalidTransition`]. "—" (the event cannot occur in that status, because only
/// `processing` sessions have a deadline) is reported as [`InvalidTransition`] too, so a
/// misuse never changes state.
pub const fn transition(
    from: SessionStatus,
    event: SessionEvent,
) -> Result<Transition, InvalidTransition> {
    use SessionEvent as E;
    use SessionStatus as S;
    match (from, event) {
        (S::Created, E::Start) => Ok(Transition::To(S::InProgress)),
        (S::InProgress, E::Start) => Ok(Transition::NoOp),
        (S::InProgress, E::Complete) => Ok(Transition::To(S::Processing)),
        (S::Processing | S::Completed, E::Complete) => Ok(Transition::NoOp),
        (S::Processing, E::RecordDecision | E::DeadlinePassed) => Ok(Transition::To(S::Completed)),
        (S::Created | S::InProgress, E::Cancel) => Ok(Transition::To(S::Canceled)),
        (S::Canceled, E::Cancel) => Ok(Transition::NoOp),
        (S::Created | S::InProgress, E::Expire) => Ok(Transition::To(S::Expired)),
        (
            S::Completed,
            E::SupersedeDecision {
                current_outcome: DecisionOutcome::ReviewRequired,
            },
        ) => Ok(Transition::To(S::Completed)),
        _ => Err(InvalidTransition { from, event }),
    }
}

impl SessionEvent {
    /// The statuses from which this event changes state (`Transition::To`), in
    /// declaration order: the `$allowed_from` of the store's conditional `UPDATE`. Statuses
    /// where the event is a no-op are excluded.
    #[must_use]
    pub fn allowed_from(self) -> Vec<SessionStatus> {
        SessionStatus::ALL
            .iter()
            .copied()
            .filter(|status| matches!(transition(*status, self), Ok(Transition::To(_))))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::DecisionOutcome as O;
    use SessionEvent as E;
    use SessionStatus as S;

    /// Expected result of an event in a status, transcribed from the architecture table.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Cell {
        To(SessionStatus),
        NoOp,
        Invalid,
    }

    fn expected(from: SessionStatus, event: SessionEvent) -> Cell {
        use Cell::{Invalid as X, NoOp as N, To as T};
        let supersede_allowed = matches!(
            event,
            E::SupersedeDecision {
                current_outcome: O::ReviewRequired
            }
        );
        let column = match event {
            E::Start => 0,
            E::Complete => 1,
            E::RecordDecision => 2,
            E::DeadlinePassed => 3,
            E::Cancel => 4,
            E::Expire => 5,
            E::SupersedeDecision { .. } => 6,
        };
        // Columns: start, complete, record decision, deadline passed, cancel, expire, supersede.
        let row: [Cell; 7] = match from {
            S::Created => [T(S::InProgress), X, X, X, T(S::Canceled), T(S::Expired), X],
            S::InProgress => [N, T(S::Processing), X, X, T(S::Canceled), T(S::Expired), X],
            S::Processing => [X, N, T(S::Completed), T(S::Completed), X, X, X],
            S::Completed => [
                X,
                N,
                X,
                X,
                X,
                X,
                if supersede_allowed {
                    T(S::Completed)
                } else {
                    X
                },
            ],
            S::Canceled => [X, X, X, X, N, X, X],
            S::Expired => [X, X, X, X, X, X, X],
        };
        row[column]
    }

    fn all_events() -> Vec<SessionEvent> {
        let mut events = vec![
            E::Start,
            E::Complete,
            E::RecordDecision,
            E::DeadlinePassed,
            E::Cancel,
            E::Expire,
        ];
        events.extend(O::ALL.iter().map(|outcome| E::SupersedeDecision {
            current_outcome: *outcome,
        }));
        events
    }

    #[test]
    fn every_status_and_event_matches_the_table() {
        let mut cells = 0;
        for from in S::ALL {
            for event in all_events() {
                let actual = match transition(*from, event) {
                    Ok(Transition::To(to)) => Cell::To(to),
                    Ok(Transition::NoOp) => Cell::NoOp,
                    Err(error) => {
                        assert_eq!(error, InvalidTransition { from: *from, event });
                        Cell::Invalid
                    }
                };
                assert_eq!(actual, expected(*from, event), "{from} + {event:?}");
                cells += 1;
            }
        }
        assert_eq!(cells, 6 * (6 + 4));
    }

    #[test]
    fn terminal_statuses_never_transition_except_supersession() {
        for from in S::ALL.iter().filter(|s| s.is_terminal()) {
            for event in all_events() {
                if let Ok(Transition::To(to)) = transition(*from, event) {
                    assert_eq!((*from, to), (S::Completed, S::Completed), "{event:?}");
                }
            }
        }
    }

    #[test]
    fn only_review_required_decisions_can_be_superseded() {
        for outcome in O::ALL {
            let result = transition(
                S::Completed,
                E::SupersedeDecision {
                    current_outcome: *outcome,
                },
            );
            assert_eq!(result.is_ok(), *outcome == O::ReviewRequired, "{outcome}");
        }
    }

    #[test]
    fn terminal_and_active_classification() {
        let terminal: Vec<_> = S::ALL.iter().filter(|s| s.is_terminal()).collect();
        assert_eq!(terminal, [&S::Completed, &S::Canceled, &S::Expired]);
        let active: Vec<_> = S::ALL.iter().filter(|s| s.is_active()).collect();
        assert_eq!(active, [&S::Created, &S::InProgress]);
        assert!(!S::Processing.is_terminal() && !S::Processing.is_active());
    }

    #[test]
    fn allowed_from_lists_transitioning_statuses() {
        assert_eq!(E::Start.allowed_from(), [S::Created]);
        assert_eq!(E::Complete.allowed_from(), [S::InProgress]);
        assert_eq!(E::RecordDecision.allowed_from(), [S::Processing]);
        assert_eq!(E::DeadlinePassed.allowed_from(), [S::Processing]);
        assert_eq!(E::Cancel.allowed_from(), [S::Created, S::InProgress]);
        assert_eq!(E::Expire.allowed_from(), [S::Created, S::InProgress]);
        assert_eq!(
            E::SupersedeDecision {
                current_outcome: O::ReviewRequired
            }
            .allowed_from(),
            [S::Completed]
        );
        assert!(
            E::SupersedeDecision {
                current_outcome: O::Verified
            }
            .allowed_from()
            .is_empty()
        );
    }

    #[test]
    fn wire_names_match_the_api() {
        let names: Vec<_> = S::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            [
                "created",
                "in_progress",
                "processing",
                "completed",
                "canceled",
                "expired"
            ]
        );
        assert_eq!("in_progress".parse::<S>().unwrap(), S::InProgress);
    }

    #[test]
    fn invalid_transition_message_names_status_and_event() {
        let error = transition(S::Expired, E::Start).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Start is not allowed for a session in status expired"
        );
    }
}
