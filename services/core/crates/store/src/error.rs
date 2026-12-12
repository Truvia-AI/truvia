//! Store errors and their mapping from SQLx (docs/architecture.md §3.2, §10, §11).
//!
//! Error values may reach logs, so they never embed submitted input or database values.
//! A database error is reduced to its SQLSTATE code and constraint name; PostgreSQL's own
//! message and detail (which can quote the offending row, e.g. `Key (key_hash)=(…)`) are
//! dropped.

use std::borrow::Cow;
use std::fmt::Write as _;

use sqlx::error::{DatabaseError, ErrorKind};

/// Why a store operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// No visible row: unknown id, another tenant's or project's row, a session past
    /// `purge_after`, or a reference (foreign key) to a row outside the current scope.
    #[error("not found")]
    NotFound,
    /// A uniqueness rule or a write-once rule was violated. The value is one of the
    /// [`conflict`] codes.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// The database or Redis is unreachable, overloaded, shutting down or too slow.
    /// The Core fails open on this for rate limiting only.
    #[error("storage unavailable")]
    Unavailable,
    /// Anything else: a bug, a schema mismatch or an undecodable stored value. The text holds
    /// only a SQLSTATE code, constraint, column or rule name, never a value.
    #[error("internal storage error: {0}")]
    Internal(String),
}

impl StoreError {
    /// An internal error describing a stored value that does not decode into its domain type.
    /// `column` names the column (`table.column`), never the value.
    pub(crate) fn invalid_stored(column: &str) -> Self {
        Self::Internal(format!("invalid stored value in {column}"))
    }

    /// An internal error for a misuse of the store API (a programming error).
    pub(crate) fn misuse(rule: &str) -> Self {
        Self::Internal(format!("store misuse: {rule}"))
    }
}

/// The codes carried by [`StoreError::Conflict`].
pub mod conflict {
    /// A uniqueness violation on a constraint this crate does not know.
    pub const CONFLICT: &str = "conflict";
    /// `tenants.id` is taken.
    pub const TENANT_EXISTS: &str = "tenant_exists";
    /// `projects.id` is taken.
    pub const PROJECT_EXISTS: &str = "project_exists";
    /// `api_keys.id` is taken.
    pub const API_KEY_EXISTS: &str = "api_key_exists";
    /// Another API key already has this hash.
    pub const API_KEY_HASH_EXISTS: &str = "api_key_hash_exists";
    /// `policies.id` is taken.
    pub const POLICY_EXISTS: &str = "policy_exists";
    /// The policy version already exists (a concurrent publish that did not serialize).
    pub const POLICY_VERSION_EXISTS: &str = "policy_version_exists";
    /// `verification_sessions.id` is taken.
    pub const SESSION_EXISTS: &str = "session_exists";
    /// Another session already has this client token hash.
    pub const CLIENT_TOKEN_HASH_EXISTS: &str = "client_token_hash_exists";
    /// `session_checks.id` is taken.
    pub const CHECK_EXISTS: &str = "check_exists";
    /// The session already has a check with this key.
    pub const CHECK_KEY_EXISTS: &str = "check_key_exists";
    /// The check is already `completed` or `errored`: results are write-once.
    pub const CHECK_ALREADY_FINISHED: &str = "check_already_finished";
    /// `decisions.id` is taken.
    pub const DECISION_EXISTS: &str = "decision_exists";
    /// The session already has its initial decision (double finalization).
    pub const SESSION_ALREADY_DECIDED: &str = "session_already_decided";
    /// The decision is already superseded by another decision.
    pub const DECISION_ALREADY_SUPERSEDED: &str = "decision_already_superseded";
    /// `audit_events.id` is taken.
    pub const AUDIT_EVENT_EXISTS: &str = "audit_event_exists";
    /// `outbox_events.id` is taken.
    pub const OUTBOX_EVENT_EXISTS: &str = "outbox_event_exists";
}

/// The conflict code for a unique constraint (or unique index) name.
pub(crate) fn conflict_for(constraint: Option<&str>) -> &'static str {
    match constraint {
        Some("tenants_pkey") => conflict::TENANT_EXISTS,
        Some("projects_pkey" | "projects_tenant_id_id_key") => conflict::PROJECT_EXISTS,
        Some("api_keys_pkey") => conflict::API_KEY_EXISTS,
        Some("api_keys_key_hash_key") => conflict::API_KEY_HASH_EXISTS,
        Some("policies_pkey" | "policies_tenant_id_project_id_id_key") => conflict::POLICY_EXISTS,
        Some(
            "policy_versions_pkey" | "policy_versions_tenant_id_project_id_policy_id_version_key",
        ) => conflict::POLICY_VERSION_EXISTS,
        Some(
            "verification_sessions_pkey" | "verification_sessions_tenant_id_project_id_id_key",
        ) => conflict::SESSION_EXISTS,
        Some("verification_sessions_client_token_hash_key") => conflict::CLIENT_TOKEN_HASH_EXISTS,
        Some("session_checks_pkey") => conflict::CHECK_EXISTS,
        Some("session_checks_session_id_key_key") => conflict::CHECK_KEY_EXISTS,
        Some("decisions_pkey" | "decisions_tenant_id_project_id_session_id_id_key") => {
            conflict::DECISION_EXISTS
        }
        Some("decisions_initial_per_session_key") => conflict::SESSION_ALREADY_DECIDED,
        Some("decisions_supersedes_decision_id_key") => conflict::DECISION_ALREADY_SUPERSEDED,
        Some("audit_events_pkey") => conflict::AUDIT_EVENT_EXISTS,
        Some("outbox_events_pkey") => conflict::OUTBOX_EVENT_EXISTS,
        _ => conflict::CONFLICT,
    }
}

/// SQLSTATEs meaning the database cannot serve requests right now: connection exceptions
/// (08), insufficient resources (53), operator intervention such as shutdown, a refused
/// connection or a statement timeout (57), and system errors such as I/O failures (58).
fn is_unavailable_sqlstate(code: &str) -> bool {
    ["08", "53", "57", "58"]
        .iter()
        .any(|class| code.starts_with(class))
}

fn map_database_error(error: &dyn DatabaseError) -> StoreError {
    match error.kind() {
        ErrorKind::UniqueViolation => StoreError::Conflict(conflict_for(error.constraint())),
        // The composite foreign keys include tenant_id and project_id, so a reference to an
        // id outside the current scope fails here: report it like any invisible row.
        ErrorKind::ForeignKeyViolation => StoreError::NotFound,
        _ => {
            let code = error.code().unwrap_or(Cow::Borrowed("unknown"));
            if is_unavailable_sqlstate(&code) {
                return StoreError::Unavailable;
            }
            let mut text = format!("sqlstate {code}");
            if let Some(constraint) = error.constraint() {
                let _ = write!(text, " (constraint {constraint})");
            }
            StoreError::Internal(text)
        }
    }
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        use sqlx::Error as E;
        match &error {
            E::RowNotFound => Self::NotFound,
            E::PoolTimedOut | E::PoolClosed | E::Io(_) | E::Tls(_) | E::WorkerCrashed => {
                Self::Unavailable
            }
            E::Database(database) => map_database_error(database.as_ref()),
            // Column names come from this crate's own queries; the source error (which may
            // quote the value) is dropped.
            E::ColumnDecode { index, .. } => {
                Self::Internal(format!("cannot decode column {index}"))
            }
            E::ColumnNotFound(name) => Self::Internal(format!("column {name} not found")),
            E::ColumnIndexOutOfBounds { .. } => Self::Internal("column index out of bounds".into()),
            E::TypeNotFound { .. } => Self::Internal("database type not found".into()),
            E::Decode(_) => Self::Internal("cannot decode a value".into()),
            E::Encode(_) => Self::Internal("cannot encode a value".into()),
            E::Protocol(_) => Self::Internal("database protocol error".into()),
            E::Configuration(_) => Self::Internal("invalid database configuration".into()),
            E::InvalidArgument(_) => Self::Internal("invalid argument".into()),
            E::Migrate(_) => Self::Internal("migration error".into()),
            E::BeginFailed | E::InvalidSavePointStatement => {
                Self::Internal("cannot begin a transaction".into())
            }
            _ => Self::Internal("database driver error".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_errors_map_to_unavailable() {
        for error in [
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
            sqlx::Error::WorkerCrashed,
            sqlx::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        ] {
            assert_eq!(StoreError::from(error), StoreError::Unavailable);
        }
    }

    #[test]
    fn row_not_found_maps_to_not_found() {
        assert_eq!(
            StoreError::from(sqlx::Error::RowNotFound),
            StoreError::NotFound
        );
    }

    #[test]
    fn driver_errors_never_echo_their_source() {
        let secret = "tvsk_test_SECRETSECRETSECRETSECRETSECRETSECRETSEC";
        let errors = [
            sqlx::Error::Configuration(secret.into()),
            sqlx::Error::InvalidArgument(secret.to_owned()),
            sqlx::Error::Protocol(secret.to_owned()),
            sqlx::Error::Decode(secret.into()),
            sqlx::Error::Encode(secret.into()),
            sqlx::Error::ColumnDecode {
                index: "\"external_ref\"".to_owned(),
                source: secret.into(),
            },
        ];
        for error in errors {
            let mapped = StoreError::from(error);
            assert!(matches!(mapped, StoreError::Internal(_)), "{mapped:?}");
            assert!(!mapped.to_string().contains(secret), "{mapped}");
        }
    }

    #[test]
    fn known_constraints_map_to_stable_conflict_codes() {
        assert_eq!(
            conflict_for(Some("api_keys_key_hash_key")),
            conflict::API_KEY_HASH_EXISTS
        );
        assert_eq!(
            conflict_for(Some("decisions_initial_per_session_key")),
            conflict::SESSION_ALREADY_DECIDED
        );
        assert_eq!(
            conflict_for(Some("verification_sessions_client_token_hash_key")),
            conflict::CLIENT_TOKEN_HASH_EXISTS
        );
        assert_eq!(conflict_for(Some("something_else")), conflict::CONFLICT);
        assert_eq!(conflict_for(None), conflict::CONFLICT);
    }

    #[test]
    fn unavailable_sqlstate_classes() {
        for code in ["08006", "53300", "57P01", "57014", "58030"] {
            assert!(is_unavailable_sqlstate(code), "{code}");
        }
        for code in ["23505", "42501", "22P02", "40001"] {
            assert!(!is_unavailable_sqlstate(code), "{code}");
        }
    }

    #[test]
    fn display_never_includes_more_than_the_code() {
        assert_eq!(StoreError::NotFound.to_string(), "not found");
        assert_eq!(
            StoreError::Conflict(conflict::TENANT_EXISTS).to_string(),
            "conflict: tenant_exists"
        );
        assert_eq!(
            StoreError::invalid_stored("verification_sessions.status").to_string(),
            "internal storage error: invalid stored value in verification_sessions.status"
        );
    }
}
