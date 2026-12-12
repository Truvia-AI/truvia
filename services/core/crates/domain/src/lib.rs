//! # truvia-domain
//!
//! Truvia's pure domain model and rules (docs/architecture.md §5): identifiers, tenancy,
//! credentials, input validation, engine kinds and assurance, the signal catalog, evidence
//! references, checks, policies, the session state machine, the decision evaluator, audit
//! metadata, outbox events and webhook signatures.
//!
//! Dependency rules (docs/architecture.md §3.1):
//!
//! * Depends on nothing internal; every other crate may depend on it.
//! * Performs no I/O: no tokio, sqlx, axum or reqwest. Everything is deterministic except
//!   identifier and credential generation, which read the clock or OS randomness.
//!
//! Conventions:
//!
//! * Wire names are the snake_case values of docs/api/v1.md. Every enum offers `as_str()`,
//!   `Display`, `FromStr`, `TryFrom<String>` and `ALL`, so text columns decode with
//!   `#[sqlx(try_from = "String")]` and bind with `as_str()`.
//! * Identifiers render as `{prefix}_{32 lowercase hex}` (the UUIDv7 without dashes).
//! * Timestamps serialize as RFC 3339.
//! * Validation reports [`errors::FieldError`]s whose messages never echo submitted values.

#[macro_use]
mod macros;
mod crypto;

pub mod audit;
pub mod check;
pub mod credentials;
pub mod decision;
pub mod engine;
pub mod errors;
pub mod events;
pub mod evidence;
pub mod ids;
pub mod policy;
pub mod session;
pub mod signal;
pub mod tenancy;
pub mod validation;
pub mod webhook;
