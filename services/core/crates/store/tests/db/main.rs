//! Database integration tests for truvia-store (docs/architecture.md §14).
//!
//! Every test gets a fresh database from `#[sqlx::test]` (`DATABASE_URL`, a superuser) with
//! the migrations applied. The store under test uses a pool whose connections run
//! `SET ROLE truvia_app`; the superuser pool serves fixtures and assertions only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod audit_outbox;
mod auth;
mod check_tests;
mod common;
mod errors;
mod grants;
mod isolation;
mod lifecycle;
mod policy_tests;
mod purge;
mod session_tests;
