//! # truvia-engines
//!
//! The verification engine contract (docs/architecture.md §7): the `VerificationEngine` trait
//! and its descriptor, request, assessment and error types; the `EngineResolver` trait, whose
//! bindings are keyed by `(environment, kind)` and parsed from `TRUVIA_ENGINES`; and the
//! `Orchestrator`, which runs planned checks concurrently under the engine timeout and
//! validates every assessment. Any contract violation becomes `engine_error` (fail closed).
//!
//! Dependency rules (docs/architecture.md §3.1):
//!
//! * Depends only on `truvia-domain` internally, and is independent of `truvia-store`.
//! * Holds no HTTP clients and no persistence. Each provider is its own crate
//!   (`truvia-engine-inference` today, `truvia-engine-<vendor>` later), wired only in
//!   `truvia-server`.
//! * Engines never see policies, tenant identity or business metadata.
//! * Test doubles (`MockEngine`, `StaticResolver`) live behind the `testing` feature, which
//!   only dev-dependencies enable.
//!
//! ## Overview
//!
//! * [`VerificationEngine`]: implemented by each provider. Returns a raw
//!   [`EngineAssessment`] or an [`EngineError`].
//! * [`EngineBindings`] / [`parse_bindings`]: `TRUVIA_ENGINES`.
//! * [`EngineResolver`] / [`ConfiguredResolver`]: `(environment, kind)` → engine.
//! * [`Orchestrator`]: runs [`PlannedCheck`]s and returns [`CheckRun`]s.
//! * [`ProviderProbe`]: provider health for the Core's readiness check.

mod bindings;
mod engine;
mod orchestrator;
mod probe;
mod resolver;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use async_trait::async_trait;

pub use crate::bindings::{
    BindingsError, ENGINES_VAR, EngineBinding, EngineBindings, parse_bindings,
};
pub use crate::engine::{
    AssessmentViolation, Availability, EngineAssessment, EngineDescriptor, EngineError,
    EngineRequest, EngineSignal, ImplementationRef, TooMuchEvidence, VerificationEngine,
    evidence_formats,
};
pub use crate::orchestrator::{CheckRun, Dispatch, Orchestrator, PlannedCheck, RunOutcome};
pub use crate::probe::{ProbeError, ProbeOutcome, ProbeReport, ProviderProbe};
pub use crate::resolver::{ConfiguredResolver, EngineResolver, ResolveContext, ResolverError};
