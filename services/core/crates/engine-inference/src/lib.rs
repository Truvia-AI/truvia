//! # truvia-engine-inference
//!
//! Engine provider backed by the Truvia inference service (docs/architecture.md §7 and §8):
//! the v1 contract types, pinned by the golden fixtures in `contracts/inference/v1/examples`,
//! the `InferenceClient`, and `RemoteEngine`, which implements the engine contract by calling
//! `POST /v1/analyze` and reports availability from `GET /v1/detectors` (fetched lazily,
//! cached for 30 s, never required at startup).
//!
//! Dependency rules (docs/architecture.md §3.1):
//!
//! * Depends only on `truvia-engines` and `truvia-domain` internally.
//! * Wired exclusively by `truvia-server`; no other crate depends on it.
//! * Maps inference results onto `CheckErrorKind` per the contract's error table, checking
//!   timeouts before connection errors.
//!
//! ## Wiring (in `truvia-server`)
//!
//! One [`InferenceClient`] per process, shared through an `Arc` by every [`RemoteEngine`]
//! (one per `TRUVIA_ENGINES` binding whose provider is `inference`) and used as the
//! readiness [`ProviderProbe`](truvia_engines::ProviderProbe) named `inference`. A binding
//! naming a provider no crate implements is a startup error.
//!
//! ```no_run
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use secrecy::SecretString;
//! use truvia_engine_inference::{ClientOptions, InferenceClient, PROVIDER, RemoteEngine};
//! use truvia_engines::{
//!     ConfiguredResolver, EngineBindings, Orchestrator, ProviderProbe, VerificationEngine,
//! };
//!
//! type StartupError = Box<dyn std::error::Error>;
//!
//! # fn main() -> Result<(), StartupError> {
//! let engine_timeout = Duration::from_millis(10_000); // TRUVIA_ENGINE_TIMEOUT_MS
//! let client = Arc::new(InferenceClient::with_options(
//!     "http://localhost:8000", // TRUVIA_INFERENCE_URL
//!     SecretString::from(std::env::var("TRUVIA_INFERENCE_TOKEN")?),
//!     ClientOptions {
//!         // Optional safety net above the orchestrator's deadline.
//!         analyze_timeout: Some(engine_timeout + Duration::from_secs(1)),
//!         ..ClientOptions::default()
//!     },
//! )?);
//!
//! // TRUVIA_ENGINES
//! let bindings: EngineBindings = "face_liveness=inference:face-liveness".parse()?;
//! let resolver = ConfiguredResolver::from_bindings(
//!     &bindings,
//!     |binding| -> Result<Arc<dyn VerificationEngine>, StartupError> {
//!         if binding.provider() != PROVIDER {
//!             let position = binding.position();
//!             return Err(format!("TRUVIA_ENGINES entry {position}: unknown provider").into());
//!         }
//!         Ok(Arc::new(RemoteEngine::from_binding(binding, Arc::clone(&client))?))
//!     },
//! )?;
//!
//! let readiness: Arc<dyn ProviderProbe> = client;
//! let orchestrator = Orchestrator::new(engine_timeout);
//! # let _ = (resolver, readiness, orchestrator);
//! # Ok(())
//! # }
//! ```

pub mod contract;

mod client;
mod engine;

pub use crate::client::{
    ClientOptions, InferenceClient, InferenceClientError, MAX_RESPONSE_BYTES, MIN_TOKEN_BYTES,
};
pub use crate::engine::{PROVIDER, RemoteEngine, RemoteEngineError, assessment_from};
