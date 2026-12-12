# Modular monolith for the Rust core, inside a polyglot monorepo

As the requirements ask, Truvia is a single repository and its Rust core starts as a modular monolith: one binary built from a workspace of crates whose dependency rules Cargo enforces, so the internal boundaries stay real seams along which services can be extracted later. The Python inference service and the two Next.js apps live beside it, each with its own toolchain, and one repository lets a change to the Rust ↔ Python contract land in a single commit together with both implementations and their shared golden fixtures. The inference service stays a separate service, as the requirements also specify, so that detectors can be built on the Python ML stack; to the core it is just one provider behind the engine contract, reached over an internal HTTP API ([ADR-0005](0005-rust-python-http-json-with-golden-fixtures.md)).

## Considered Options

- **Microservices from the start.** Rejected: the requirements call for a modular monolith first and warn against premature abstractions and against new infrastructure without a strong technical reason. One database also lets a session's state change, decision, event and audit record commit in one transaction.

## Consequences

- The inference service is a non-critical dependency of the core. When it is unreachable, the API keeps working: the affected checks error instead of producing results, and sessions still get a decision.
