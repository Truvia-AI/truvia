# Rust ↔ Python over versioned HTTP/JSON, pinned by golden fixtures

The requirements ask for a clear Rust ↔ Python contract, so the core calls the inference service over HTTP/JSON on the internal network, with a shared service token and a `/v1` version independent of the public API. Each side defines the contract types in its own language, and golden JSON fixtures that both test suites parse and round-trip keep the two definitions from drifting: a change on either side that breaks a fixture fails the tests, and both sides' fixtures change in the same commit. Evidence travels by reference, never inline, and the contract may never carry raw media, biometric templates or personal data.

## Considered Options

- **gRPC/protobuf.** Rejected for now: HTTP/JSON adds no toolchain, is debuggable with curl, and evidence travels by reference anyway.
- **A message queue.** Not introduced: the requirements rule out new infrastructure without a strong technical reason, and an analysis is a request/response call bounded by the engine timeout. Engine runs can later move to a background job queue, and asynchronous results are planned as a deferred result plus a callback, both without a session-model change.

## Consequences

- Changes within v1 are additive under tolerant-reader rules, and deploy order matters: the service must accept a new request field or enum value before the core sends it, and the core must accept a new response field or enum value before the service emits it. Breaking changes ship as `/v2` alongside `/v1`.
