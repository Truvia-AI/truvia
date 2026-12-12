# Provider-independent engines and honest unavailability

The requirements ask for engines that are independently configurable, replaceable and integrable with external providers or proprietary implementations, for business policy kept separate from engine internals, and for no fake results. So a policy names only an engine kind, never a provider: which provider serves a kind in each environment is a binding in deployment configuration that also holds the provider's settings and credentials, and engines never see the policy, tenant identity or business metadata, so adding or replacing a provider changes no policy, evaluator, session model or public API. A check whose kind has no bound provider, or whose provider cannot serve it, errors with `engine_unavailable` instead of producing a result, so a required check in that state yields `unable_to_verify` (or `review_required` if the policy says so), never `verified`.

## Considered Options

- **Mock or demo results in the product.** Rejected by the requirements. Test doubles exist only behind a test-only build feature that the release binary does not compile, which CI asserts.

## Consequences

- The core does not trust providers: an assessment that breaks the engine contract becomes an engine error, not a result.
- When per-project provider bindings arrive, the core will resolve a project's provider credentials into the engine instance; tenant identity will still never reach an engine.
