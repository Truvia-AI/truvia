# Development guide

This guide covers the day-to-day workflow. For the design, read
[architecture.md](architecture.md). For the vocabulary, read [GLOSSARY.md](../GLOSSARY.md).

## Toolchains

| Project | Toolchain | Pinned by |
|---|---|---|
| `services/core` | Rust 1.100 (edition 2024) | `rust-toolchain.toml` |
| `services/inference` | Python 3.14, uv | `.python-version`, `uv.lock` |
| `apps/dashboard`, `apps/verify` | Node 26, npm | `.node-version`, `package-lock.json` |

Docker with Compose v2 runs PostgreSQL 18 and Redis 8, and, for `make up`, everything else.

## Two ways to run the stack

**Everything in containers.** Closest to production; use it for end-to-end checks.

```bash
make setup && make up && make smoke
```

**Infrastructure in containers, services on the host.** Faster edit cycles.

```bash
make infra-up migrate      # Postgres + Redis, then apply migrations as the owner role
make dev-core              # cargo run -p truvia-server --bin truvia -- serve, with .env
make dev-inference         # uv run truvia-inference on 127.0.0.1:$TRUVIA_INFERENCE_PORT
make dev-verify            # next dev on $TRUVIA_VERIFY_PORT
make dev-dashboard         # next dev on $TRUVIA_DASHBOARD_PORT
```

Both read the same `.env`, which `make setup` writes once with fresh secrets. The URLs in
`.env` point at `localhost`, and Compose overrides them with service names inside the
containers. Pick one mode at a time: both use the same host ports.

Create test credentials in either mode with `make bootstrap`. On the host, use
`cargo run -p truvia-server -- admin bootstrap …`.

## Tests by layer

| Layer | Where | Command | Needs |
|---|---|---|---|
| Domain rules, evaluator, state machine, validation | `crates/domain` | `cargo test -p truvia-domain` | nothing |
| Engine contract, orchestrator, resolver | `crates/engines` | `cargo test -p truvia-engines` | nothing |
| Inference client and golden fixtures | `crates/engine-inference` | `cargo test -p truvia-engine-inference` | nothing |
| Repositories, RLS, grants, purge, rate limiter | `crates/store` | `cargo test -p truvia-store` | Postgres, Redis |
| Use cases | `crates/core` | `cargo test -p truvia-core` | Postgres, Redis |
| HTTP routes, problems, headers | `crates/api` | `cargo test -p truvia-api` | Postgres |
| Config, CLI, the built binary end to end | `crates/server` | `cargo test -p truvia-server` | Postgres |
| Inference service | `services/inference` | `uv run pytest` | nothing |
| Web apps | `apps/*` | `npm test` | nothing |
| Whole stack | `scripts/smoke.sh` | `make smoke` | `make up` |

How the database tests work:

* They use `#[sqlx::test]`, which creates a fresh database per test from `DATABASE_URL`
  and applies the migrations.
* Repositories run as the unprivileged `truvia_app` role through `TenantTx`, so RLS is
  exercised for real.
* The Redis tests skip when `TRUVIA_REDIS_URL` is unset. The harness loads `.env`, though,
  so after `make setup` they try the configured Redis. Run `make infra-up` first, or use
  `make test`, which does.

`make test-unit` runs only what needs no infrastructure. `make lint` must pass before
anything is merged. CI (`.github/workflows/ci.yml`) runs the lint and test suites on pushes
to `main` and on pull requests.

### Rules the tests guard

* **Isolation.** A change touching tenant data needs a test where another tenant, *and*
  another project of the same tenant, gets nothing back: `404` over HTTP, no rows in the
  store. `store/tests/db/grants.rs` pins every RLS policy expression, so a policy change
  must update that test on purpose.
* **Contracts.** The Rust↔Python contract lives in `contracts/inference/v1/examples`.
  Both sides parse and round-trip the same files. Change a shape in both places and in
  the fixtures, in one commit.
* **No fabricated results.** Test doubles (`MockEngine`, `StaticResolver`, `StaticProbe`)
  sit behind the `testing` cargo feature, which only dev-dependencies enable. CI checks
  that the release binary is built without it.
* **Privacy.** Logs never carry tokens, keys, `external_ref`, `return_url` or metadata
  values. `core/tests/privacy.rs` and `api/tests/logging.rs` capture logs and check this.

## Database migrations

Migrations live in `services/core/migrations` and are embedded in the binary.
`truvia migrate` applies them as the owner role (`TRUVIA_DATABASE_MIGRATION_URL`). The
runtime connects as `truvia_app`, which never owns tables, so RLS always applies to it.

* **Before the first release**, migrations may be edited in place. Local databases then
  need `make reset`.
* **After the first release**, migrations are append-only. When a domain enum gains a
  value, a forward migration widens its `CHECK` before any code writes the value.
* Every new table needs RLS and explicit grants. `truvia serve` refuses to start if a
  table lacks RLS, and the pinning test fails until the new policy is listed.

## Adding a verification engine

[architecture.md §15](architecture.md#15-extension-guide-adding-a-verification-engine)
has the full checklist. In short:

1. Implement a detector in `services/inference`, behind the `Detector` protocol, and
   register it. It emits only catalogued signals (see [signals.md](api/signals.md)) and
   assurance within its kind's ceiling.
2. Bind the kind: `TRUVIA_ENGINES=face_liveness=inference:face-liveness`.
3. The detector list (`GET /v1/detectors`) now reports it, and `GET /v1/engines` shows the
   kind as available.

Policies that already reference the kind then produce real results. The evaluator,
session model and public API stay unchanged.

## Operator tasks

| Task | Command |
|---|---|
| First tenant, project and key | `truvia admin bootstrap --tenant-name … --project-name … --environment test --json` |
| Another key, or rotating a key | `truvia admin create-key --tenant-id … --project-id … [--expires-at …]` |
| Revoke a key | `truvia admin revoke-key --tenant-id … --project-id … --key-id …` |
| Purge expired data now | `truvia admin purge` |
| Rotate the pepper | see [architecture.md §5.4](architecture.md#54-credentials) |

In the Compose stack, prefix the commands with `docker compose exec core-api`.
