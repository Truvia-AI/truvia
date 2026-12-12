# Truvia

Truvia helps businesses verify who is behind a digital interaction. A business backend
creates a **verification session**. The end user completes it on a Truvia-hosted page.
Pluggable **verification engines** assess the evidence, and Truvia applies the business's
**policy** to record an auditable **decision**. The business always fetches that decision
server-side; it never trusts a browser redirect.

> **Status: foundation.** The platform runs end to end: tenants, API keys, policies,
> sessions, the hosted page, engine orchestration, decisions, audit and retention. **No
> detection engine is implemented yet.** Every check therefore reports
> `engine_unavailable`, and a session ends `unable_to_verify`. Truvia never fabricates a
> result.

## Architecture at a glance

```
 Business backend ──(API key)──► Core API (Rust) ◄──(client token)── Hosted page (Next.js)
                                   │    │                                ▲
                                   │    └──► Inference service (Python)  │  end user
                                   ▼                                     │
                          PostgreSQL (RLS)   Redis (rate limits)   Dashboard (Next.js)
```

| Service | Path | Stack | Local port |
|---|---|---|---|
| Core API: sessions, policies, decisions, auth, orchestration | `services/core` | Rust, Axum, SQLx | 8080 |
| Inference service: home of future detectors | `services/inference` | Python, FastAPI | 8000 |
| Dashboard: system status (tenant features come later) | `apps/dashboard` | Next.js, React | 3000 |
| Hosted verification page | `apps/verify` | Next.js, React | 3001 |
| PostgreSQL 18 (data, row-level security) | | | 5432 |
| Redis 8 (rate limiting only) | | | 6379 |

The Rust core is a modular monolith. Cargo enforces the dependency rules between its
crates (`domain`, `engines`, `engine-inference`, `store`, `core`, `api`, `server`). The
[architecture document](docs/architecture.md) is the design of record. The
[ADRs](docs/adr/) explain the decisions that are hard to reverse, and the
[glossary](GLOSSARY.md) defines the vocabulary.

## Quickstart (Docker)

Prerequisites: Docker with Compose v2, and `make`. On Linux your user must be allowed to use
Docker (see [Troubleshooting](#troubleshooting)).

```bash
make setup      # writes .env with fresh random secrets (mode 600, git-ignored); never overwrites
make up         # builds and starts every service, then waits until all are healthy
make smoke      # end-to-end smoke test against the running stack
```

Create a tenant, a project and a test API key. The key is printed once, so store it:

```bash
make bootstrap
export TRUVIA_API_KEY=tvsk_test_...   # the key printed above
```

Then try the API:

```bash
# A policy that requires a face-liveness check
curl -s -X POST http://127.0.0.1:8080/v1/policies \
  -H "Authorization: Bearer $TRUVIA_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"Signup","spec":{"checks":[{"engine":"face_liveness"}]}}'

# A session for one end user; open client.url in a browser to see the hosted page
curl -s -X POST http://127.0.0.1:8080/v1/verification-sessions \
  -H "Authorization: Bearer $TRUVIA_API_KEY" -H 'Content-Type: application/json' \
  -d '{"policy_id":"pol_...","external_ref":"user_123"}'

# Server-side: the only trustworthy source of the decision
curl -s http://127.0.0.1:8080/v1/verification-sessions/vs_... \
  -H "Authorization: Bearer $TRUVIA_API_KEY"
```

The dashboard is at <http://localhost:3000>. `make down` stops the stack and keeps the
data. `make reset` also deletes the database volume.

Allow an action only when the session is `completed` **and** `decision.outcome` is
`verified`. Anything else, `processing` included, means *not verified*. See the
[API reference](docs/api/v1.md).

## Development

| Command | What it does |
|---|---|
| `make test` | Starts Postgres and Redis, then runs every suite: Rust, Python, both apps |
| `make test-unit` | Runs only the tests that need no infrastructure |
| `make lint` | Checks formatting, lints and types in every project (changes nothing) |
| `make fmt` | Formats everything in place |
| `make logs SERVICE=core-api` | Follows one service's logs |
| `make help` | Lists every target |

To run the services on the host instead of in containers, for faster edit cycles:

1. Run `make infra-up migrate`.
2. Run each of these in its own terminal: `make dev-core`, `make dev-inference`,
   `make dev-verify`, `make dev-dashboard`.

Toolchains: Rust 1.100 (pinned by `rust-toolchain.toml`), Python 3.14 with
[uv](https://docs.astral.sh/uv/), and Node 26. [docs/development.md](docs/development.md)
covers the workflow, the tests of each layer, and how to add a verification engine.

The `truvia` binary has operator commands. Run them inside the stack with
`docker compose exec core-api truvia …`:

| Command | Purpose |
|---|---|
| `truvia admin bootstrap --tenant-name … --project-name … --environment test` | Creates a tenant, a project and its first API key |
| `truvia admin create-key --tenant-id … --project-id …` | Issues another API key for a project (rotation) |
| `truvia admin revoke-key --tenant-id … --project-id … --key-id …` | Revokes an API key |
| `truvia admin purge` | Runs the retention purge once (`serve` also runs it periodically) |
| `truvia migrate` | Applies the database migrations |

## Repository layout

```
services/core/        Rust workspace: the Core API, the `truvia` binary, migrations
services/inference/   Python inference service
apps/dashboard/       Customer dashboard (Next.js)
apps/verify/          Hosted verification page (Next.js)
contracts/inference/  Versioned Rust↔Python contract with golden JSON fixtures
docs/                 Architecture, API reference, ADRs, development guide
infra/                Postgres init script for local environments
scripts/              setup-env.sh, smoke.sh
GLOSSARY.md           The domain vocabulary
```

## Security model, briefly

* **Server-side truth.** Decisions come only from the API, with a secret key. The hosted
  page never shows an outcome, and links back to the business carry nothing.
* **Tenant isolation.** Every tenant-scoped query runs under PostgreSQL row-level security,
  as a role without privileges. Repositories filter explicitly as well.
* **Credentials.** API keys and client tokens are stored only as peppered HMAC-SHA256
  hashes.
* **No secrets in the repository.** Every secret comes from the environment or a `*_FILE`
  variable. `.env` is generated locally and git-ignored.
* **Privacy.** Logs and audit records never hold personal data. Sessions can be redacted,
  and expired data is purged.

## Troubleshooting

* **`permission denied … /var/run/docker.sock`.** Your user is not in the `docker` group.
  Run `sudo usermod -aG docker $USER`, then log out and back in, or run `newgrp docker`.
  Membership in that group is equivalent to root access on the machine.
* **A port is already in use.** Change `TRUVIA_*_PORT` in `.env`, then run `make up` again.
* **`migration … was previously applied but has been modified`.** Your local database was
  created by an older schema. Before the first release, migrations can still change in
  place. Run `make reset` (it deletes local data), then `make up`.
* **Redis tests fail under a plain `cargo test`.** The test harness loads `.env`, so the
  Redis tests try the configured Redis instead of skipping. Run `make infra-up` first, or
  use `make test`, which starts it for you.
* **`/health/ready` reports `degraded`.** A non-critical dependency is missing. It is
  usually Redis, and rate limiting then fails open.
* **`npm ci` prints an ERESOLVE warning about `eslint-plugin-import`.** It is harmless.
  That plugin is nested in `eslint-config-next`, which supports the ESLint 10 used here.
