# Truvia Architecture

> **Status:** foundation (v0.1). This is the design of record. Code must match it; when
> they diverge, fix one of them in the same change. Deliberately deferred work is listed
> in [§17](#17-deliberately-deferred). Decisions with lasting consequences are recorded in
> [`docs/adr/`](adr/).

Truvia helps businesses verify who is behind a digital interaction. A business backend
creates a **verification session**; the end user completes the session's **checks** on a
Truvia-hosted page; independent **verification engines** assess the evidence; Truvia applies
the business's **policy** and records an auditable **decision** that the business
retrieves server-side.

---

## 1. Principles

1. **Server-side truth.** A decision is only ever obtained server-to-server with a secret
   API key, for a session id the business stored when it created the session. Links back
   to the business carry nothing. The hosted page never reveals the outcome.
2. **Fail closed.** Anything other than `status = completed` **and**
   `decision.outcome = verified` means *not verified*. That includes `processing`, expired,
   canceled, errors, unknown enum values and missing data.
3. **Evidence, not verdicts.** No single signal (VPN, AI-detection score, device quirk) is
   proof. Engines emit graded signals; policies combine them; only a **required** check can
   cause a rejection, and risk scores reject only when the business opts in. Outcomes
   include `review_required` and `unable_to_verify` to express uncertainty honestly.
4. **Policies are data, engines are plugins.** Policy evaluation never depends on engine
   internals; engines never see policies or tenant identity.
5. **Honest placeholders.** No engine produces results until it is real. Today *no engine
   is bound*, so every check reports `engine_unavailable` and sessions resolve to
   `unable_to_verify`. Test doubles exist only in test code.
6. **Tenant isolation in depth.** Application-level scoping, **plus** composite foreign
   keys that include `tenant_id` (and `project_id`), **plus** PostgreSQL row-level security
   at tenant *and* project level.
7. **Privacy by design.** No raw biometrics or media in the primary database. Truvia never
   asks for direct identifiers (names, emails, phone, government-id or card numbers). Every
   field tied to a session is treated as pseudonymous personal data of the end user and is
   purged with the session. Metadata is bounded and retention horizons are explicit and
   enforced.
8. **Auditability.** Decisions are immutable and self-describing: a reference to an
   immutable policy version, the evaluated inputs, reason codes and the evaluator version.
   Significant actions go to an append-only audit log. *Append-only* means the runtime
   role never updates or deletes these rows; they leave only through the retention and
   erasure functions ([§10](#10-privacy-retention-and-deletion)).

---

## 2. System overview

```
                                     ┌──────────────────────────────────────────┐
  Business backend ── API key ─────▶ │ Core API  (Rust · Axum)       :8080      │
                                     │  /v1/*          public API (API keys)    │
  Dashboard (Next.js) :3000 ───────▶ │  /v1/client/*   hosted-page API (client  │
   customer staff                    │                 tokens)                  │
                                     │  /health/*      liveness / readiness     │
  Verify UI (Next.js) :3001 ───────▶ │                                          │
   end-user browser                  │  modular monolith: domain · engines ·   │
                                     │  store · core services · http            │
                                     └───────┬──────────────┬───────────────┬───┘
                     network: internal       │              │               │ HTTP/JSON
                                       PostgreSQL 18     Redis 8            │ service token
                                       (system of        (rate limits,      ▼
                                        record, RLS)      ephemeral)   Inference service
                                                                       (Python · FastAPI) :8000
```

* The two Next.js apps call the Core API **server-side only** (backend-for-frontend).
  No Truvia secret ever reaches a browser.
* The inference service is internal: reachable only by the Core API, authenticated with a
  shared service token, never exposed publicly in production.

### Integration flow

1. The business backend calls `POST /v1/verification-sessions` and stores the returned
   `session.id` with the user and the pending action. It receives `client.url` /
   `client.token`, which are returned only in this response.
2. The business redirects the user to `client.url` (the hosted page).
3. The hosted page exchanges the token for an HttpOnly cookie and shows the required steps.
   It calls `start`, collects evidence (future), then calls `complete`.
4. The Core runs the policy's checks through the engine orchestrator, evaluates the policy,
   and records the decision with an outbox event and an audit record.
5. Once the session is completed, the hosted page offers a link back to `return_url`,
   exactly as stored. Truvia never redirects automatically and appends no query
   parameters or fragment.
6. The business backend fetches the session **by the id it stored in step 1**. It allows
   the action only if `status = completed`, `decision.outcome = verified`, `external_ref`
   matches, and the session has not already authorized another action. `processing` is
   pending, neither success nor failure: poll with backoff, or wait for the
   `verification_session.completed` event.

---

## 3. Repository layout

```
truvia/
├── README.md                  quickstart, commands, overview
├── Makefile                   developer entry points (`make help`)
├── docker-compose.yml         full local environment
├── .env.example               every environment variable, documented (no real secrets)
├── rust-toolchain.toml        pinned Rust toolchain (1.100.1)
├── .python-version            3.14
├── .node-version              26
├── .github/workflows/ci.yml   lint + tests for every service, compose validation
├── scripts/                   setup-env.sh (generates .env secrets), smoke.sh (end-to-end)
├── infra/postgres/init/       first-boot DB role setup for local Postgres
├── contracts/                 cross-service contracts (Rust ↔ Python) + golden fixtures
│   └── inference/v1/
├── docs/                      architecture (this file), api/, adr/, development.md
├── services/
│   ├── core/                  Rust workspace — Core API & engine (modular monolith)
│   │   ├── Cargo.toml         virtual workspace (resolver = "3"), shared deps & lints
│   │   ├── migrations/        SQLx migrations (timestamped .sql)
│   │   └── crates/
│   │       ├── domain/            truvia-domain            pure model & rules (no I/O)
│   │       ├── engines/           truvia-engines           engine contract, resolver, orchestrator
│   │       ├── engine-inference/  truvia-engine-inference  provider: inference service client
│   │       ├── store/             truvia-store             PostgreSQL repositories (RLS) + Redis
│   │       ├── core/              truvia-core              use cases, transactions, auth, rate limits
│   │       ├── api/               truvia-api               HTTP: routing, extraction, DTOs, errors
│   │       └── server/            truvia-server            binary `truvia`: config, telemetry, wiring, CLI
│   └── inference/             Python FastAPI inference/detection service (uv project)
└── apps/
    ├── dashboard/             Next.js customer dashboard (independent npm project)
    └── verify/                Next.js hosted verification UI (independent npm project)
```

### 3.1 Rust crate dependency rules (enforced by Cargo)

```
server ──▶ api ──▶ core ──▶ store ─────────────▶ domain
  │                  └────▶ engines ───────────▶ domain
  └──▶ engine-inference ──▶ engines, domain
  (server wires everything: api, core, store, engines, engine-inference, domain)
```

* `domain` depends on nothing internal and performs no I/O (no tokio, sqlx, axum, reqwest).
* `engines` holds the contract, the resolver trait and the orchestrator, with **no HTTP
  clients**. Each provider is its own crate (`engine-inference` today, `engine-<vendor>`
  later), wired only in `server`.
* `engines` and `store` are independent of each other.
* `core` owns use cases, transaction boundaries, credential verification and rate limiting.
  It is the only crate that combines persistence and engines. A future worker or gRPC front
  end reuses `core` unchanged.
* `api` depends only on `core` and `domain`. It is a thin adapter: extraction,
  DTO mapping and error mapping. Only `api` produces problem+json.

### 3.2 Crate interfaces (frozen before parallel work)

These signatures are the contract between crates. Bodies may change freely; signature
changes require updating every caller in the same change.

```rust
// truvia-store
pub struct Store { /* PgPool */ }
impl Store {
    pub fn new(pool: PgPool) -> Self;
    pub async fn ping(&self) -> Result<Duration, StoreError>;
    pub async fn rls_self_check(&self) -> Result<(), StoreError>;            // §6.1
    pub async fn resolve_api_key(&self, key_hash: &[u8; 32]) -> Result<Option<ApiKeyAuth>, StoreError>;
    pub async fn resolve_client_token(&self, token_hash: &[u8; 32]) -> Result<Option<ClientAuth>, StoreError>;
    pub async fn purge_expired_sessions(&self, batch: i32) -> Result<i32, StoreError>;
    pub async fn begin(&self, scope: Scope) -> Result<TenantTx<'_>, StoreError>;
}
pub struct Scope { pub tenant_id: TenantId, pub project_id: Option<ProjectId> }
pub struct TenantTx<'a> { /* sqlx::Transaction<'a, Postgres> + Scope; commit(self) */ }
// Every repository function takes `&mut TenantTx<'_>` — never &PgPool, a connection or a raw
// sqlx Transaction — e.g. `sessions::insert(tx, &NewSession)`, `sessions::get(tx, SessionId)`.
pub enum StoreError { NotFound, Conflict(&'static str), Unavailable, Internal(String) }
pub struct RateLimiter { /* redis ConnectionManager */ }
impl RateLimiter {
    pub async fn hit(&self, key: &str, limit: u32, window: Duration) -> Result<RateDecision, StoreError>;
    pub async fn ping(&self) -> Result<Duration, StoreError>;
}

// truvia-engines
#[async_trait] pub trait VerificationEngine: Send + Sync { /* §7 */ }
pub trait EngineResolver: Send + Sync {
    fn resolve(&self, kind: EngineKind, ctx: &ResolveContext) -> Option<Arc<dyn VerificationEngine>>;
    fn bindings(&self, ctx: &ResolveContext) -> Vec<(EngineKind, Option<Arc<dyn VerificationEngine>>)>;
}
pub struct Orchestrator { /* timeout */ }
impl Orchestrator {
    pub async fn run(&self, plan: Vec<PlannedCheck>, request_id: RequestId) -> Vec<CheckRun>;
}

// truvia-core
pub struct Principal { pub tenant_id: TenantId, pub project_id: ProjectId,
                       pub environment: Environment, pub actor: Actor }
pub enum Actor { ApiKey(ApiKeyId), Client(SessionId), Admin, System }
pub enum CoreError {          // maps 1:1 onto the §11 problem codes in truvia-api
    Unauthenticated, NotFound, InvalidState { current: SessionStatus },
    Validation(Vec<FieldError>), RateLimited { retry_after: Duration },
    Unavailable(&'static str), Internal(String),
}
pub struct Core { pub auth: AuthService, pub policies: PolicyService,
                  pub sessions: SessionService, pub client: ClientSessionService,
                  pub engines: EngineCatalog, pub admin: AdminService }
// Every use case: `async fn name(&self, principal: &Principal, input: In, ctx: &RequestCtx)
//                   -> Result<Out, CoreError>`  (RequestCtx carries the RequestId).

// truvia-api
pub fn router(core: Arc<Core>, config: HttpConfig) -> axum::Router;
```

---

## 4. Components

### 4.1 Core API & engine (Rust)

Axum 0.8 on Tokio, SQLx 0.9 (PostgreSQL, **runtime-checked** queries, see ADR-0007),
redis-rs 1.8 (`ConnectionManager`), reqwest 0.13 (rustls) for the inference service,
`tracing` for structured logs.

Binary `truvia` subcommands (when no subcommand is given, `serve` runs). Each subcommand
reads **only** the configuration it needs:

| Command | Reads | Purpose |
|---|---|---|
| `truvia serve` | everything in §13 | Run the HTTP server; runs the RLS self-check at startup; runs the periodic retention purge. |
| `truvia migrate` | `TRUVIA_DATABASE_MIGRATION_URL` (required; never falls back) | Apply migrations as the **owner** role; retries the connection for 30 s. |
| `truvia healthcheck` | `TRUVIA_HTTP_ADDR` | Probe `http://127.0.0.1:<port>/health/live`; exit 0/1. The container `HEALTHCHECK` (no curl in the image). |
| `truvia admin bootstrap --tenant-name … --project-name … --environment test\|live [--key-name …] [--json]` | `TRUVIA_DATABASE_URL`, `TRUVIA_SECRET_PEPPER` | Create a tenant, a project and an API key, printing the key **once**. Runs as `truvia_app` in one transaction: tenant and project rows in the tenant scope, then the key in the project scope (§6.1). |
| `truvia admin create-key --tenant-id … --project-id … [--key-name …] [--expires-at <RFC 3339>] [--json]` | `TRUVIA_DATABASE_URL`, `TRUVIA_SECRET_PEPPER` | Issue another API key for an existing project, in the project's environment, printing it **once**. `--json` prints one object `{tenant_id, project_id, environment, api_key_id, api_key, expires_at}`. Audited as `api_key.created`. |
| `truvia admin revoke-key --tenant-id … --project-id … --key-id …` | `TRUVIA_DATABASE_URL` | Revoke an API key. Idempotent: exit 0 when revoked now or before, 1 when not found. Audited as `api_key.revoked` only when this call revoked it. |
| `truvia admin purge [--batch N]` | `TRUVIA_DATABASE_URL` | Run the retention purge once (§10), in batches until drained. |

Every subcommand except `healthcheck` also reads `TRUVIA_LOG_FORMAT` and `TRUVIA_LOG`, and
logs to **stderr** only, so `--json` output on stdout stays machine-readable. Exit codes:
0 success, 1 runtime or configuration failure, 2 usage error. `serve` retries an
unreachable database for 30 s at startup, like `migrate`.
Until dashboard sign-in exists, these commands are the only way to manage keys.

### 4.2 Inference service (Python)

FastAPI service that will host ML detectors (PyTorch / OpenCV / ONNX Runtime later). Today
it provides the following, and it reports zero detectors and answers
`detector_not_found` for any analysis request (see [§8](#8-rust--python-contract)):

* the detector **protocol**
* an empty **registry**
* the v1 HTTP contract
* pure-ASGI authentication middleware, so `401` precedes body parsing
* problem-details errors
* structured logging that never logs tracebacks with locals
* health checks

### 4.3 Dashboard (Next.js)

Customer-facing application for projects, API keys, policies and sessions. The foundation
provides:

* the app shell and navigation
* a typed server-side API client
* environment validation
* security headers
* a health route
* a live **system status** panel showing Core API readiness

Resource pages show honest empty states: dashboard sign-in is the next milestone, so the
dashboard has no tenant data access yet.

### 4.4 Hosted verification UI (Next.js)

The public page the end user is redirected to. The foundation provides:

* the token → cookie exchange (a cookie scoped to the tab's `/session/<bind>`)
* the session view: user-facing steps and their availability
* `start` and `complete` actions, each bound to the rendered session
* polling while `processing`
* a return-to-business link to `return_url`, shown only once the session is `completed`
  (never an automatic redirect)
* a generic error page
* strict security headers: per-request nonce CSP, `no-referrer`, `noindex`, `no-store`

It never shows the outcome.

### 4.5 Data layer

* **PostgreSQL** is the system of record. Every tenant-owned table carries `tenant_id`
  (and `project_id` where applicable), is protected by RLS, and is referenced only through
  composite foreign keys that include those columns.
* **Redis** holds ephemeral data only: rate-limit counters now; challenge nonces, step
  state and caches later. Nothing in Redis is needed to reconstruct a decision. Redis is
  **non-critical** while rate limiting is its only use. It becomes critical, and its
  consumers fail closed, once it holds security state such as challenge nonces.
* Redis 8 is tri-licensed RSALv2/SSPLv1/AGPLv3. Truvia uses only basic commands (`INCR`,
  `PEXPIRE`, `PTTL` via Lua), so Valkey (BSD-3) is a drop-in alternative for deployments
  that need it.

---

## 5. Domain model

### 5.1 Glossary

The domain vocabulary (tenant, project, environment, API key, client token, policy,
verification session, check, engine, evidence, signal, decision, outcome, risk,
assurance and the rest) has one home: [GLOSSARY.md](../GLOSSARY.md). Use its terms, and
avoid the synonyms it lists, in code, docs and API fields. This section only adds the
assurance table, because engine contracts depend on it.

**Assurance levels.** Engines report against these definitions, and each engine kind has a
ceiling, defined in `truvia-domain` (`EngineKind::max_assurance()`):

| Level | Meaning | Engine kinds whose ceiling it is |
|---|---|---|
| `none` | No claim about the person. | `bot_device`, `media` |
| `low` | An interactive human was present. | `challenge` |
| `substantial` | Strong evidence about one aspect of the person: a single live person (liveness, voice) or a genuine identity document. | `face_liveness`, `voice`, `document` |
| `high` | A live person bound to a genuine identity document. Reserved for future multi-check combination rules (a new evaluator version). | — |

An assessment reporting more than its kind's ceiling is a contract violation and becomes
`engine_error`.

### 5.2 Identifiers

UUIDv7 (time-ordered) generated by the application, stored as `uuid`, rendered publicly
as `{prefix}_{32 lowercase hex chars}`, for example `ses_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c`.
The hex is the UUID without dashes, so an operator can paste it straight into SQL. Parsing
rejects the wrong prefix: a policy id is never accepted where a session id is expected.

| Entity | Prefix | Entity | Prefix |
|---|---|---|---|
| Tenant | `ten_` | Check | `chk_` |
| Project | `prj_` | Decision | `dec_` |
| API key | `key_` | Outbox event | `evt_` |
| Policy | `pol_` | Audit event | `aud_` |
| Session | `ses_` | Evidence | `evd_` |
| Request | `req_` | | |

Request ids are **always generated by Truvia** (`req_{uuidv7}`) and stored as `uuid` in
audit events. They appear in spans, the `X-Request-Id` response header, problem bodies and
calls to the inference service. A caller-supplied `X-Request-Id` matching
`^[A-Za-z0-9._:-]{1,128}$` is only logged as the span field `client_request_id`; it is
never stored or forwarded.

### 5.3 Tenancy

* `Tenant { id, name, status: active|suspended, created_at }`. A suspended tenant's
  credentials stop authenticating.
* `Project { id, tenant_id, name, environment: live|test, created_at }`. The environment
  is stored **only** on the project.
* An API key acts on exactly one project. Tenant-wide access across projects is reserved
  for dashboard users (a future principal type with an explicit mechanism).

### 5.4 Credentials

| | API key | Client token |
|---|---|---|
| Format | `tvsk_{live\|test}_{43 base62 chars}` (256-bit random) | `tvcs_{43 base62 chars}` (256-bit random) |
| Holder | Business backend | Hosted page (and future embedded SDK) |
| Scope | One project | One session, only `/v1/client/*` |
| Lifetime | Until revoked or `expires_at` | Reusable bearer until the session's `expires_at`, whatever the status, and never extended. After a session is terminal it is read-only: `GET` works, `start` returns 409. |
| Stored as | `HMAC-SHA256(k_api, key)` + display prefix (`tvsk_test_Ab3d…`) | `HMAC-SHA256(k_client, token)` on the session row |

* `k_api` and `k_client` are derived from the root secret `TRUVIA_SECRET_PEPPER`, using
  purpose labels: `k_purpose = HMAC-SHA256(pepper, "truvia/v1/" ‖ purpose)`. Domain
  separation means one derived key cannot forge the other credential type.
* Lookup is by hash (unique index). A database leak alone does not allow verifying guessed
  keys offline without the pepper. The plaintext is shown exactly once.
* `auth_resolve_api_key` / `auth_resolve_client_token` return a row **only for a usable
  credential**:
  * the key or token is not revoked and not past `expires_at`;
  * the tenant is `active`;
  * for API keys, the project environment is returned. Authentication fails unless it
    matches the key's `tvsk_live_`/`tvsk_test_` prefix.
* Authentication failures are indistinguishable (`401 unauthenticated`) whether the
  credential is malformed, unknown, revoked, expired, mismatched, or the tenant is
  suspended. Credentials are format-checked (`^tvsk_(live|test)_[0-9A-Za-z]{43}$`,
  `^tvcs_[0-9A-Za-z]{43}$`) before any lookup.
* `api_keys.last_used_at` is updated at most once a minute per key, outside the auth
  function.
* Whoever holds `client.url` controls the session until it is submitted, so treat it like
  a password (§9).
* API keys are revoked with `truvia admin revoke-key`; an optional `expires_at` is set at
  issue time (`--expires-at`).
* Rotating the pepper invalidates every credential at once, including the client tokens
  of sessions in progress. It is a manual runbook, not automated:
  1. deploy the new `TRUVIA_SECRET_PEPPER`;
  2. run `truvia admin create-key` for every project and hand each business its new key
     (the old keys already fail);
  3. run `truvia admin revoke-key` for every old key, so they stay dead if the old pepper
     ever comes back.

### 5.5 Policies

A policy is versioned, and each version is immutable. Publishing a change creates version
`n+1` and makes it current. Sessions and decisions reference `(policy_id, version)`
through a composite foreign key. The immutable `policy_versions` row *is* the snapshot,
so nothing is copied.

```jsonc
{
  "checks": [                                    // 1..=8 entries
    { "key": "liveness", "engine": "face_liveness", "required": true,  "options": {} },
    { "key": "device",   "engine": "bot_device",    "required": false, "options": {} }
  ],
  "decision": {
    "review_threshold": 0.5,                     // 0 < review ≤ 1
    "reject_threshold": null,                    // null (default) = risk never auto-rejects;
                                                 // else review ≤ reject ≤ 1
    "on_check_failed": "reject",                 // reject | review
    "on_check_inconclusive": "review",           // review | reject | unable_to_verify
    "on_engine_unavailable": "unable_to_verify", // unable_to_verify | review
    "min_assurance": "low"                       // none | low | substantial | high
  },
  "session": {
    "ttl_seconds": 1800,                         // 300..=86400
    "data_retention_days": 30                    // 1..=365 days after expires_at, then purged
  }
}
```

Check entry fields:

* `engine` (required).
* `key`: optional, `^[a-z][a-z0-9_]{0,39}$`, default = the engine kind, unique per policy.
* `required`: default `true`.
* `options`: default `{}`.

Validation:

* At least one check, and **at least one required check**.
* Unique keys. Engine kinds are also unique for now; lifting that later is additive,
  because checks are identified by `key`.
* Thresholds within their ranges.
* `min_assurance` must not exceed the highest ceiling among the **required** checks' kinds.
  For example, a `bot_device`-only policy must set `min_assurance: "none"`.
* Unknown fields are rejected.

**Check options are typed per engine kind.** `CheckOptions` is an enum keyed by
`EngineKind` in `truvia-domain`, with every variant using `#[serde(deny_unknown_fields)]`.
In v0.1 every kind's options schema is empty, so only `{}` is accepted. Errors are
reported at `spec.checks[i].options.<name>`. Options are provider-neutral. Provider
settings and credentials belong to the provider binding (deployment configuration now, an
encrypted per-project binding later), never to a policy.

**Defaults are materialized at publish time.** `policy_versions.spec` stores the fully
expanded spec; the evaluator never applies defaults. Compatibility rule: a new spec field,
including any new option, must default to the behavior that existed before it was
introduced. An evaluator change must not alter the outcome for a spec that does not use a
new field.

**Required vs advisory:**

* **Required** checks must complete with `pass` for the session to be `verified`. Failures
  map through `on_check_failed`, `on_check_inconclusive` and `on_engine_unavailable`. Only
  required checks can cause `rejected`, and only required checks contribute assurance.
* **Advisory** checks (`required: false`) run if available. They can raise the outcome to
  `review_required` and to nothing else, and they never improve an outcome.
  * Raise to `review_required`: a `fail`, a risk score ≥ `review_threshold`, or
    `errored(invalid_evidence)` (client-supplied evidence missing or malformed).
  * No effect: an `inconclusive` outcome on its own, `engine_unavailable`, `timeout`, and
    `engine_error`.

### 5.6 Verification session lifecycle

```mermaid
stateDiagram-v2
    [*] --> created : POST /v1/verification-sessions
    created --> in_progress : client start
    created --> canceled : API cancel / redact
    created --> expired : now ≥ expires_at
    in_progress --> processing : client complete
    in_progress --> canceled : API cancel / redact
    in_progress --> expired : now ≥ expires_at
    processing --> completed : decision recorded
    processing --> completed : processing_deadline passed (recovery)
    completed --> [*]
    canceled --> [*]
    expired --> [*]
```

| From \ Event | start | complete | record decision | deadline passed | cancel | expire | supersede decision (future) |
|---|---|---|---|---|---|---|---|
| `created` | → `in_progress` | ✗ | ✗ | — | → `canceled` | → `expired` | ✗ |
| `in_progress` | no-op | → `processing` | ✗ | — | → `canceled` | → `expired` | ✗ |
| `processing` | ✗ | no-op | → `completed` | → `completed` | ✗ | ✗ | ✗ |
| `completed` | ✗ | no-op | ✗ | — | ✗ | ✗ | only if current outcome is `review_required` |
| `canceled` | ✗ | ✗ | ✗ | — | no-op | ✗ | ✗ |
| `expired` | ✗ | ✗ | ✗ | — | ✗ | ✗ | ✗ |

* Terminal states: `completed`, `canceled`, `expired`. ✗ = `409 invalid_state`.
  *no-op* = idempotent success that returns the current state.
* The state machine lives in `truvia-domain`: pure and exhaustively tested.
* The store applies every transition with a conditional
  `UPDATE … WHERE status = ANY($allowed_from) … RETURNING`, so concurrent requests cannot
  both win. The **database clock** decides time-based guards:
  * `expire` uses `expires_at <= now()`;
  * `start`, `complete` and `cancel` add `expires_at > now()`.

**Expiry** is lazy. Any read or write of a `created`/`in_progress` session with
`now ≥ expires_at` first persists `expired`:

* `expired_at` is set to `expires_at`, the logical instant, whoever triggers it.
* The outbox and audit records are written in the same transaction.
* The expiry commits in **its own transaction**, even when the write that triggered it
  then returns 409.
* List endpoints first expire stale rows of the key's project with one set-based
  `UPDATE … RETURNING`, then insert their outbox and audit rows.
* Checks are not modified on cancel or expire; a check status is meaningful only while its
  session is non-terminal.
* Until the cross-tenant expiry sweeper ships, `verification_session.expired` is emitted
  when expiry is first observed, not at `expires_at`. Webhook delivery must ship together
  with that sweeper.

**Complete** uses two transactions, and no transaction or pooled connection is held while
engines run:

1. Resolve the engine for each check.
2. **T1:** `in_progress → processing`, set `submitted_at = now()` and
   `processing_deadline = now() + TRUVIA_PROCESSING_TIMEOUT_MS`, mark dispatched checks
   `running`, and write audit `session.submitted`.
3. Run the orchestrator in a **detached `tokio::spawn` task**. The handler awaits it, but
   request cancellation (timeout, client disconnect) cannot abort it.
4. **T2** holds:
   * the check results;
   * the decision `INSERT`;
   * `UPDATE … SET status = 'completed', current_decision_id = …, completed_at = now() WHERE id = $1 AND status = 'processing'`;
   * the outbox row;
   * audit `session.completed`.

   T2 rolls back entirely if that `UPDATE` matches 0 rows. A unique index on the initial
   decision per session prevents double finalization.

**Recovery.** Any read or write of a `processing` session past `processing_deadline` first
finalizes it:

* `running` checks become `errored(timeout)`, except a check dispatched with no bound
  engine (no provider), which becomes `errored(engine_unavailable)`;
* `pending` checks stay pending, which reads as `check_missing`;
* the policy is evaluated normally (normally `unable_to_verify`) and the system decision is
  recorded.

`TRUVIA_PROCESSING_TIMEOUT_MS` must exceed `TRUVIA_ENGINE_TIMEOUT_MS`, and the HTTP
request timeout must exceed `TRUVIA_PROCESSING_TIMEOUT_MS`. Config validation enforces
both. The `processing` state lets this move to a background job queue without a model
change.

`completed` ⇔ the session has a current decision. This is enforced by a `CHECK`
constraint.

### 5.7 Checks, evidence, signals and results

A session has one **check** per policy check, created with the session
(`status = pending`). Persisted check status: `pending`, `running`, `completed`, `errored`.
Results are **write-once**: an RLS update policy only allows updating checks that are
`pending` or `running`. Retries will add immutable per-attempt rows (§17).

```text
CheckResult {
  outcome:      pass | fail | inconclusive
  risk_score:   Option<RiskScore>     // [0,1], finite
  confidence:   Option<Confidence>    // [0,1], finite; recorded, not evaluated by evaluator v1
  assurance:    AssuranceLevel        // ≤ the engine kind's ceiling
  signals:      Vec<Signal>           // ≤ 50, catalogued codes only
  provider:     ProviderRef { id, version }   // the implementation that actually ran
  completed_at: timestamp
}
Signal         { code: SignalCode, severity: info|low|medium|high, confidence: Option<Confidence> }
CheckErrorKind = engine_unavailable | timeout | invalid_evidence | engine_error
```

* Engines must return `inconclusive` rather than a low-confidence `pass` or `fail`.
* **Signal codes come from a closed catalog** in `truvia-domain` (`signal::CATALOG`),
  published as [`docs/api/signals.md`](api/signals.md).
  * A code names a condition and never embeds a value: no IPs, ASNs, locations, device or
    file hashes, versions or counters.
  * An uncatalogued code is a contract violation and becomes `engine_error`.
  * Adding a code is an additive release.
* `ProviderRef.id` matches `^[a-z0-9][a-z0-9._:-]{0,63}$`, e.g. `inference:face-liveness`,
  and `version` is ≤ 64 chars. An errored check records the bound provider id when there
  was one.
* Results contain **normalized assessments only**: never images, audio, video,
  templates/embeddings, or document fields.

**Evidence** is referenced, never embedded:
`EvidenceRef { kind, role, uri, content_type, sha256, size_bytes }`.

* `kind` is the payload format: `image`, `video`, `audio`, `document` (a multi-page file
  such as PDF), `device_telemetry`, `challenge_response`.
* `role` is the purpose, from a per-kind vocabulary in `truvia-domain`, for example
  `selfie`, `selfie.frame`, `document.front`, `document.back`, `voice.sample`,
  `media.subject`, `device.telemetry`. Order within a role is significant (frames, pages).
* `uri` is `evidence://evd_<32 hex>`: one blob per id, no sub-paths, no tenant or session
  ids.
* `sha256` and `size_bytes` describe the bytes exactly as received. The pipeline never
  transcodes or strips metadata in place; derived artifacts are new evidence.
* Evidence is bound to one check of the session (upload is deferred). The orchestrator
  sends a check only its bound evidence. A check whose engine `requires_evidence` and has
  none bound is **not dispatched**: it stays `pending` and reads as `check_missing`.

### 5.8 Decisions and policy evaluation

`truvia_domain::decision::evaluate(policy: &PolicySpec, evaluations: &[CheckEvaluation]) -> DecisionDraft`
is a **pure, deterministic** function. `CheckEvaluation { check_id, key, engine, state }`,
where `state` is `Pending | Running | Completed(CheckResult) | Errored(CheckErrorKind)`.

**Evaluator version `"1"`:**

1. Iterate **`policy.checks`** of the pinned version. This is the only source of `key`,
   `required` and thresholds. Look up each check's evaluation by `key`. A policy check with
   no evaluation counts as `Pending`. Evaluations whose key is not in the policy are
   ignored.
2. For each **required** check:

   | State | Candidate outcome | Reason code |
   |---|---|---|
   | `Pending` / `Running` | `unable_to_verify` | `check_missing` |
   | `Errored(engine_unavailable)` | from `on_engine_unavailable` | `engine_unavailable` |
   | `Errored(timeout \| invalid_evidence \| engine_error)` | `unable_to_verify` | `check_errored` |
   | `Completed(fail)` | from `on_check_failed` | `check_failed` |
   | `Completed(inconclusive)` | from `on_check_inconclusive` | `check_inconclusive` |

   **Risk**, applied whatever the outcome: if `reject_threshold` is set and
   `score ≥ reject_threshold`, the candidate is `rejected` (`risk_above_reject_threshold`).
   Otherwise, if `score ≥ review_threshold`, it is `review_required`
   (`risk_above_review_threshold`). A non-null `reject_threshold` therefore overrides
   `on_check_failed: review`.
3. For each **advisory** check:

   | State | Candidate outcome | Reason code |
   |---|---|---|
   | `Completed(fail)` | `review_required` | `advisory_check_failed` |
   | `Errored(invalid_evidence)` | `review_required` | `advisory_check_errored` |
   | any completed check with `score ≥ review_threshold` | `review_required` | `risk_above_review_threshold` |

   Every other advisory state has no effect.
4. **Assurance** = the maximum `assurance` over **required** checks that completed with
   `pass` (`none` if there are none). If every required check completed with `pass` and
   assurance < `min_assurance`, the candidate is `review_required`
   (`assurance_below_minimum`), regardless of other candidates. It is not
   `unable_to_verify`: otherwise turning one of those passes into an `inconclusive` or a
   `fail` mapped to `review` would give a less severe outcome, breaking the monotonicity
   invariant below.
5. **Outcome** = the most severe candidate: `rejected` > `unable_to_verify` >
   `review_required` > `verified`. No candidates means `verified`
   (`required_checks_passed`).
6. **Reported values:**
   * `risk` is the maximum `risk_score` over completed checks, with its level, or `null`.
   * `assurance` is the computed assurance if the outcome is `verified`, else `none`. It
     can also be `none` on a verified decision when `min_assurance` is `none`.
7. **Reasons** are the union over all candidates, each `{ code, check_id, key, engine }`
   (the check fields are null for `assurance_below_minimum` and `required_checks_passed`).
   They are deduplicated and sorted by (severity of the implied outcome, descending; code;
   key), so `reasons[0]` explains the outcome.

Risk levels are fixed platform bands tied to the evaluator version:
`low` < 0.30 ≤ `medium` < 0.60 ≤ `high` < 0.85 ≤ `critical`.

Invariants (property-tested, including generators that randomly drop evaluations):

* `verified` ⇒ every required check of the policy completed with `pass`, and every
  required and advisory check's score (if any) is below `review_threshold`. It also implies
  that no advisory check failed or had invalid evidence, and that assurance ≥
  `min_assurance`.
* `rejected` ⇒ a required check caused it.
* An advisory check only ever adds `review_required`.
* Making evidence worse never yields a less severe outcome. Worse evidence means raising
  any risk score, or turning a pass into an inconclusive or a fail, or turning an advisory
  outcome into a fail or `invalid_evidence`.
* The same inputs give the same decision, including reason order.

A persisted **decision** has:

* `id`, `session_id`, `policy_id`, `policy_version`, `evaluator_version`;
* `evaluated_checks`: a snapshot of the inputs;
* `decided_by`: an open enum (`system`; `reviewer` later);
* `supersedes_decision_id`;
* `decided_at`.

Decisions are append-only. Only a `review_required` decision can be superseded, and only by
a reviewer decision (future human review). `verified`, `rejected` and `unable_to_verify`
are final. A superseded session stays `completed`, and its `decision` is always the current
one.

**Human review is not an engine kind.** It is a decision-level step performed by a reviewer
principal: a dashboard user or, later, an external review provider.

### 5.9 Audit log and outbox events

**Audit events** (append-only):
`{ id, tenant_id, project_id, actor_type, actor_id, action, target_type, target_id, request_id, metadata, occurred_at }`.

* `project_id` is set exactly for project-level targets (`api_key`, `policy`, `session`)
  and null for tenant-level ones (`tenant`, `project`, `retention.purged`).

* `actor_type` is `api_key`, `client`, `system` or `admin`.
* `actor_id` is a Truvia id: `key_…` for an API key, the session id for the client, or null
  for system and admin. It is never an IP, user agent, email or name.
* `metadata` is a **typed per-action struct** (`deny_unknown_fields`) holding only Truvia
  ids, enum values and counts:

| Action | Metadata |
|---|---|
| `tenant.created`, `project.created` | `{}` |
| `api_key.created` | `{ api_key_id }` |
| `api_key.revoked` | `{ api_key_id }` |
| `policy.created` | `{ policy_id }` |
| `policy.version_created` | `{ policy_id, version }` |
| `session.created` | `{ policy_id, policy_version }` |
| `session.started`, `session.submitted`, `session.redaction_requested` | `{}` |
| `session.completed` | `{ decision_id, outcome }` |
| `session.canceled`, `session.expired` | `{ from_status }` |
| `retention.purged` | `{ sessions }` |

Audit events never hold `external_ref`, `return_url`, session metadata, bodies, IPs, user
agents, error text, signals or reasons. Session-scoped events are deleted with the session
([§10](#10-privacy-retention-and-deletion)).

**Outbox events** are written in the same transaction as the state change they describe
(transactional outbox), for future webhook delivery. Types:

* `verification_session.completed`
* `verification_session.canceled`
* `verification_session.expired`
* `verification_session.decision_updated` (reserved for human review)

Rows carry `tenant_id`, `project_id`, `session_id`. Payloads are **thin**: `session_id`,
`project_id`, `status`. Receivers fetch the session for the decision.

**Webhook signatures** are implemented and tested in `truvia-domain::webhook`; delivery is
deferred.

* Header: `Truvia-Signature: t=<unix>,v1=<hex>[,v1=<hex>…]`. Each `v1` is
  `HMAC-SHA256(secret, "{t}.{raw_body}")`, one per active secret during rotation.
* Verifiers accept if any `v1` matches, compared in constant time over the raw body bytes.
* Receivers reject when `|now − t| > 300 s` (in either direction) and deduplicate on the
  event `id`.
* Endpoint secrets must be stored encrypted and recoverable (deferred with endpoint
  management).

---

## 6. Data model (PostgreSQL)

| Table | Key columns and constraints |
|---|---|
| `tenants` | `id`, `name`, `status`, `created_at`, `updated_at`. RLS on `id`. |
| `projects` | `tenant_id → tenants`, `name`, `environment`, `created_at`. `UNIQUE (tenant_id, id)`. RLS tenant-level. |
| `api_keys` | `(tenant_id, project_id) → projects`, `name`, `key_hash bytea UNIQUE`, `display_prefix`, `last_used_at`, `expires_at`, `revoked_at`. |
| `policies` | `(tenant_id, project_id) → projects`, `name`, `current_version`, timestamps. `UNIQUE (tenant_id, project_id, id)`. |
| `policy_versions` | `tenant_id`, `project_id`, `policy_id`, `version`, `spec jsonb` (fully expanded). PK `(policy_id, version)`; `UNIQUE (tenant_id, project_id, policy_id, version)`; `(tenant_id, project_id, policy_id) → policies`. Immutable. |
| `verification_sessions` | `(tenant_id, project_id) → projects`; `(tenant_id, project_id, policy_id, policy_version) → policy_versions`; `status`, `external_ref`, `return_url`, `metadata jsonb`, `client_token_hash bytea UNIQUE`, `current_decision_id`, `created_at`, `expires_at`, `started_at`, `submitted_at`, `processing_deadline`, `completed_at`, `canceled_at`, `expired_at`, `purge_after`. `UNIQUE (tenant_id, project_id, id)`; `CHECK ((status = 'completed') = (current_decision_id IS NOT NULL))`; `(tenant_id, project_id, id, current_decision_id) → decisions (tenant_id, project_id, session_id, id)` `DEFERRABLE INITIALLY IMMEDIATE`. Indexes: `(tenant_id, project_id, id DESC)`, `(tenant_id, project_id, external_ref)`, `(purge_after)`. |
| `session_checks` | `id`, `(tenant_id, project_id, session_id) → verification_sessions`, `key`, `engine`, `position`, `status`, `result jsonb`, `error_code`, `provider_id`, timestamps. `UNIQUE (session_id, key)`. |
| `decisions` | `(tenant_id, project_id, session_id) → verification_sessions`; `(tenant_id, project_id, policy_id, policy_version) → policy_versions`; outcome, risk score/level, assurance, `reasons jsonb`, `evaluated_checks jsonb`, `evaluator_version`, `decided_by`, `supersedes_decision_id`, `decided_at`. `UNIQUE (tenant_id, project_id, session_id, id)`; `UNIQUE (supersedes_decision_id)`; `(tenant_id, project_id, session_id, supersedes_decision_id) → decisions (…)` `DEFERRABLE INITIALLY IMMEDIATE`; `UNIQUE INDEX (session_id) WHERE supersedes_decision_id IS NULL`. |
| `audit_events` | `tenant_id → tenants`, `project_id uuid NULL` with `(tenant_id, project_id) → projects`, columns per §5.9, `request_id uuid`. `CHECK` that `project_id` is set exactly for `api_key`, `policy` and `session` targets. Index `(tenant_id, project_id, target_type, target_id)`. |
| `outbox_events` | `(tenant_id, project_id) → projects`, `(tenant_id, project_id, session_id) → verification_sessions`, `event_type`, `payload jsonb`, `occurred_at`, `published_at`, `attempts`. Index `(session_id)`, partial index on unpublished. |

Conventions:

* `timestamptz` everywhere.
* `CHECK` constraints mirror domain rules: enum values, id and credential formats, JSONB
  shapes, a check's status agreeing with its result and error columns, risk score and
  level set together, and `actor_id` present exactly for `api_key` and `client` actors.
  When a domain enum gains a value, a forward migration widens its `CHECK` before any
  code writes the new value.
* JSONB columns hold serde-serialized domain types whose evolution is additive only
  (`#[serde(default)]` for new fields).
* **Every foreign key between tenant-owned tables includes `tenant_id` (and `project_id`
  when both sides have it). Every `UNIQUE` constraint on a tenant-owned table includes
  `tenant_id`**, except those over random ids or secret hashes (`id`, `key_hash`,
  `client_token_hash`). The reason is that FK and UNIQUE checks bypass RLS.
* Publishing a policy version takes a row lock:
  `UPDATE policies SET current_version = current_version + 1 … RETURNING current_version`,
  then `INSERT` the version in the same transaction. Concurrent publishers serialize.
* No `ON DELETE CASCADE`. Rows leave only through the retention and erasure functions
  (§10), which run with deferred constraints.
* Any view must be `WITH (security_invoker = true)`.
* PostgreSQL 16 has no built-in `uuidv7()`. The only id generated in SQL (the audit
  entry written by the purge function) comes from the helper `public.truvia_uuid_v7()`,
  whose `EXECUTE` is revoked from `PUBLIC`. Every other id is generated in Rust.

### 6.1 Roles and row-level security

| Role | Used by | Rights |
|---|---|---|
| owner (migration) role | `truvia migrate` only | Owns schema objects. Not subject to RLS (owner, RLS not forced). |
| `truvia_app` | Runtime and `admin` subcommands (`TRUVIA_DATABASE_URL`) | `NOSUPERUSER NOBYPASSRLS`, DML per the grant table below, subject to RLS. Never `DELETE`. |

**The first migration (verbatim intent):**

```sql
DO $$ BEGIN
  CREATE ROLE truvia_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;   -- concurrent test DBs
END $$;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'truvia_app' AND (rolsuper OR rolbypassrls))
  THEN RAISE EXCEPTION 'truvia_app must be NOSUPERUSER NOBYPASSRLS'; END IF;
END $$;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
DO $$ BEGIN EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()); END $$;

CREATE FUNCTION app_current_tenant()  RETURNS uuid LANGUAGE sql STABLE    -- never IMMUTABLE:
  AS $$ SELECT NULLIF(current_setting('app.tenant_id',  true), '')::uuid $$; -- plans would cache it
CREATE FUNCTION app_current_project() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.project_id', true), '')::uuid $$;
GRANT EXECUTE ON FUNCTION app_current_tenant(), app_current_project() TO truvia_app;
```

* Migrations create `truvia_app` `NOLOGIN` only if it is missing. Locally,
  `infra/postgres/init` creates it with `LOGIN PASSWORD` on first boot; migrations never
  alter an existing role.
* **Policies:**
  * `tenants`: `USING (id = app_current_tenant()) WITH CHECK (same)`.
  * `projects`: `tenant_id = app_current_tenant()`.
  * `audit_events`: `tenant_id = app_current_tenant() AND project_id IS NOT DISTINCT FROM
    app_current_project()`. A project scope sees only its own project's events, so a test
    key never reads its live project's history; a tenant scope sees only tenant-level
    events.
  * Project-owned tables (`api_keys`, `policies`, `policy_versions`,
    `verification_sessions`, `session_checks`, `decisions`, `outbox_events`):
    `USING (tenant_id = app_current_tenant() AND project_id = app_current_project())`, with
    the same `WITH CHECK`.
  * `session_checks` also gets a restrictive
    `FOR UPDATE USING (status IN ('pending','running')) WITH CHECK (true)`. The explicit
    `WITH CHECK` matters: without it PostgreSQL reuses `USING` for the new row, which
    would forbid ever moving a check to `completed` or `errored`.
* **Grants to `truvia_app`:**

  | Table | Grants |
  |---|---|
  | `tenants`, `projects` | `SELECT, INSERT` (bootstrap) |
  | `api_keys` | `SELECT, INSERT, UPDATE (last_used_at, revoked_at)` |
  | `policies` | `SELECT, INSERT, UPDATE (name, current_version, updated_at)` |
  | `policy_versions`, `decisions`, `audit_events` | `SELECT, INSERT` |
  | `verification_sessions` | `SELECT, INSERT, UPDATE (status, started_at, submitted_at, processing_deadline, completed_at, canceled_at, expired_at, current_decision_id, purge_after, updated_at)` |
  | `session_checks` | `SELECT, INSERT, UPDATE (status, result, error_code, provider_id, started_at, completed_at, updated_at)` |
  | `outbox_events` | `INSERT` (the future delivery worker gets its own role) |

  `tenant_id`, `project_id`, `client_token_hash` and the policy references can never be
  rewritten.
* **Tenant transactions.** Every tenant-scoped unit of work runs in a `TenantTx` that
  begins with `SET LOCAL ROLE truvia_app`, `set_config('app.tenant_id', $1, true)` and
  `set_config('app.project_id', $2, true)`. A tenant-level scope sets the project to the
  empty string, so its transactions never see project rows. `SET LOCAL ROLE` makes RLS
  apply even when the pool connects as a superuser (tests, local tools).
  Transaction-local settings cannot leak across pooled connections. Repositories accept
  only `&mut TenantTx<'_>`.
* **Pre-authentication lookups** go through `SECURITY DEFINER` functions declared
  `LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp`, with every table
  schema-qualified. They return only usable credentials (§5.4).
  * `auth_resolve_api_key(bytea)` returns
    `(api_key_id, tenant_id, project_id, environment)`.
  * `auth_resolve_client_token(bytea)` returns `(session_id, tenant_id, project_id)`.
  * `purge_expired_sessions(int)`: see §10.
  * `EXECUTE` is granted to `truvia_app` only.
* **Startup RLS self-check** (`truvia serve`, every environment): in a rolled-back
  transaction, `SET LOCAL ROLE truvia_app` and list relations in `public` (tables,
  partitioned tables, materialized views and foreign tables, except `_sqlx_migrations`)
  where `NOT row_security_active(oid)`. Refuse to start if any exists.
  This catches a missing `ENABLE ROW LEVEL SECURITY`, a bypassing role, or `truvia_app`
  owning tables. In `production`, also refuse when `session_user` has `rolsuper` or
  `rolbypassrls`.
* RLS defends against **missing filters**, not SQL injection: `truvia_app` can call
  `set_config` itself. All SQL uses bind parameters. SQLx 0.9 only accepts `&'static str`
  queries, and dynamic SQL is not used. Repositories **also** filter by `tenant_id` and
  `project_id` explicitly.

---

## 7. Verification engine contract

Defined in `truvia-engines` (trait, resolver, orchestrator) over data types from
`truvia-domain`:

```rust
#[async_trait]
pub trait VerificationEngine: Send + Sync {
    fn descriptor(&self) -> &EngineDescriptor;
    async fn availability(&self) -> Availability { Availability::Available }   // default
    async fn evaluate(&self, request: EngineRequest) -> Result<EngineAssessment, EngineError>;
}
// EngineDescriptor { kind, provider_id: "inference:face-liveness", requires_evidence: bool,
//                    accepted_evidence: Vec<EvidenceKind> }
// EngineRequest    { check_id, evidence: Vec<EvidenceRef> (0..=16, bound to this check),
//                    options: CheckOptions (validated, defaults filled), request_id }
//                    built only through EngineRequest::new, which enforces the 16 limit
// EngineAssessment { outcome, risk_score: Option<f64>, confidence: Option<f64>, assurance,
//                    signals: Vec<EngineSignal> (raw codes), implementation }  // per call
//                    raw values: the orchestrator validates them into a CheckResult
// EngineError      = Unavailable | InvalidEvidence | Timeout | Internal(&'static str)
//                    Timeout is the provider's own client-side timeout; the orchestrator
//                    imposes TRUVIA_ENGINE_TIMEOUT_MS separately
```

* **Resolver.** `core` resolves an engine per check through
  `EngineResolver::resolve(kind, &ResolveContext { environment, project_id })`. The v0.1
  resolver ignores `project_id`.
  * Bindings are keyed by `(environment, kind)` and parsed from `TRUVIA_ENGINES`: a
    comma-separated list of `kind[@live|@test]=provider:implementation`, for example
    `face_liveness=inference:face-liveness`. An entry without a suffix applies to both
    environments.
  * Default: empty. Duplicate `(environment, kind)` bindings are a startup error.
  * `ConfiguredResolver` checks each engine against its binding at startup: the
    descriptor's kind and `provider_id` must equal the binding's.
  * Engines stay tenant-blind. Future per-project credentials are resolved by `core` into
    the engine instance, never passed as tenant identity.
* **Orchestrator.** It receives `(planned check, resolved engine)` pairs and never consults
  a registry or the database.
  * Each check runs concurrently, under `TRUVIA_ENGINE_TIMEOUT_MS`.
  * A missing engine gives `errored(engine_unavailable)`.
  * Missing required evidence means the check is not dispatched.
  * It validates every assessment: finite scores in [0, 1], at most 50 catalogued
    signal codes, assurance ≤ the kind's ceiling, a well-formed `implementation` id. Any
    violation is `engine_error` (fail closed). This is the single place where engine
    output becomes a domain `CheckResult`.
  * A panicking engine is caught and recorded as `engine_error`; it never takes the
    session down with it.
  * It stamps `CheckResult.provider` from `assessment.implementation`, never from the
    descriptor, plus `completed_at`.
* **Inference provider** (`truvia-engine-inference`). `RemoteEngine` calls the inference
  service (`POST /v1/analyze`).
  * It sets `implementation = { id: "inference:" + detector.name, version: detector.version }`
    from each response.
  * It sends the check's engine kind as `engine_kind`. The service refuses a detector of
    another kind with `404 detector_not_found` (`engine_unavailable`), so a detector can
    never answer for a kind it does not implement.
  * It returns `engine_error` if the echoed `correlation_id`, `detector.name` or
    `detector.engine_kind` differs from the request.
  * It reports availability from `GET /v1/detectors`, fetched lazily with a 30 s cache and
    never required at startup. A detector counts only when it is listed as `available`
    with the engine's kind. A failed fetch is cached for the same 30 s, so an outage
    costs at most one request per interval, and concurrent callers share one fetch.
    The refresh runs in a spawned task that every waiter awaits, so a caller that times
    out or disconnects never cancels it. The client's connect and detectors timeouts
    (1.5 s) stay below the Core's 2 s availability deadline.
  * The client follows no redirects, uses no proxy, reads at most 1 MiB per response,
    and requires a token of at least 32 visible ASCII bytes. It logs nothing; its errors
    carry static categories, never URLs, bodies or the token.
  * Error classification checks `is_timeout()` before `is_connect()`: reqwest reports a
    connect timeout as both.
* **Readiness.** `truvia-engines` also defines `ProviderProbe` (`name()`, `probe()`), so
  `core` can report a provider's health without depending on any provider crate. The
  inference client implements it with an uncached `GET /v1/detectors` under a 1.5 s
  deadline, and `truvia-server` wires it in.
* Vendor integrations implement the same trait in their own crates.
* Engines receive no tenant identity, business metadata or structured personal data. The
  evidence itself is personal, often biometric, data, and every provider processes it as
  such. Engines must not retain evidence.
* **Test doubles** (`MockEngine`, `StaticResolver`, `StaticProbe`) live behind the `testing` cargo feature,
  enabled only by dev-dependencies. The workspace sets `resolver = "3"`, and the release
  binary is built with exactly
  `cargo build --release --locked -p truvia-server --bin truvia`, so the feature is not
  compiled in. CI asserts this.
* **Passive, continuous intelligence.** `bot_device` is a check, typically advisory. Its
  future evidence is a session-scoped telemetry record that the Core accumulates during
  `created`/`in_progress` (posted by the hosted page or SDK, plus end-user request context
  forwarded by the verify app under its own service credential). It is held only in
  ephemeral storage. Anyone holding a client token can script `/v1/client/*`, so the hosted
  page is not a trust boundary. Passive checks (`bot_device`) are omitted from the client
  view.

---

## 8. Rust ↔ Python contract

HTTP/JSON, versioned under `/v1`, specified in
[`contracts/inference/v1/`](../contracts/inference/v1/README.md) with **golden example
files** that both sides parse and round-trip in their test suites. A change to either side
that breaks a fixture fails `make test` and CI.

* **Auth:** `Authorization: Bearer $TRUVIA_INFERENCE_TOKEN`, at least 32 bytes on both
  sides. It is checked by pure-ASGI middleware with a constant-time comparison over bytes,
  so every `/v1` request without a valid token gets `401` before the body limit, routing
  or body parsing (an oversized body without a valid token gets `401`, not `413`).
  Health routes are unauthenticated.
* **Correlation:** the Core sends its `req_` id as `X-Request-Id`; the service echoes it.
* **Evidence** is passed **by reference** (`evidence://evd_…`), never inline. The service
  must not persist, cache or log evidence bytes or URIs beyond the request. Unhandled
  exceptions are logged with type names and frames only, never messages, notes or locals.
* **Engine kind:** `AnalyzeRequest` carries a required `engine_kind`, and the response's
  `detector` echoes it.
* **Tolerant reader:** unknown request fields are ignored, and known fields are validated
  strictly. The Core ignores unknown response fields but treats unknown enum values as a
  contract violation.
* **Deploy order:**
  * the Core sends a new request field or enum value only after every inference instance
    accepts it;
  * the service emits a new response field or enum value only after the Core accepts it;
  * fixtures for both sides change in the same commit.
* **Error mapping:**

  | Inference result | Core `CheckErrorKind` |
  |---|---|
  | `404 detector_not_found` (unknown detector, or one of another engine kind), `503 detector_unavailable`, `422 unsupported_options`, connection refused | `engine_unavailable` |
  | `422 unsupported_input` | `invalid_evidence` |
  | Client-side timeout | `timeout` |
  | Everything else, or a response that violates the contract | `engine_error` |

  "Everything else" includes `422 validation_failed`, `400`, other `5xx` responses, and an
  echoed `correlation_id`, `detector.name` or `detector.engine_kind` that differs from
  the request.
* **Readiness:** the Core's readiness check calls `GET /v1/detectors` with the token
  (1.5 s timeout). This exercises auth, routing, problem details and request-id echo over the
  real network on every probe.
* gRPC/protobuf was considered and rejected for now: HTTP/JSON adds no toolchain, is
  debuggable with curl, and media travels by reference anyway.

---

## 9. Security model

* **Transport.** TLS terminates at the edge in production; services listen on plain HTTP
  inside private networks. In production, `TRUVIA_VERIFY_BASE_URL` must be `https`
  (startup check).
* **Network segmentation (Compose).** Two networks: `edge` (dashboard, verify, core-api)
  and `internal` (core-api, migrate, postgres, redis, inference). Published ports bind to
  `127.0.0.1` only, with configurable host ports.
* **Secret distribution.** Each container gets only its own variables, through explicit
  `environment:` entries; no app container uses `env_file: .env`.

  | Container | Variables |
  |---|---|
  | core-api | DB URL (`truvia_app`), Redis URL, pepper, inference token |
  | migrate | migration (owner) URL |
  | inference | inference token |
  | dashboard, verify | `TRUVIA_API_URL` and public settings |

* **AuthN.** API keys (server), client tokens (hosted page), service token (Core →
  inference). Dashboard user authentication is deferred, and the principal model has a slot
  for it.
* **AuthZ.** Every authenticated request yields a `Principal` with `tenant_id` and
  `project_id`. Cross-tenant or cross-project access returns `404`, never `403`.
* **Hosted page.**
  * `client.url = {TRUVIA_VERIFY_BASE_URL}/s/{client_token}`.
  * The verify app's `/s/[token]` route checks the token format, validates it with the Core,
    stores it in a cookie, and `303`-redirects (hand-built, relative `Location`) to
    `/session/<bind>`, where `bind = hex(SHA-256(token))[0..16]`, so the token leaves the
    address bar. A Core `401` goes to `/invalid` without a cookie. Any other Core failure
    still stores the format-checked token (lifetime 86 400 s) and redirects; the page
    re-validates on every render and offers "Try again" until the Core answers.
  * The cookie is `__Secure-truvia_cs; Secure; HttpOnly; SameSite=Lax; Path=/session/<bind>`,
    with no `Domain`, `Expires = expires_at` and `Max-Age` = the whole seconds left (measured
    against the Core response's `Date` header, floored at 0), whenever the verify app's
    public origin is `https`. Plain `truvia_cs` without `Secure` is allowed only for
    `http://localhost`. `Secure` is derived from the scheme of `TRUVIA_VERIFY_BASE_URL`,
    never from `NODE_ENV`. (`__Host-` cannot carry a path, hence `__Secure-`.)
  * **Each tab is bound to its session by the URL.** The page and its actions use only the
    cookie whose token hashes to the route's bind; the browser sends a path-scoped cookie
    only to its own `/session/<bind>`. Opening another link, including a hostile site's
    top-level navigation to `/s/<its token>`, therefore only adds a cookie for another
    path and cannot change what an open tab shows or acts on. `/session` without a bind
    shows the invalid-link page.
  * Mutations use Server Actions (POST, built-in Origin check, `SameSite=Lax`). Each form
    carries the `bind` it was rendered for; the action acts only with the cookie whose
    token hashes to it. Otherwise it does nothing and asks the user to reopen the link from
    the site they were verifying with.
  * Headers on every response, errors included:
    * per-request nonce CSP with `frame-ancestors 'none'` (every HTML route renders
      dynamically);
    * `Referrer-Policy: no-referrer`;
    * `X-Robots-Tag: noindex`;
    * `Cache-Control: no-store`.

    The app loads no third-party resources.
  * `/s/*` paths are never logged raw. The verify app logs the route template `/s/[token]`,
    and deployment docs require edges to mask `/s/*` paths. URL-redeem-and-rotate was
    considered and not adopted: a re-opened link must keep working until expiry.
* **Return URLs.**
  * Absolute, ≤ 2048 chars, no userinfo or fragment.
  * `https` is required for `live` projects. For `test` projects, `http` is additionally
    allowed when the parsed host is exactly `localhost`, `127.0.0.1` or `[::1]`.
  * The verify app re-checks the scheme before rendering the link. Truvia never appends
    anything.
* **Abuse controls.**
  * Rate limiting runs **after** authentication and before any write, keyed
    `truvia:rl:v1:k:{api_key_id}:60s` (default 600/min) and
    `truvia:rl:v1:s:{session_id}:60s` (default 120/min), never by a credential or an IP.
  * The window is fixed and starts at its first hit (one Lua script: `INCR`, `PEXPIRE` on
    the first hit, `PTTL`). The `60s` in the key names the window length, not a
    clock-derived index.
  * `429` comes with `Retry-After`: the counter's remaining TTL, rounded up to whole
    seconds.
  * Redis calls have a 100 ms budget. On error or timeout the request proceeds. Each cause
    (no limiter configured, limiter error) is logged at most once a minute, with a
    cumulative `fail_open_total` count. Production refuses to start without Redis. Fail-open applies to rate limiting **only**; future security state in Redis
    fails closed.
  * Pre-authentication floods are an edge concern.
* **HTTP hardening.**
  * JSON body limit 64 KiB.
  * A request timeout above the processing timeout.
  * `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every response.
  * `Authorization` redacted from traces.
  * Every error, including 405, 408, 413 and panics, normalized to problem+json with no
    internals.
  * No CORS headers until the embedded SDK needs them.
* **Secrets.**
  * They come only from the environment or `*_FILE` paths (Docker/K8s secrets). Setting
    both `X` and `X_FILE` is a startup error. Exactly one trailing `\n` or `\r\n` is
    stripped from file contents, with the same rule in Rust and Python.
  * They are held in `secrecy` types (redacted `Debug`).
  * Startup validates the pepper (≥ 32 bytes decoded) and the inference token
    (≥ 32 bytes).
  * They are never logged.
  * `.env` is git-ignored and generated with random values by `scripts/setup-env.sh`,
    which never overwrites an existing file.

---

## 10. Privacy, retention and deletion

**Personal data.** `external_ref`, `metadata` and `return_url` come from the business and
are pseudonymous personal data.

* Truvia stores them only on the session row and purges them with it.
* It never copies them into logs, audit events, outbox payloads, Redis or engine requests.
* The `external_ref` pattern (`[A-Za-z0-9_.:-]{1,128}`, no `@`) keeps out email addresses.
  The API contract also forbids names, phone, government-id and card numbers.
* `return_url` must not carry personal data or secrets in its query string.

**Logging rule** (Core, inference, both Next.js apps):

* Logs may contain Truvia ids, route templates (never raw paths or query strings), method,
  status, error code, enum statuses and outcomes, and latency.
* Logs must never contain credentials, `external_ref`, `return_url` (log its origin only),
  metadata, check results, signals, reasons, client IPs, user agents, or request and
  response bodies.
* Deserializer messages (serde, Pydantic `input`) echo submitted values, so they are mapped
  to `{field, code}` before being logged or returned.
* Application log retention is ≤ 30 days.

**Evidence** (future object storage):

* No URI contains tenant, project, session or end-user identifiers.
* By default, evidence is deleted once every check using it is terminal. When human review
  is pending (future), it is kept until the review decision.
* In no case is evidence kept past the session's `purge_after`.

**No cross-tenant stores.** Truvia acts as a processor for each tenant. No cache, index,
dedup or replay store keyed by evidence content, device or network identifiers may span
tenants.

**Retention purge** (implemented):

* `purge_after = expires_at + data_retention_days`.
* `purge_expired_sessions(batch)` is a `SECURITY DEFINER` function (owner-owned, pinned
  `search_path`, `EXECUTE` granted to `truvia_app`). It selects due session ids with
  `FOR UPDATE SKIP LOCKED` and runs `SET CONSTRAINTS ALL DEFERRED`.
* It then hard-deletes each session aggregate in one transaction, in this order:
  outbox rows, session-scoped audit events, decisions, checks, the session.
* It writes one content-free `retention.purged {sessions: n}` audit event per affected
  tenant.
* `truvia serve` runs it every `TRUVIA_PURGE_INTERVAL_SECS` (default 3600; 0 disables).
  `truvia admin purge` runs it once.
* Sessions past `purge_after` are invisible to every read even before the purge physically
  runs.

**Deletion requests:**

* Per session: `POST /v1/verification-sessions/{id}/redact`. It cancels the session if it
  is active, sets `purge_after = now()`, and writes audit `session.redaction_requested`.
  The session is `404` from then on.
* Per data subject: list with `?external_ref=` and redact each session.
* Per customer at contract end: an offboarding purge (§17).

**Retention horizons:**

| Data | Horizon |
|---|---|
| Session aggregate (session, checks, decisions, session audit events, outbox) | `purge_after`, or an erasure request |
| Customer account data (tenants, projects, keys, policies, non-session audit events) | account lifetime |
| `retention.purged` accountability records | ids, counts and timestamps only |
| Operational logs | ≤ 30 days |
| Backups | ≤ 35 days; deletions take effect when the backups expire |
| Redis | TTL only |

---

## 11. Errors, logging and observability

**Errors** use RFC 9457 `application/problem+json`, with the same shape in Rust and Python:

```json
{
  "type": "urn:truvia:problem:validation_failed",
  "title": "Validation failed",
  "status": 422,
  "code": "validation_failed",
  "detail": "The request body contains invalid fields.",
  "request_id": "req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c",
  "errors": [{ "field": "return_url", "code": "invalid_url", "message": "must be an absolute https URL" }]
}
```

| HTTP | `code` | When |
|---|---|---|
| 400 | `invalid_request` | Malformed JSON, bad query/path parameter, malformed id |
| 401 | `unauthenticated` | Missing/invalid/revoked/expired credential (always generic) |
| 403 | `forbidden` | Reserved; no v1 endpoint returns it today |
| 404 | `not_found` | Unknown route or resource, including other tenants' and projects' resources |
| 405 | `method_not_allowed` | |
| 408 | `request_timeout` | Request exceeded the server timeout |
| 409 | `invalid_state` | Lifecycle transition not allowed |
| 413 | `payload_too_large` | Body over limit |
| 415 | `unsupported_media_type` | Non-JSON body |
| 422 | `validation_failed` | Semantic or shape validation; `errors[]` lists `{field, code, message}` and never echoes values |
| 429 | `rate_limited` | With `Retry-After` |
| 500 | `internal_error` | Unexpected; details only in logs, correlated by `request_id` |
| 503 | `service_unavailable` | Required dependency unavailable |

Inference-specific codes: `detector_not_found` (404), `detector_unavailable` (503),
`unsupported_input` (422), `unsupported_options` (422).

**Logging.** `tracing` (Rust) and structlog (Python) emit JSON in containers and pretty
output locally (`TRUVIA_LOG_FORMAT`; ANSI only on a TTY). Every request gets a span with
`request_id`, method, route template, status and latency, plus `tenant_id`/`project_id`/
`api_key_id` after auth, and `client_request_id` if one was supplied. Content rules are in
§10.

**Health.** Every service exposes:

* `GET /health/live` → `200 {"status":"ok","service":"…","version":"…"}` (process up). The
  Next.js apps expose this at `/api/health`, rendered per request.
* `GET /health/ready` → `200`/`503` with per-dependency checks. For the Core:
  * PostgreSQL is critical.
  * Redis is non-critical (reported `degraded`).
  * Inference is non-critical: the authenticated `GET /v1/detectors`; a `401` is reported
    as `unauthenticated`. Sessions still resolve to `unable_to_verify` without it.

---

## 12. API versioning and compatibility

* The major version is in the path: `/v1`. Health endpoints are unversioned.
* Within v1, only **additive** changes: new endpoints, new optional request fields, new
  response fields, **new enum values**. This explicitly covers reason codes, `decided_by`,
  signal codes, engine kinds and statuses.
* Clients must ignore unknown fields and treat unknown enum values conservatively: an
  unknown outcome or status is *not verified*.
* Breaking changes ship as `/v2` alongside `/v1` with a published deprecation window.
* Public DTOs are separate from domain and persistence types, so internal refactors never
  change the wire format by accident.
* The inference contract versions independently (`/v1` on that service) and is pinned by
  golden fixtures.

---

## 13. Configuration and secrets

All configuration is environment-driven and validated when a subcommand starts. Validation
fails fast with a clear message naming the variable and never echoes secret values. Secret
variables also accept a `*_FILE` variant (§9).

`.env` holds **host-native** values (`localhost`) for running services and tests outside
containers. `docker-compose.yml` overrides service-to-service values under `environment:`
and builds the DB URLs from the password variables. The full list lives in
[`.env.example`](../.env.example).

| Variable | Used by | Secret | Notes |
|---|---|---|---|
| `TRUVIA_ENV` | core | | `development` \| `test` \| `production`; default `production` (the strictest) |
| `TRUVIA_HTTP_ADDR` | core | | default `0.0.0.0:8080` |
| `TRUVIA_DATABASE_URL` | core | ✓ | runtime role `truvia_app` |
| `TRUVIA_DATABASE_MIGRATION_URL` | core (`migrate`) | ✓ | owner role |
| `TRUVIA_DATABASE_MAX_CONNECTIONS` | core | | default 10 |
| `TRUVIA_REDIS_URL` | core | ✓ | required in `production`; elsewhere optional (rate limiting then fails open, readiness `degraded`) |
| `TRUVIA_SECRET_PEPPER` | core | ✓ | base64, ≥ 32 bytes decoded |
| `TRUVIA_INFERENCE_URL` | core | | default `http://localhost:8000` |
| `TRUVIA_INFERENCE_TOKEN` | core, inference | ✓ | ≥ 32 bytes |
| `TRUVIA_VERIFY_BASE_URL` | core, verify | | public base URL of the hosted UI |
| `TRUVIA_ENGINES` | core | | engine bindings (§7); empty by default |
| `TRUVIA_ENGINE_TIMEOUT_MS` | core | | default 10000 |
| `TRUVIA_PROCESSING_TIMEOUT_MS` | core | | default 30000; > engine timeout |
| `TRUVIA_HTTP_REQUEST_TIMEOUT_MS` | core | | default 45000; > processing timeout |
| `TRUVIA_RATE_LIMIT_PER_MINUTE` / `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE` | core | | defaults 600 / 120 |
| `TRUVIA_PURGE_INTERVAL_SECS` | core | | default 3600; 0 disables |
| `TRUVIA_LOG_FORMAT`, `TRUVIA_LOG` | core | | `json` (default) \| `pretty`; tracing filter, default `info,sqlx::postgres::notice=warn`, parsed strictly. Logs go to stderr |
| `TRUVIA_INFERENCE_LOG_LEVEL`, `TRUVIA_INFERENCE_LOG_FORMAT` | inference | | |
| `TRUVIA_API_URL` | dashboard, verify | | internal Core API URL (server-side only). A base path is kept; credentials, a query or a fragment fail startup |
| `POSTGRES_PASSWORD`, `TRUVIA_APP_DB_PASSWORD`, `REDIS_PASSWORD` | compose, local tooling | ✓ | generated by `scripts/setup-env.sh` |
| `DATABASE_URL` | Rust integration tests | ✓ | superuser URL read by `#[sqlx::test]` (creates a DB per test) |

---

## 14. Testing strategy

| Layer | Tooling | Needs infra |
|---|---|---|
| Domain rules, evaluator, state machine, credentials, validation, signal catalog | Rust unit tests + `proptest` | no |
| Engines: orchestrator, resolver, bindings parser | Rust unit tests | no |
| Inference provider: client, mapping, golden fixtures | Rust unit tests + `wiremock` | no |
| Store: repositories, RLS isolation, FKs, grants, auth/purge functions, Redis rate limiter | `#[sqlx::test]` (fresh DB per test) + Redis | yes |
| Core services + HTTP (real DB, mock engines through the `testing` feature) | `#[sqlx::test]` + `tower::ServiceExt::oneshot` | yes |
| Inference service | pytest + Starlette `TestClient`, golden fixtures | no |
| Next.js apps | Vitest + Testing Library (Route Handlers called directly) | no |
| Whole stack | `scripts/smoke.sh` against Docker Compose | yes |

Mandatory isolation tests:

* tenant A vs tenant B, **and** a test project vs a live project in the same tenant;
* reads, updates and inserts that name another scope's ids;
* a row referencing another tenant's parent row is rejected by the composite FK;
* the same prepared statement executed six or more times on one connection as tenant A,
  then as tenant B, returns only B's rows (generic-plan caching);
* the startup RLS self-check fails when a table lacks RLS.

Integration tests build the store's pool with `after_connect` running
`SET ROLE truvia_app`, so code that bypasses `TenantTx` fails as it would in production. A
second superuser pool is used only for assertions and fixtures.

---

## 15. Extension guide: adding a verification engine

1. Implement a detector in the inference service (or a vendor adapter crate in Rust)
   satisfying the engine contract. Emit only **catalogued** signals (add new codes to the
   catalog first), calibrated scores, and assurance within the kind's ceiling.
2. Register it: the Python `DetectorRegistry` (remote), or a Rust `VerificationEngine`
   wired in `server`.
3. Bind the engine kind: `TRUVIA_ENGINES=face_liveness=inference:face-liveness`.
4. Add evidence capture to the hosted UI and the evidence upload/binding endpoint
   (deferred).
5. Add typed options for the kind, if any, with defaults that preserve prior behavior.

Policies referencing the kind then start producing real results. No change to the
evaluator, the session model or the public API is required.

---

## 16. Operational notes

* Migrations run as a separate step (`truvia migrate`; the one-shot `migrate` compose
  service runs before `core-api`), never implicitly on server start.
* Graceful shutdown on `SIGTERM`/`SIGINT`.
* Containers run as non-root with minimal base images and their own healthchecks.

### 16.1 Local environment (Docker Compose)

* **Postgres:** `postgres:18-alpine`, with the volume mounted at `/var/lib/postgresql`
  (PG 18 moved PGDATA to `/var/lib/postgresql/18/docker`; the old `/data` mount fails).
  * The healthcheck uses TCP: `pg_isready -h 127.0.0.1 -U … -d …`. The init server
    listens only on a socket, so a socket check reports ready too early.
  * `infra/postgres/init/10-app-role.sh` creates `truvia_app LOGIN PASSWORD` from
    `TRUVIA_APP_DB_PASSWORD` on first boot only.
  * After a password change or a failed init, run `make reset` (`docker compose down -v`).
* **Redis:** `redis:8-alpine` with `--requirepass`. The healthcheck uses
  `REDISCLI_AUTH` + `redis-cli -e ping`, because a plain `ping` exits 0 on `NOAUTH`.
* **Shutdown:** `core-api` has `stop_grace_period: 45s`, above `TRUVIA_PROCESSING_TIMEOUT_MS`
  (30 s), because graceful shutdown waits for in-flight `complete` requests. A session cut
  off anyway finishes through recovery after its `processing_deadline`.
* **Logs:** health routes log at debug, so container health probes do not flood the logs.
* **Shared image:** `migrate` and `core-api` share one image (`truvia-core:local`, built
  once). The Rust Dockerfile uses BuildKit cache mounts for the cargo registry and target
  directory.
* **Startup order:**
  * `core-api` depends on `migrate` (completed successfully) and on `postgres`/`redis`
    (healthy), but not on `inference`.
  * The Next.js apps depend on `core-api` (started).
* **Next.js apps** validate their env in `instrumentation.ts` (`process.exit(1)` on
  failure) and render Core-calling routes dynamically, so `next build` needs no runtime env.
* **Host ports** come from `.env` with defaults: Postgres 5432, Redis 6379, core 8080,
  inference 8000, dashboard 3000, verify 3001.

---

## 17. Deliberately deferred

* Real engines (face/liveness, document, voice, media, bot/device, challenge), evidence
  upload, binding and object storage, and an interactive `prepare` step for challenge-style
  engines.
* Asynchronous engine results: a `Deferred { provider_ref, deadline }` result plus an
  inbound provider-callback route, resolved through a `SECURITY DEFINER` lookup. With
  `processing_deadline` in place, no session-model change is needed.
* Retries, which need immutable per-attempt result rows (`check_attempts`) and an
  `attempt` field on engine and inference requests.
* Dashboard user accounts, sign-in, memberships and roles, and dashboard data views.
* The human review queue (decision supersession is already modeled).
* Webhook endpoint management, encrypted endpoint secrets and the delivery worker. These
  ship together with the cross-tenant expiry sweeper, under a dedicated worker DB role.
* Per-project provider bindings with encrypted vendor credentials.
* Trusted forwarded end-user context and the telemetry channel for `bot_device`.
* The tenant offboarding purge (contract end), an owner-only function plus CLI.
* Idempotency keys for session creation, OpenAPI generation, and Stripe-style dated minor
  versions.
* Billing, analytics and enterprise features.
