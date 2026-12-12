# Inference service contract: v1

This is the contract between the Core API (Rust, the caller) and the inference service
(Python, the callee).

The JSON files in [`examples/`](examples/) are **golden fixtures**. Both codebases parse
them in their test suites. A change that stops a fixture from parsing or round-tripping is
a breaking change.

* Rust: `services/core/crates/engine-inference` (contract types, `InferenceClient`,
  `RemoteEngine`)
* Python: `services/inference/src/truvia_inference/contracts/v1.py`

## Transport

* HTTP/1.1 with JSON bodies (`application/json`). Errors are RFC 9457
  `application/problem+json`.
* Base path `/v1`. Health routes are unversioned.
* Internal network only; never exposed publicly in production.
* Request body limit 64 KiB.

## Authentication

* Every `/v1` request requires `Authorization: Bearer <TRUVIA_INFERENCE_TOKEN>`. The token
  must be at least 32 bytes, and both services refuse to start otherwise.
* The service checks it in pure-ASGI middleware with a constant-time comparison over bytes.
  It runs before the body limit, routing and body parsing, so a missing or wrong token
  always gets `401 unauthenticated` (problem details), whatever the path, body or declared
  `Content-Length`.
* `/health/*` routes are unauthenticated.

## Correlation

* The Core sends its own `req_<32 hex>` request id as `X-Request-Id`. It never forwards an
  id supplied by its own callers.
* The service logs the id and echoes it in the response header and in problem bodies
  (`request_id`).
* If the header is absent or does not match `^[A-Za-z0-9._:-]{1,128}$`, the service
  generates a `req_<32 hex>` id.

## Endpoints

| Method & path | Success | Errors |
|---|---|---|
| `GET /health/live` | `200 {"status":"ok","service":"inference","version":"0.1.0"}` | |
| `GET /health/ready` | `200` (`503` when not ready) `{"status":"ok","service":"inference","version":"0.1.0","checks":{"detectors":{"status":"ok","count":0}}}` | |
| `GET /v1/detectors` | `200` [detector-list](examples/detector-list.json) | 401 |
| `POST /v1/analyze` | `200` [analyze-response](examples/analyze-response.json) | 400 `invalid_request`, 401, 404 `detector_not_found`, 405, 413 `payload_too_large`, 415 `unsupported_media_type`, 422 `validation_failed` / `unsupported_input` / `unsupported_options`, 500, 503 `detector_unavailable` |

The Core's readiness probe calls `GET /v1/detectors` on every check. This exercises
authentication, routing, problem details and request-id echo over the real network.

`422 unsupported_options` is reserved: no detector accepts options yet, so the service
never returns it today. The Core already maps it (see below), so a detector that adds
options can start returning it without a contract change.

## Schemas

### DetectorList

| Field | Type | Notes |
|---|---|---|
| `detectors[]` | array of Detector | may be empty (it is today) |

**Detector**

| Field | Type |
|---|---|
| `name` | string `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `version` | string, 1–64 chars, no U+0000 |
| `engine_kind` | `face_liveness` · `document` · `voice` · `media` · `bot_device` · `challenge` |
| `accepted_inputs` | array of InputKind |
| `status` | `available` · `loading` · `unavailable` |

### AnalyzeRequest

The service is a **tolerant reader**: unknown fields are ignored, and known fields are
validated strictly.

| Field | Type | Notes |
|---|---|---|
| `detector` | string | detector `name` |
| `engine_kind` | EngineKind | **required**; the engine kind of the Core's check (the Detector `engine_kind` values). The service answers `404 detector_not_found` when the named detector implements another kind, even if it accepts the inputs |
| `correlation_id` | string ≤ 128 | the Core's check id (`chk_…`); no tenant data |
| `inputs[]` | 1–16 EvidenceRef | evidence **by reference only** |
| `options` | object | default `{}`; validated by the Core against the engine kind's typed options schema (empty in v1); ≤ 4 KiB |

**EvidenceRef**

| Field | Type | Notes |
|---|---|---|
| `kind` | InputKind | payload format |
| `role` | string | `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`, ≤ 64 chars; the purpose, e.g. `selfie`, `selfie.frame`, `document.front`, `document.back`, `voice.sample`, `media.subject`, `device.telemetry`; order within a role is significant |
| `uri` | string | `^evidence://evd_[0-9a-f]{32}$`; one blob per id, no sub-paths, no tenant or session ids |
| `content_type` | string | ≤ 128 |
| `sha256` | string | 64 lowercase hex chars, over the bytes exactly as received |
| `size_bytes` | integer | ≥ 0 |

**InputKind** is the payload format: `image`, `video`, `audio`, `document` (a multi-page
file such as PDF), `device_telemetry` (JSON), `challenge_response` (JSON).

### AnalyzeResponse

| Field | Type | Notes |
|---|---|---|
| `correlation_id` | string | echoed from the request; the Core rejects a mismatch |
| `detector` | `{name, version, engine_kind}` | the implementation that actually ran (same rules as Detector); the Core rejects a `name` or `engine_kind` that differs from the request and records `{id: "inference:" + name, version}` as the check's provider |
| `outcome` | `pass` · `fail` · `inconclusive` | return `inconclusive` rather than a low-confidence pass or fail |
| `risk_score` | number in [0, 1] or null | |
| `confidence` | number in [0, 1] or null | |
| `assurance` | `none` · `low` · `substantial` · `high` | assurance contributed if `outcome = pass`; bounded by the engine kind's ceiling (face_liveness/voice/document `substantial`, challenge `low`, media/bot_device `none`), and the Core rejects higher values |
| `signals[]` | ≤ 50 Signal | |
| `duration_ms` | integer ≥ 0 | |

**Signal**

| Field | Type | Notes |
|---|---|---|
| `code` | string | must be in the Core's [signal catalog](../../../docs/api/signals.md) |
| `severity` | `info` · `low` · `medium` · `high` | |
| `confidence` | number in [0, 1] or null | |

### Problem

| Field | Notes |
|---|---|
| `type` | `urn:truvia:problem:<code>` |
| `title` | |
| `status` | |
| `code` | |
| `detail` | |
| `request_id` | |
| `errors[]` | optional; each `{field, code, message}`. Messages never echo submitted values. |

## Evidence handling

* The service must not persist, cache or log evidence bytes or URIs beyond the request.
  Fetched bytes stay in memory or tmpfs and are discarded once the response is sent.
* Logs carry `correlation_id`, detector, outcome and `duration_ms` only.
* An unhandled exception is logged with its type names and frames (file, line, function)
  only: never its message, notes or frame locals, which can embed evidence URIs or
  submitted values.
* No cache, index or replay store keyed by evidence content may span tenants.

## Error mapping in the Core

| Inference response | Core `CheckErrorKind` |
|---|---|
| 404 `detector_not_found` (unknown detector, or one of another engine kind), 503 `detector_unavailable`, 422 `unsupported_options`, connection refused | `engine_unavailable` |
| 422 `unsupported_input` | `invalid_evidence` |
| Client-side timeout (checked before connect errors) | `timeout` |
| 422 `validation_failed`, 400, 401, other 4xx/5xx, `correlation_id`, `detector.name` or `detector.engine_kind` mismatch, or any response that violates this contract (bad ranges, unknown enum value, uncatalogued signal, assurance above the kind's ceiling) | `engine_error` |

## Evolution rules

* **Allowed within v1:** new optional request fields, new response fields, new enum
  values.
* **Deploy order:**
  * the Core may send a new request field or request enum value only after every
    inference instance accepts it (callee first);
  * the service may emit a new response field or enum value only after the Core accepts
    it (caller first);
  * both sides' golden fixtures change in the same commit.
* **Breaking changes** ship as `/v2` side by side. Fixtures for both versions are kept until
  v1 is retired.
* **Never** add fields that carry raw media, biometric templates or personal data.
* The required request `engine_kind` and its response echo were added before v1's first
  release; once v1 has shipped, a new required field is a breaking change.
