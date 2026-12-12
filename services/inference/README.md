# Truvia inference service

Python (FastAPI) service that will host Truvia's ML detectors. The Core API calls it over
HTTP/JSON, as specified in [`contracts/inference/v1`](../../contracts/inference/v1/README.md).

No detector exists yet. `GET /v1/detectors` returns an empty list, and `POST /v1/analyze`
answers `404 detector_not_found`. Nothing here fakes a verification result: the only test
double is [`tests/fakes.py`](tests/fakes.py).

## Run

Requires [uv](https://docs.astral.sh/uv/). Python 3.14 is pinned by `.python-version`.

From the repository root, `make dev-inference` runs the service with the values in `.env`.
By hand:

```bash
cd services/inference
uv sync
TRUVIA_INFERENCE_TOKEN="$(openssl rand -hex 32)" TRUVIA_INFERENCE_LOG_FORMAT=pretty \
  uv run truvia-inference
curl -s localhost:8000/health/ready
```

`truvia-inference` listens on 127.0.0.1 and `TRUVIA_INFERENCE_PORT`. To choose the host
yourself, run uvicorn directly, keeping the service's access log instead of uvicorn's:
`uv run uvicorn truvia_inference.main:app --host 0.0.0.0 --port 8000 --no-access-log`.

With Docker (the image runs as uid 10001 and listens on port 8000):

```bash
docker build -t truvia-inference services/inference
docker run --rm -p 127.0.0.1:8000:8000 -e TRUVIA_INFERENCE_TOKEN="$(openssl rand -hex 32)" truvia-inference
```

## Test and lint

```bash
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

The contract tests parse every golden fixture in `contracts/inference/v1/examples` and check
that it round-trips exactly.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `TRUVIA_INFERENCE_TOKEN` | required | Service token shared with the Core, at least 32 bytes. |
| `TRUVIA_INFERENCE_TOKEN_FILE` | | Path to a file holding the token instead (Docker/Kubernetes secrets). Exactly one trailing `\n` or `\r\n` is stripped. Setting both variables is an error. |
| `TRUVIA_INFERENCE_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error`. |
| `TRUVIA_INFERENCE_LOG_FORMAT` | `json` | `json`, or `pretty` for local development. |
| `TRUVIA_INFERENCE_ENV` | `production` | `development`, `test` or `production`. `development` serves `/docs`. |
| `TRUVIA_INFERENCE_PORT` | `8000` | Port of `truvia-inference`. The Docker image always listens on 8000. |

Invalid configuration stops the service at startup with a message that names the variable
and never echoes its value. Empty variables count as unset.

## HTTP surface

* `GET /health/live`, `GET /health/ready`: unauthenticated.
* `GET /v1/detectors`, `POST /v1/analyze`: require `Authorization: Bearer <token>`.
  Authentication runs before the body limit, routing and body parsing, so any `/v1`
  request without the token gets `401`, whatever its path, body or declared length.
* Every error is `application/problem+json` with a `request_id`, which is also returned in
  `X-Request-Id`. A well-formed incoming `X-Request-Id` is kept; otherwise one is generated.
* Request bodies are limited to 64 KiB.

Logs are JSON lines on stdout. Each request logs its request id, method, route template,
status and duration, and nothing from the request itself.

## Adding a detector

1. Implement the `Detector` protocol from `truvia_inference.detectors`: `name`, `version`,
   `engine_kind`, `accepted_inputs`, `status` and `async analyze(request) -> DetectorResult`.
   * Return `inconclusive` rather than a low-confidence `pass` or `fail`.
   * Emit only signal codes from [`docs/api/signals.md`](../../docs/api/signals.md), and an
     assurance within the engine kind's ceiling. The Core treats anything else as
     `engine_error`.
   * Evidence arrives by reference (`evidence://evd_...`). Never persist, cache or log the
     evidence or its URIs, and keep them out of exception messages.
2. Register it in the lifespan in `app.py`: `registry.register(MyDetector(...))`. The
   service validates its descriptor at startup and every result against the contract;
   `status` is read on each request, and only `available` detectors are called.
3. Bind it in the Core: `TRUVIA_ENGINES=face_liveness=inference:<name>`.
4. Test it through `create_app(settings, registry=...)`, as `tests/test_analyze.py` does
   with the test double.
