# syntax=docker/dockerfile:1
# Truvia inference service: python:3.14-slim-trixie + uv (uv's Docker integration pattern).

FROM python:3.14-slim-trixie AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0

WORKDIR /app

# Layer 1: third-party dependencies only, cached until uv.lock changes. --frozen installs
# exactly what the lockfile pins, without checking it against pyproject.toml.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --frozen --no-dev --no-install-project --no-editable

# Layer 2: the project itself, installed non-editable into /app/.venv. README.md is
# required: pyproject.toml declares it and uv_build reads it.
COPY pyproject.toml uv.lock README.md .python-version ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable


FROM python:3.14-slim-trixie AS runtime

# Explicit ids, no --system: 10001 is above SYS_UID_MAX, and useradd --system warns about it.
RUN groupadd --gid 10001 truvia \
 && useradd --uid 10001 --gid truvia --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin truvia

# Same base image and venv path as the builder: the venv's python links to the image's
# interpreter. Root-owned on purpose, so the service cannot modify its own code.
COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
USER 10001:10001
EXPOSE 8000

# No curl in the image: a stdlib urllib probe of GET /health/live.
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --start-interval=1s --retries=3 \
  CMD ["python", "-m", "truvia_inference.healthcheck"]

# The service writes its own access log (request id, route template, no client address),
# and no proxy sits in front of this internal service.
CMD ["uvicorn", "truvia_inference.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--no-access-log", "--no-proxy-headers", "--no-server-header"]
