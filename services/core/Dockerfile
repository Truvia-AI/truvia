# syntax=docker/dockerfile:1
# Truvia Core: the `truvia` binary on debian:trixie-slim. One image (truvia-core:local in
# docker-compose.yml) runs both core-api (["truvia", "serve"]) and the one-shot migrate
# service (["truvia", "migrate"]). Build context: services/core.
#
# No secrets in the image or in build arguments: every setting comes from the environment
# (or *_FILE secrets) at run time, docs/architecture.md §13.

FROM rust:1.100-slim-trixie AS builder

# No compile-time database access: queries are checked at run time (ADR-0007). sqlx's
# migrate! macro reads migrations/ from the build context, never from a database.
ENV SQLX_OFFLINE=true

WORKDIR /app

# Cargo.toml, Cargo.lock, crates/ and migrations/ (embedded into the binary at compile
# time). .dockerignore keeps target/ and .env* out of the context.
COPY . .

# Exactly the documented release command: never --all-targets or a test build, so the
# truvia-engines `testing` feature is not compiled in. The registry and the target
# directory are BuildKit cache mounts, which are not part of the image, so the binary is
# copied out in the same RUN. aws-lc-sys needs only the C compiler of the rust image.
RUN --mount=type=cache,id=truvia-core-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=truvia-core-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=truvia-core-target,target=/app/target,sharing=locked \
    cargo build --release --locked -p truvia-server --bin truvia \
 && install -D -m 0755 target/release/truvia /out/truvia


FROM debian:trixie-slim AS runtime

# CA certificates for outbound HTTPS (rustls verifies against the OS trust store).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Explicit ids, no --system: 10001 is above SYS_UID_MAX, and useradd --system warns about it.
RUN groupadd --gid 10001 truvia \
 && useradd --uid 10001 --gid truvia --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin truvia

# Root-owned on purpose, so the service cannot replace its own binary.
COPY --from=builder /out/truvia /usr/local/bin/truvia

ENV TRUVIA_HTTP_ADDR=0.0.0.0:8080

USER 10001:10001
EXPOSE 8080

# No curl in the image: the binary probes http://127.0.0.1:<port>/health/live itself and
# exits 0 or 1.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --start-interval=1s --retries=3 \
  CMD ["truvia", "healthcheck"]

# No ENTRYPOINT: docker-compose.yml passes ["truvia", "serve"] or ["truvia", "migrate"].
CMD ["truvia", "serve"]
