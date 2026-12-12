# Truvia developer entry points. `make help` lists every target.
#
# Docker targets let Docker Compose read .env itself. Host-native targets (migrate,
# test-core, dev-*) load .env, which holds localhost values, into their environment.

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help
.SUFFIXES:
MAKEFLAGS += --no-builtin-rules --no-print-directory

COMPOSE ?= docker compose
SERVICE ?=
CORE_DIR := services/core
INFERENCE_DIR := services/inference
DASHBOARD_DIR := apps/dashboard
VERIFY_DIR := apps/verify

# Host-native recipe prefixes. ENV_ALL exports every .env variable (migrate, dev-core).
# $(call env_only,VAR ...) reads .env but exports only the named variables, so each
# process gets only its own settings, as each container does in docker-compose.yml.
ENV_ALL := set -a && . ./.env && set +a &&
env_only = . ./.env && export $(1) &&

# Install an app's npm dependencies on first use: $(call npm_deps,apps/x)
npm_deps = [ -d $(1)/node_modules ] || (cd $(1) && npm ci --no-audit --no-fund)

##@ Local environment (Docker Compose)

.PHONY: setup
setup: ## Create .env with fresh random secrets (never overwrites an existing .env)
	scripts/setup-env.sh

# Every compose command needs .env: the compose file requires its secrets.
.env:
	scripts/setup-env.sh

.PHONY: up
up: .env ## Build and start the whole stack, then wait until every service is healthy
	$(COMPOSE) up -d --build --wait
	@echo "Stack is up. Next: make bootstrap (prints a test API key), make smoke, make logs."

.PHONY: down
down: .env ## Stop and remove the containers (keeps the Postgres data volume)
	$(COMPOSE) down

.PHONY: reset
reset: .env ## Remove the containers AND volumes, deleting all local Postgres data
	@echo "WARNING: make reset deletes the local Postgres volume and all data in it." >&2
	@if [ -t 0 ]; then \
	  read -r -p "Type 'yes' to continue: " answer; \
	  if [ "$$answer" != yes ]; then echo "Aborted." >&2; exit 1; fi; \
	fi
	$(COMPOSE) down -v --remove-orphans

.PHONY: logs
logs: .env ## Follow the logs of every service, or one: make logs SERVICE=core-api
	$(COMPOSE) logs -f --tail=200 $(SERVICE)

.PHONY: ps
ps: .env ## List the services with their state and health
	$(COMPOSE) ps

.PHONY: infra-up
infra-up: .env ## Start only Postgres and Redis and wait until they are healthy
	$(COMPOSE) up -d --wait postgres redis

.PHONY: bootstrap
bootstrap: .env ## Create a tenant, project and test API key in the running stack (key shown once)
	$(COMPOSE) exec core-api truvia admin bootstrap --tenant-name "Local Dev" --project-name "Local Test" --environment test --json

.PHONY: smoke
smoke: ## Run the end-to-end smoke test against the running stack (after make up)
	scripts/smoke.sh

##@ Tests and quality

.PHONY: test
test: ## Start Postgres and Redis, then run every test suite
	$(MAKE) infra-up
	$(MAKE) test-core
	$(MAKE) test-inference
	$(MAKE) test-web

.PHONY: test-unit
test-unit: ## Run the tests that need no infrastructure (Rust lib tests, pytest, vitest)
	cd $(CORE_DIR) && cargo test --workspace --lib
	$(MAKE) test-inference
	$(MAKE) test-web

.PHONY: test-core
# Exports the two variables CI sets: the superuser DATABASE_URL that #[sqlx::test] needs,
# and TRUVIA_REDIS_URL for the Redis tests.
test-core: .env ## Run every Rust test, including Postgres/Redis ones (needs make infra-up)
	$(call env_only,DATABASE_URL TRUVIA_REDIS_URL) cd $(CORE_DIR) && cargo test --workspace

.PHONY: test-inference
test-inference: ## Run the inference service tests (pytest)
	cd $(INFERENCE_DIR) && uv run pytest

.PHONY: test-web
test-web: ## Run the dashboard and verify tests (vitest)
	$(call npm_deps,$(DASHBOARD_DIR))
	cd $(DASHBOARD_DIR) && npm test
	$(call npm_deps,$(VERIFY_DIR))
	cd $(VERIFY_DIR) && npm test

.PHONY: lint
lint: ## Check formatting, lints and types in every project (changes nothing)
	cd $(CORE_DIR) && cargo fmt --all --check
	cd $(CORE_DIR) && cargo clippy --workspace --all-targets -- -D warnings
	cd $(INFERENCE_DIR) && uv run ruff check .
	cd $(INFERENCE_DIR) && uv run ruff format --check .
	cd $(INFERENCE_DIR) && uv run mypy
	$(call npm_deps,$(DASHBOARD_DIR))
	cd $(DASHBOARD_DIR) && npm run lint && npm run typecheck
	$(call npm_deps,$(VERIFY_DIR))
	cd $(VERIFY_DIR) && npm run lint && npm run typecheck

.PHONY: fmt
fmt: ## Format the code in place (cargo fmt, ruff import sorting and format, eslint --fix)
	cd $(CORE_DIR) && cargo fmt --all
	cd $(INFERENCE_DIR) && uv run ruff check --select I --fix . && uv run ruff format .
	$(call npm_deps,$(DASHBOARD_DIR))
	cd $(DASHBOARD_DIR) && npm run lint -- --fix
	$(call npm_deps,$(VERIFY_DIR))
	cd $(VERIFY_DIR) && npm run lint -- --fix

##@ Host-native development (reads .env)

.PHONY: migrate
migrate: .env ## Apply the database migrations from the host (needs make infra-up)
	$(ENV_ALL) cd $(CORE_DIR) && cargo run -p truvia-server --bin truvia -- migrate

.PHONY: dev-core
dev-core: .env ## Run the Core API with cargo (needs make infra-up migrate)
	$(ENV_ALL) cd $(CORE_DIR) && cargo run -p truvia-server --bin truvia -- serve

.PHONY: dev-inference
dev-inference: .env ## Run the inference service (truvia-inference) on 127.0.0.1:TRUVIA_INFERENCE_PORT
	$(call env_only,TRUVIA_INFERENCE_ENV TRUVIA_INFERENCE_TOKEN TRUVIA_INFERENCE_TOKEN_FILE TRUVIA_INFERENCE_PORT TRUVIA_INFERENCE_LOG_LEVEL TRUVIA_INFERENCE_LOG_FORMAT) cd $(INFERENCE_DIR) && uv run truvia-inference

.PHONY: dev-dashboard
dev-dashboard: .env ## Run the dashboard with next dev, on TRUVIA_DASHBOARD_PORT
	$(call npm_deps,$(DASHBOARD_DIR))
	$(call env_only,TRUVIA_API_URL) cd $(DASHBOARD_DIR) && npm run dev -- --port "$${TRUVIA_DASHBOARD_PORT:-3000}"

.PHONY: dev-verify
dev-verify: .env ## Run the verify app with next dev, on TRUVIA_VERIFY_PORT
	$(call npm_deps,$(VERIFY_DIR))
	$(call env_only,TRUVIA_API_URL TRUVIA_VERIFY_BASE_URL) cd $(VERIFY_DIR) && npm run dev -- --port "$${TRUVIA_VERIFY_PORT:-3001}"

##@ Housekeeping

.PHONY: clean
clean: ## Delete build outputs and caches (keeps .env, node_modules, .venv and volumes)
	rm -rf $(CORE_DIR)/target
	rm -rf $(INFERENCE_DIR)/.pytest_cache $(INFERENCE_DIR)/.mypy_cache $(INFERENCE_DIR)/.ruff_cache
	if [ -d $(INFERENCE_DIR) ]; then find $(INFERENCE_DIR) -path $(INFERENCE_DIR)/.venv -prune -o -type d -name __pycache__ -prune -exec rm -rf {} +; fi
	rm -rf $(DASHBOARD_DIR)/.next $(DASHBOARD_DIR)/coverage $(VERIFY_DIR)/.next $(VERIFY_DIR)/coverage
	rm -f $(DASHBOARD_DIR)/*.tsbuildinfo $(VERIFY_DIR)/*.tsbuildinfo

.PHONY: help
help: ## List the targets
	@echo "Usage: make <target>"
	@awk 'BEGIN { FS = ":.*## " } \
	  /^##@ / { printf "\n%s\n", substr($$0, 5) } \
	  /^[a-zA-Z0-9_-]+:.*## / { printf "  %-16s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
