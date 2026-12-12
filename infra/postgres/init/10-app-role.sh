#!/usr/bin/env bash
# First boot only. The postgres image runs this when the data directory is empty, as
# the `postgres` OS user, while its temporary socket-only server is up. The file must
# stay executable: the entrypoint runs executable *.sh files as child processes, but
# sources non-executable ones into its own shell.
#
# Creates the runtime role truvia_app with LOGIN and the password from
# TRUVIA_APP_DB_PASSWORD. Migrations create truvia_app (NOLOGIN) only when it is
# missing and never alter an existing role. To change the password later: `make reset`.
set -euo pipefail

: "${TRUVIA_APP_DB_PASSWORD:?TRUVIA_APP_DB_PASSWORD must be set (run make setup)}"
: "${POSTGRES_USER:?POSTGRES_USER must be set}"
: "${POSTGRES_DB:?POSTGRES_DB must be set}"

# The password reaches psql through the environment (\getenv), never through argv, and
# :'app_password' makes psql quote it as an SQL literal, so it cannot inject SQL.
# :"db_name" quotes the database name as an identifier.
psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set db_name="$POSTGRES_DB" <<'SQL'
\getenv app_password TRUVIA_APP_DB_PASSWORD
CREATE ROLE truvia_app LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE :"db_name" TO truvia_app;
SQL
