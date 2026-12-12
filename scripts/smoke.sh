#!/usr/bin/env bash
# End-to-end smoke test of the running Docker Compose stack: `make up`, then
# `make smoke`. It covers the public API, the hosted-page (client) API, tenant
# isolation, authentication, the verify and dashboard apps, the inference service and
# redaction, printing PASS or FAIL per step.
#
# Exit status: 0 when every step passed, 1 when a step failed, 2 when a prerequisite
# is missing. Needs curl and docker, plus jq (preferred) or python3 to read JSON. Host
# ports and the inference token come from .env (ENV_FILE=... picks another file);
# variables already set in the environment win, as they do for docker compose.
# SMOKE_WAIT_SECS (default 180) bounds the wait for the stack to become ready.
#
# Secrets are never printed: API keys, client tokens and the inference token are
# masked in every message. They reach curl through a private config file instead of
# its command line, so other local users cannot read them from the process list.
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true # bash >= 5.2: keep '&' literal in ${x//a/b}
export LC_ALL=C

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
env_file="${ENV_FILE:-$root/.env}"
wait_secs="${SMOKE_WAIT_SECS:-180}"

die() {
  printf 'smoke: %s\n' "$*" >&2
  exit 2
}

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v docker >/dev/null 2>&1 || die "docker is required (for truvia admin bootstrap)"
if command -v jq >/dev/null 2>&1; then
  json_tool=jq
elif command -v python3 >/dev/null 2>&1; then
  json_tool=python3
else
  die "jq or python3 is required to read JSON"
fi
[[ -r $env_file ]] || die "$env_file not found: run make setup and make up first"
[[ $wait_secs =~ ^[0-9]+$ ]] || die "SMOKE_WAIT_SECS must be a number of seconds"

# env_value KEY [DEFAULT]: KEY from the environment, else from the env file, else DEFAULT.
env_value() {
  local key=$1 default=${2:-} line value=""
  if value="$(printenv "$key")" && [[ -n $value ]]; then
    printf '%s' "$value"
    return 0
  fi
  value=""
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line == "$key="* ]]; then value=${line#*=}; fi
  done <"$env_file"
  value=${value%$'\r'}
  if [[ $value == \"*\" || $value == \'*\' ]]; then value=${value:1:${#value}-2}; fi
  printf '%s' "${value:-$default}"
}

core="http://127.0.0.1:$(env_value TRUVIA_CORE_PORT 8080)"
inference="http://127.0.0.1:$(env_value TRUVIA_INFERENCE_PORT 8000)"
dashboard="http://127.0.0.1:$(env_value TRUVIA_DASHBOARD_PORT 3000)"
verify="http://127.0.0.1:$(env_value TRUVIA_VERIFY_PORT 3001)"
inference_token="$(env_value TRUVIA_INFERENCE_TOKEN)"
[[ -n $inference_token ]] || die "TRUVIA_INFERENCE_TOKEN is not set in $env_file"

umask 077
work="$(mktemp -d "${TMPDIR:-/tmp}/truvia-smoke.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

# --- Reporting ------------------------------------------------------------------

secret_re='(tvsk_(live|test)_|tvcs_)[A-Za-z0-9]{8,}'
# mask TEXT: TEXT with API keys, client tokens and the inference token hidden.
mask() {
  local s=$1
  s=${s//"$inference_token"/<inference-token>}
  while [[ $s =~ $secret_re ]]; do
    s=${s//"${BASH_REMATCH[0]}"/${BASH_REMATCH[1]}****}
  done
  printf '%s' "$s"
}

passed=0
failed=0
pass() {
  passed=$((passed + 1))
  printf 'PASS  %s\n' "$1"
}
fail() {
  failed=$((failed + 1))
  printf 'FAIL  %s\n' "$1"
  if [[ -n ${2:-} ]]; then printf '      %s\n' "$(mask "$2")"; fi
}
skip() {
  printf 'SKIP  %s (%s)\n' "$1" "$2"
}
summary() {
  printf '\n%d passed, %d failed\n' "$passed" "$failed"
}
abort() {
  summary
  printf 'smoke: stopping early: the remaining steps depend on the failed one\n' >&2
  exit 1
}

# --- HTTP -----------------------------------------------------------------------

status="" body="" resp_headers="" requests=0

# curl_quote VALUE: VALUE escaped for a double-quoted curl config file value.
curl_quote() {
  local v=${1//\\/\\\\}
  printf '%s' "${v//\"/\\\"}"
}

# request METHOD URL [BEARER] [JSON_BODY] [COOKIE]
# Sets status (000 when there was no response), body and resp_headers (a file). The
# URL, bearer token and cookie go into a private curl config file, not onto argv.
request() {
  local method=$1 url=$2 bearer=${3:-} json=${4:-} cookie=${5:-}
  requests=$((requests + 1))
  local config="$work/$requests.curlrc" out="$work/$requests.body" err="$work/$requests.err"
  resp_headers="$work/$requests.headers"
  {
    printf 'url = "%s"\n' "$(curl_quote "$url")"
    if [[ -n $bearer ]]; then printf 'header = "Authorization: Bearer %s"\n' "$(curl_quote "$bearer")"; fi
    if [[ -n $cookie ]]; then printf 'header = "Cookie: %s"\n' "$(curl_quote "$cookie")"; fi
  } >"$config"
  local args=(-sS -K "$config" -X "$method" -o "$out" -D "$resp_headers" -w '%{http_code}'
    --connect-timeout 5 --max-time 30)
  if [[ -n $json ]]; then
    args+=(-H 'Content-Type: application/json' --data-binary @-)
  elif [[ $method == POST ]]; then
    args+=(-H 'Content-Length: 0')
  fi
  status="$(curl "${args[@]}" <<<"$json" 2>"$err")" || status=000
  body=""
  if [[ -f $out ]]; then body="$(<"$out")"; fi
  if [[ $status == 000 ]]; then body="no response: $(<"$err")"; fi
}

# excerpt: the start of the last response body, on one line, for failure messages.
excerpt() {
  local b=${body//$'\n'/ }
  printf '%s' "${b:0:300}"
}

# header NAME: the last value of response header NAME (case-insensitive).
header() {
  [[ -f $resp_headers ]] || return 0
  awk -v want="$1" '
    BEGIN { want = tolower(want) }
    { sub(/\r$/, "") }
    index($0, ":") > 1 {
      name = tolower(substr($0, 1, index($0, ":") - 1))
      if (name == want) { value = substr($0, index($0, ":") + 1); sub(/^[ \t]+/, "", value); last = value }
    }
    END { print last }' "$resp_headers"
}

# session_cookie: the name=value pair of the verify app's session cookie.
session_cookie() {
  [[ -f $resp_headers ]] || return 0
  awk '
    { sub(/\r$/, "") }
    tolower(substr($0, 1, 11)) == "set-cookie:" {
      pair = substr($0, 12); sub(/^[ \t]+/, "", pair); sub(/;.*/, "", pair)
      if (first == "") first = pair
      if (found == "" && pair ~ /truvia_cs=/) found = pair
    }
    END { print (found != "" ? found : first) }' "$resp_headers"
}

# --- JSON (jq, or python3 as a fallback); all helpers read $body -----------------

py_json="$(
  cat <<'PY'
import json, re, sys

def walk(doc, path):
    for token in re.findall(r"[^.\[\]]+", path):
        if token.isdigit() and isinstance(doc, list) and int(token) < len(doc):
            doc = doc[int(token)]
        elif not token.isdigit() and isinstance(doc, dict) and token in doc:
            doc = doc[token]
        else:
            return None
    return doc

def strings(v):
    if isinstance(v, str):
        yield v
    for child in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()):
        yield from strings(child)

def keys(v):
    if isinstance(v, dict):
        yield from v
    for child in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()):
        yield from keys(child)

mode, args = sys.argv[1], sys.argv[2:]
try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if mode == "get":
    value = walk(doc, args[0])
    print(value if isinstance(value, str) else json.dumps(value, separators=(",", ":")))
elif mode == "all":
    items = walk(doc, args[0])
    ok = isinstance(items, list) and len(items) > 0 and all(
        isinstance(i, dict) and i.get(args[1]) == args[2] for i in items)
    print("true" if ok else "false")
elif mode == "keys":
    print("\n".join(sorted(set(keys(doc)))))
elif mode == "find":
    pattern = re.compile(args[0])
    print(next((s for s in strings(doc) if pattern.search(s)), ""))
PY
)"

# json_get PATH: the value at PATH (like .a.b[0].c): strings raw, anything else as
# compact JSON ("null" when missing). Empty when the body is not JSON.
json_get() {
  if [[ $json_tool == jq ]]; then
    jq -r --arg path "$1" '
      ($path | [scan("[^.\\[\\]]+")] | map(if test("^[0-9]+$") then tonumber else . end)) as $p
      | (try getpath($p) catch null)
      | if type == "string" then . else tojson end' <<<"$body" 2>/dev/null || true
  else
    python3 -I -c "$py_json" get "$1" <<<"$body" 2>/dev/null || true
  fi
}

# json_all PATH FIELD VALUE: "true" when PATH is a non-empty array whose items all have
# FIELD equal to VALUE.
json_all() {
  if [[ $json_tool == jq ]]; then
    jq -r --arg path "$1" --arg field "$2" --arg value "$3" '
      ($path | [scan("[^.\\[\\]]+")] | map(if test("^[0-9]+$") then tonumber else . end)) as $p
      | (try getpath($p) catch null) as $items
      | ($items | type == "array" and length > 0)
        and ($items | all(.[]; type == "object" and .[$field] == $value))' <<<"$body" 2>/dev/null || true
  else
    python3 -I -c "$py_json" all "$1" "$2" "$3" <<<"$body" 2>/dev/null || true
  fi
}

# json_keys: every object key at any depth, one per line.
json_keys() {
  if [[ $json_tool == jq ]]; then
    jq -r '[.. | objects | keys[]] | unique | .[]' <<<"$body" 2>/dev/null || true
  else
    python3 -I -c "$py_json" keys <<<"$body" 2>/dev/null || true
  fi
}

# json_find REGEX: the first string value, at any depth, matching REGEX.
json_find() {
  if [[ $json_tool == jq ]]; then
    jq -r --arg re "$1" 'first(.. | strings | select(test($re))) // empty' <<<"$body" 2>/dev/null || true
  else
    python3 -I -c "$py_json" find "$1" <<<"$body" 2>/dev/null || true
  fi
}

# --- Steps ----------------------------------------------------------------------

printf 'Truvia smoke test: core %s, inference %s, dashboard %s, verify %s\n' \
  "$core" "$inference" "$dashboard" "$verify"
printf 'JSON via %s; waiting up to %ss for the stack to become ready.\n\n' "$json_tool" "$wait_secs"

deadline=$((SECONDS + wait_secs))
# wait_until NAME URL [JSON_PATH EXPECTED]: poll URL until it answers 200 (and the JSON
# value at JSON_PATH equals EXPECTED), or until the shared deadline passes.
wait_until() {
  local name=$1 url=$2 path=${3:-} want=${4:-}
  while :; do
    request GET "$url"
    if [[ $status == 200 ]] && { [[ -z $path ]] || [[ $(json_get "$path") == "$want" ]]; }; then
      pass "$name"
      return 0
    fi
    if ((SECONDS >= deadline)); then
      fail "$name" "not ready after ${wait_secs}s: HTTP $status $(excerpt)"
      return 1
    fi
    sleep 2
  done
}

wait_until "core GET /health/ready: 200 with checks.inference.status ok" \
  "$core/health/ready" .checks.inference.status ok || abort
wait_until "inference GET /health/live: 200" "$inference/health/live" || abort
wait_until "dashboard GET /api/health: 200" "$dashboard/api/health" || abort
wait_until "verify GET /api/health: 200" "$verify/api/health" || abort

compose() { docker compose -f "$root/docker-compose.yml" --env-file "$env_file" "$@"; }
run_id="$(date +%Y%m%d%H%M%S)-$$"

# bootstrap LABEL VAR: create a tenant with a test project and API key, and store the
# key, read from the command's JSON output, in the variable named VAR.
bootstrap() {
  local label=$1 var=$2 out key
  local name="bootstrap tenant $label: test API key from truvia admin bootstrap --json"
  if ! out="$(compose exec -T core-api truvia admin bootstrap \
    --tenant-name "Smoke $label $run_id" --project-name "Smoke" --environment test \
    --json 2>"$work/bootstrap.err")"; then
    fail "$name" "$(<"$work/bootstrap.err")"
    return 1
  fi
  body=$out
  key="$(json_find '^tvsk_test_[0-9A-Za-z]{43}$')"
  if [[ -z $key ]]; then
    fail "$name" "no tvsk_test_ key in the output, or the output is not JSON: $(excerpt)"
    return 1
  fi
  printf -v "$var" '%s' "$key"
  pass "$name"
}

key_a=""
key_b=""
bootstrap A key_a || abort
bootstrap B key_b || abort

# Tenant A: engines, policy, session, then the hosted-page flow.
name="GET /v1/engines: every engine kind unavailable"
request GET "$core/v1/engines" "$key_a"
if [[ $status == 200 && $(json_all .data availability unavailable) == true ]]; then
  pass "$name"
else
  fail "$name" "HTTP $status $(excerpt)"
fi

name="POST /v1/policies: 201 with a pol_ id"
request POST "$core/v1/policies" "$key_a" \
  '{"name":"Smoke","spec":{"checks":[{"engine":"face_liveness"}]}}'
policy_id="$(json_get .id)"
if [[ $status == 201 && $policy_id == pol_* ]]; then
  pass "$name"
else
  fail "$name" "HTTP $status $(excerpt)"
  policy_id=""
fi

session_id=""
client_token=""
name="POST /v1/verification-sessions: 201, status created, client token and url"
if [[ -n $policy_id ]]; then
  request POST "$core/v1/verification-sessions" "$key_a" \
    "{\"policy_id\":\"$policy_id\",\"external_ref\":\"smoke_user_1\",\"return_url\":\"http://localhost:9999/return\"}"
  session_id="$(json_get .id)"
  client_token="$(json_get .client.token)"
  client_url="$(json_get .client.url)"
  if [[ $status == 201 && $session_id == ses_* && $(json_get .status) == created &&
    $client_token == tvcs_* && $client_url == */s/"$client_token" ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status $(excerpt)"
    session_id=""
    client_token=""
  fi
else
  skip "$name" "no policy"
fi

if [[ -n $client_token ]]; then
  name="GET /v1/client/session: created, checks unavailable, no decision/risk/metadata/external_ref"
  request GET "$core/v1/client/session" "$client_token"
  leaked=""
  while IFS= read -r key; do
    case $key in
      decision | outcome | risk | risk_score | signals | metadata | external_ref) leaked+=" $key" ;;
    esac
  done <<<"$(json_keys)"
  if [[ $status == 200 && $(json_get .status) == created &&
    $(json_all .checks availability unavailable) == true && -z $leaked ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status${leaked:+, forbidden keys:$leaked}: $(excerpt)"
  fi

  name="POST /v1/client/session/start: in_progress"
  request POST "$core/v1/client/session/start" "$client_token"
  if [[ $status == 200 && $(json_get .status) == in_progress ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status $(excerpt)"
  fi

  name="POST /v1/client/session/complete: completed"
  request POST "$core/v1/client/session/complete" "$client_token"
  client_status="$(json_get .status)"
  # `processing` means pending: poll briefly (with no engine bound it resolves at once).
  tries=0
  while [[ $status == 200 && $client_status == processing && $tries -lt 15 ]]; do
    sleep 1
    tries=$((tries + 1))
    request GET "$core/v1/client/session" "$client_token"
    client_status="$(json_get .status)"
  done
  if [[ $status == 200 && $client_status == completed ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status, status '$client_status': $(excerpt)"
  fi

  name="GET the session with the API key: completed, unable_to_verify, reasons[0] engine_unavailable"
  request GET "$core/v1/verification-sessions/$session_id" "$key_a"
  if [[ $status == 200 && $(json_get .status) == completed &&
    $(json_get .decision.outcome) == unable_to_verify &&
    $(json_get '.decision.reasons[0].code') == engine_unavailable ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status $(excerpt)"
  fi
else
  skip "client session flow (get, start, complete, decision)" "no session"
fi

# Isolation and authentication.
name="tenant B's API key gets 404 for tenant A's session"
if [[ -n $session_id ]]; then
  request GET "$core/v1/verification-sessions/$session_id" "$key_b"
  if [[ $status == 404 ]]; then pass "$name"; else fail "$name" "HTTP $status $(excerpt)"; fi
else
  skip "$name" "no session"
fi

bad_key="$(printf 'tvsk_test_%-43s' Unknown | tr ' ' 0)" # well-formed, never issued
for credential in none unknown; do
  name="GET /v1/engines with no API key: 401 application/problem+json"
  token=""
  if [[ $credential == unknown ]]; then
    name="GET /v1/engines with an unknown API key: 401 application/problem+json"
    token=$bad_key
  fi
  request GET "$core/v1/engines" "$token"
  content_type="$(header Content-Type)"
  if [[ $status == 401 && $content_type == application/problem+json* ]]; then
    pass "$name"
  else
    fail "$name" "HTTP $status, Content-Type '$content_type'"
  fi
done

# Hosted pages: the token-to-cookie exchange, then the session page.
if [[ -n $client_token ]]; then
  name="verify GET /s/<token>: 303 to /session/<bind>, Set-Cookie, Cache-Control no-store"
  request GET "$verify/s/$client_token"
  location="$(header Location)"
  cache_control="$(header Cache-Control)"
  cookie="$(session_cookie)"
  session_path=""
  if [[ $location =~ ^/session/[0-9a-f]{16}$ ]]; then session_path=$location; fi
  if [[ $status == 303 && -n $session_path && -n $cookie && $cache_control == *no-store* ]]; then
    pass "$name"
  else
    cookie_state=missing
    if [[ -n $cookie ]]; then cookie_state=present; fi
    fail "$name" "HTTP $status, Location '$location', Cache-Control '$cache_control', cookie $cookie_state"
  fi

  name="verify GET /session/<bind> with the cookie: 200 text/html"
  if [[ -n $cookie && -n $session_path ]]; then
    request GET "$verify$session_path" "" "" "$cookie"
    content_type="$(header Content-Type)"
    if [[ $status == 200 && $content_type == text/html* ]]; then
      pass "$name"
    else
      fail "$name" "HTTP $status, Content-Type '$content_type'"
    fi
  else
    skip "$name" "no cookie or session path"
  fi
else
  skip "hosted pages (verify /s/<token> and /session)" "no client token"
fi

# Dashboard and inference.
name="dashboard GET /: 200"
request GET "$dashboard/"
if [[ $status == 200 ]]; then pass "$name"; else fail "$name" "HTTP $status $(excerpt)"; fi

name="inference GET /v1/detectors without the token: 401"
request GET "$inference/v1/detectors"
if [[ $status == 401 ]]; then pass "$name"; else fail "$name" "HTTP $status $(excerpt)"; fi

name="inference GET /v1/detectors with the token: {\"detectors\":[]}"
request GET "$inference/v1/detectors" "$inference_token"
if [[ $status == 200 && $(json_get .detectors) == '[]' ]]; then
  pass "$name"
else
  fail "$name" "HTTP $status $(excerpt)"
fi

# Redaction: the session disappears from the API.
if [[ -n $session_id ]]; then
  name="POST /v1/verification-sessions/<id>/redact: 204"
  request POST "$core/v1/verification-sessions/$session_id/redact" "$key_a"
  if [[ $status == 204 ]]; then pass "$name"; else fail "$name" "HTTP $status $(excerpt)"; fi

  name="GET the redacted session: 404"
  request GET "$core/v1/verification-sessions/$session_id" "$key_a"
  if [[ $status == 404 ]]; then pass "$name"; else fail "$name" "HTTP $status $(excerpt)"; fi
else
  skip "redaction" "no session"
fi

summary
if ((failed > 0)); then exit 1; fi
