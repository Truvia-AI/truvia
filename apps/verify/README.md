# Truvia verify: hosted verification UI

The public page an end user is redirected to (`client.url`). It exchanges the client
token for an HttpOnly cookie, shows the session's user-facing steps, and drives `start`
and `complete` through the Core's hosted-page API. It **never shows the outcome**: the
business fetches the decision server-side. Design of record: `docs/architecture.md`
§4.4, §9 (hosted page, return URLs), §10, §11 and `docs/api/v1.md` (hosted-page API).

Next.js 16.5 (App Router, Turbopack, Cache Components off), React 19, Tailwind v4,
zod, Vitest. Port **3001**.

## Routes

| Route | What it does |
|---|---|
| `GET /s/[token]` | Checks `^tvcs_[0-9A-Za-z]{43}$` (no Core call if malformed: `303 /invalid`), validates the token with `GET /v1/client/session`, sets the session cookie with `Path=/session/<bind>` and answers a hand-built `303` with `Location: /session/<bind>`, where `bind = hex(SHA-256(token))[0..16]`. A Core `401` gives `303 /invalid` with no cookie. Any other Core failure (unreachable, timeout, 5xx, 429, malformed response) still sets the cookie, with a 24 h fallback lifetime, and redirects to `/session/<bind>`, which retries. |
| `/session/[bind]` | Uses only the session cookie whose token hashes to the route's `bind`, re-validates it with the Core on every render, and renders by status: `created` (Start), `in_progress` (Submit), `processing` (refreshes every 2 s), `completed` ("Verification submitted", plus "Return to <host>" when `return_url` passes the re-check), `canceled` / `expired` (neutral message). A malformed bind, no cookie for that bind, or a Core `401` shows the invalid-link content; any other Core failure shows "We can't load this verification right now" with "Try again" (a link to the same page). |
| `/session` | Invalid-link content: a session page needs its bind in the URL. |
| `/invalid` | "This verification link is invalid or has expired." No details. |
| `GET /api/health` | `{"status":"ok","service":"verify","version":"…"}`, per request, `Cache-Control: no-store`. |

Each tab is tied to its session through the URL. Opening another link in the same browser
adds a cookie for another path; it never changes what an open tab shows, and requests carry
only their own session's cookie.

The Server Actions `startAction` and `completeAction` read the token **only from the
cookies**, never from the form. Each form carries the route's `bind`, and the action uses
the cookie whose token hashes to it. The browser sends an action POST to `/session/<bind>`
only the cookie scoped to that path, so a form whose bind is not the route's finds no
cookie: the action does nothing, re-renders, and shows "Reopen the link from the site you
were verifying with." A Core `409` or `401` re-renders the current state. When the Core is
unreachable or answers unexpectedly, the action shows a retry notice **and** re-renders, so
a `complete` that timed out while the Core kept processing shows `processing`.

## Configuration

Validated with zod in `src/lib/env.ts` when the server starts (`src/instrumentation.ts`
exits with status 1 and names the variable, never its value). `next build` needs none of
them: every route renders per request.

| Variable | Example | Notes |
|---|---|---|
| `TRUVIA_API_URL` | `http://core-api:8080` | Internal Core API URL, used server-side only. A base path is kept (`http://gw/core/` calls `http://gw/core/v1/client/session`). Credentials, a query string or a fragment fail startup. |
| `TRUVIA_VERIFY_BASE_URL` | `https://verify.example.com` | Public origin of this app (no path). `https` gives the cookie `__Secure-truvia_cs` with `Secure`. Plain `http` is accepted only for exactly `localhost`, `127.0.0.1` or `[::1]` and gives `truvia_cs` without `Secure`. Anything else fails startup. Must match the Core's `TRUVIA_VERIFY_BASE_URL`. |

For local development, put both in `apps/verify/.env.local` (git-ignored), for example
`TRUVIA_API_URL=http://localhost:8080` and `TRUVIA_VERIFY_BASE_URL=http://localhost:3001`.

## Commands

```bash
npm ci
npm run dev         # next dev -p 3001
npm run lint        # eslint --max-warnings=0
npm run typecheck   # next typegen && tsc --noEmit
npm test            # vitest run
npm run build       # next build (standalone output)
```

## Security notes

- **Cookie:** `HttpOnly; SameSite=Lax; Path=/session/<bind>`, no `Domain`,
  `Expires` = the session's `expires_at` and `Max-Age` = whole seconds left until
  `expires_at`, measured against the Core response's `Date` header (else the server
  clock), floored at 0. `Max-Age` keeps the cookie alive on devices whose clock runs
  ahead. When the Core could not answer, the lifetime is 86 400 s (the longest session
  TTL). `Secure` and the `__Secure-` prefix follow the scheme of `TRUVIA_VERIFY_BASE_URL`,
  never `NODE_ENV`. (`__Host-` cannot be used: it requires `Path=/`.) The Set-Cookie
  header is built by hand because Next's `cookies.set` rewrites `Expires`.
- **Headers:** `src/proxy.ts` sets a per-request nonce CSP (`script-src 'self' 'nonce-…'
  'strict-dynamic'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`,
  `object-src 'none'`). `next.config.ts` adds `Referrer-Policy: no-referrer`,
  `X-Robots-Tag: noindex`, `X-Content-Type-Options: nosniff` and
  `Permissions-Policy: camera=(self), microphone=(self)` to every response, and
  `Cache-Control: no-store` to every response except hashed `/_next/static/*` build
  assets. The app loads no third-party resources and no web fonts.
- **Logging:** JSON lines with route templates (`/s/[token]`), event names, enum values,
  HTTP status, problem `code` and the Core's `request_id` only. Never tokens, cookies, raw
  paths, URLs or bodies. Dev-server request and Server Function logging is disabled
  because it would print `/s/<token>` and action arguments.
- **Core calls** (`src/lib/core-client.ts`): `Authorization: Bearer <client token>`,
  `cache: "no-store"`, `redirect: "error"`, timeouts of 5 s (read), 10 s (start) and 20 s
  (complete), and problem+json parsed into a typed `CoreApiError`. If `complete` times out,
  the Core still finishes in the background; the action reports that the service could not
  be reached and re-renders, so the page shows the real status (`processing` until the
  Core finishes).

## Deployment requirements

- Terminate TLS at the edge and set an `https` `TRUVIA_VERIFY_BASE_URL` in production.
- The edge must forward the public host in `Host` or `X-Forwarded-Host`: Next's Server
  Actions compare it with `Origin` and reject mismatches. Leave
  `experimental.serverActions.allowedOrigins` unset (or the exact public host, never a
  wildcard). It is frozen at build time.
- The edge must mask `/s/*` paths in its access logs: they contain client tokens.
- Running more than one replica needs the same `NEXT_SERVER_ACTIONS_ENCRYPTION_KEY` at
  **build** time for every instance.

## Docker

```bash
docker build -t truvia-verify:local .
docker run --rm -p 127.0.0.1:3001:3001 --add-host=host.docker.internal:host-gateway \
  -e TRUVIA_API_URL=http://host.docker.internal:8080 \
  -e TRUVIA_VERIFY_BASE_URL=http://localhost:3001 \
  truvia-verify:local
```

Multi-stage `node:26-alpine` build: `npm ci`, `next build`, then the standalone server
running as the non-root `node` user with `HOSTNAME=0.0.0.0`, `PORT=3001`, a writable
`.next/cache` only, and a `HEALTHCHECK` that fetches `/api/health`.

## Tests

Vitest with jsdom for components and the node environment for route handlers, actions,
the Core client and the proxy. The Core is mocked with a stubbed `fetch`; `next/headers`,
`next/cache` and `next/navigation` are mocked where a request scope or router is needed.
Async Server Components are tested by awaiting them and rendering the result.
