# Truvia dashboard

Customer-facing Next.js app (port 3000) for projects, API keys, policies and sessions
(see [architecture §4.3](../../docs/architecture.md#43-dashboard-nextjs)). The foundation
provides the app shell, a typed server-side Core API client, environment validation,
security headers, a health route and a live **system status** panel.

Dashboard sign-in is the next milestone, so the resource pages show honest empty states:
the dashboard has no access to tenant data yet. Until then, `make bootstrap` creates a
tenant, a project and an API key, and [`docs/api/v1.md`](../../docs/api/v1.md) describes
the API.

## Configuration

| Variable | Required | Notes |
|---|---|---|
| `TRUVIA_API_URL` | yes | Internal base URL of the Core API, for example `http://localhost:8080` (host) or `http://core-api:8080` (Compose). Server-side only; absolute `http(s)`, without credentials, query or fragment. |

The server validates its environment at startup (`src/instrumentation.ts`) and exits with
status 1 and a message naming the variable if it is missing or invalid. `next build` needs
no environment: routes that call the Core API render per request.

## Commands

```bash
npm ci                                            # install exactly what package-lock.json pins
TRUVIA_API_URL=http://localhost:8080 npm run dev  # http://localhost:3000
npm run lint                                      # ESLint, zero warnings allowed
npm run typecheck                                 # next typegen && tsc --noEmit
npm test                                          # Vitest + Testing Library
npm run build                                     # standalone production build
```

Docker: `docker build -t truvia-dashboard apps/dashboard`, then run it with
`-e TRUVIA_API_URL=…`. The image runs as the non-root `node` user, and its `HEALTHCHECK`
probes `GET /api/health`.

## Layout

| Path | Purpose |
|---|---|
| `src/app/page.tsx` | Overview: system status from the Core API's `GET /health/ready`, rendered per request |
| `src/app/{projects,api-keys,policies,sessions}` | Empty states until dashboard sign-in exists |
| `src/app/api/health/route.ts` | Liveness: `{"status":"ok","service":"dashboard","version":…}`, `Cache-Control: no-store` |
| `src/lib/env.ts` | zod-validated server environment (server-only) |
| `src/lib/core-api.ts` | Typed Core API client: uncached, 5 s timeout, problem+json errors as `CoreApiError`, no answer as `CoreApiUnreachableError` |
| `src/lib/system-status.ts` | Maps readiness and its failures to what the status panel shows |
| `next.config.ts` | Standalone output and static security headers |

The Core API is called only from server code, so no Truvia secret or internal URL reaches
the browser. Logs name operations, statuses, problem codes and request ids, never URLs,
credentials or bodies.
