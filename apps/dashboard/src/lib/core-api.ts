import "server-only";
import { z } from "zod";
import { serverEnv } from "@/lib/env";

/*
 * Typed server-side client for the internal Core API (backend-for-frontend, architecture
 * §2). Every call is uncached and bounded by a timeout, and fails with one of two errors:
 *
 * - CoreApiError: the Core API answered, with a problem+json error or with a response
 *   that breaks the contract;
 * - CoreApiUnreachableError: no answer at all (connection failure or timeout).
 *
 * Logs carry operation names, statuses, codes and request ids only: never URLs, paths,
 * credentials or bodies (architecture §10).
 */

/** Budget for one call, including reading the response body. */
export const CORE_API_TIMEOUT_MS = 5_000;

// GET /health/ready (docs/api/v1.md). Tolerant reader: unknown fields are dropped, and
// enum-like fields stay strings because v1 enums are open.
const DependencyCheckSchema = z.object({
  /** `ok` or `unavailable`; other values may appear. */
  status: z.string(),
  critical: z.boolean(),
  latency_ms: z.number().nonnegative().nullable(),
  /** Why the check failed: `unreachable`, `unauthenticated`, `timeout`, `bad_response`, … */
  error: z.string().nullish(),
  /** Inference only: the number of registered detectors, when the check succeeds. */
  detectors: z.number().int().nonnegative().nullish(),
});

const ReadinessSchema = z.object({
  /** `ok`, `degraded` (only non-critical checks fail) or `unavailable` (HTTP 503); open. */
  status: z.string(),
  service: z.string(),
  version: z.string(),
  /** Keyed by dependency: `postgres`, `redis` and `inference` today. */
  checks: z.record(z.string(), DependencyCheckSchema),
});

export type DependencyCheck = z.infer<typeof DependencyCheckSchema>;
export type Readiness = z.infer<typeof ReadinessSchema>;

// RFC 9457 problem details (architecture §11): only the fields the dashboard uses.
const ProblemSchema = z.object({
  code: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
  request_id: z.string().optional().catch(undefined),
});

/** Truvia request ids look like `req_…`; any other value is neither shown nor logged. */
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

/** The Core API answered, but with an error or with a response that breaks the contract. */
export class CoreApiError extends Error {
  readonly status: number;
  /** The problem `code` (architecture §11), or `bad_response` when the answer is unusable. */
  readonly code: string;
  /** Correlates this failure with the Core API's logs. */
  readonly requestId: string | null;

  constructor(status: number, code: string, requestId: string | null) {
    super(`Core API responded with HTTP ${status} (${code})`);
    this.name = "CoreApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export type UnreachableReason = "unreachable" | "timeout";

/** No HTTP response: the connection failed, or the Core API did not answer in time. */
export class CoreApiUnreachableError extends Error {
  readonly reason: UnreachableReason;

  constructor(reason: UnreachableReason, options?: ErrorOptions) {
    super(
      reason === "timeout"
        ? `Core API did not respond within ${CORE_API_TIMEOUT_MS} ms`
        : "Core API is unreachable",
      options,
    );
    this.name = "CoreApiUnreachableError";
    this.reason = reason;
  }
}

/**
 * GET /health/ready. A 503 that carries a readiness body is a valid answer (a critical
 * dependency is down), not an error.
 */
export async function getReadiness(): Promise<Readiness> {
  const operation = "getReadiness";
  const res = await coreGet(operation, "/health/ready");
  if (!isProblem(res) && (res.status === 200 || res.status === 503)) {
    const parsed = ReadinessSchema.safeParse(parseJson(res.body));
    if (parsed.success) return parsed.data;
  }
  throw failure(operation, res);
}

type CoreResponse = { status: number; headers: Headers; body: string };

async function coreGet(operation: string, path: `/${string}`): Promise<CoreResponse> {
  const url = coreUrl(serverEnv().TRUVIA_API_URL, path);
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json, application/problem+json" },
      cache: "no-store",
      // The Core API never redirects; a 3xx is reported as a bad response.
      redirect: "manual",
      signal: AbortSignal.timeout(CORE_API_TIMEOUT_MS),
    });
    // Read the body inside the try block: the timeout covers it too.
    return { status: res.status, headers: res.headers, body: await res.text() };
  } catch (error) {
    // AbortSignal.timeout() rejects with a DOMException named TimeoutError, and network
    // failures reject with a TypeError. Anything else (including Next.js' internal
    // control-flow errors) is not ours to swallow. Error messages are never logged: they
    // can contain the URL.
    const reason = transportFailure(error);
    if (reason === null) throw error;
    log({ event: "core_api_unreachable", operation, reason });
    throw new CoreApiUnreachableError(reason, { cause: error });
  }
}

function transportFailure(error: unknown): UnreachableReason | null {
  if (error instanceof Error && error.name === "TimeoutError") return "timeout";
  if (error instanceof TypeError) return "unreachable";
  return null;
}

function failure(operation: string, res: CoreResponse): CoreApiError {
  const problem = isProblem(res) ? ProblemSchema.safeParse(parseJson(res.body)) : undefined;
  const code = problem?.success ? problem.data.code : "bad_response";
  const requestId =
    validRequestId(problem?.success ? problem.data.request_id : undefined) ??
    validRequestId(res.headers.get("x-request-id"));
  log({ event: "core_api_error", operation, status: res.status, code, request_id: requestId });
  return new CoreApiError(res.status, code, requestId);
}

/** Appends `path` to the base URL, keeping any base path (for example behind a proxy). */
function coreUrl(base: string, path: `/${string}`): URL {
  const url = new URL(base);
  url.pathname = `${url.pathname.replace(/\/+$/, "")}${path}`;
  return url;
}

function isProblem(res: CoreResponse): boolean {
  const mediaType = res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
  return mediaType === "application/problem+json";
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function validRequestId(value: string | null | undefined): string | null {
  return value && REQUEST_ID_PATTERN.test(value) ? value : null;
}

type LogFields = { event: string; operation: string } & Record<string, string | number | null>;

/** One JSON line per failed call, restricted to the log-safe fields of architecture §10. */
function log(fields: LogFields): void {
  console.error(JSON.stringify({ level: "error", service: "dashboard", ...fields }));
}
