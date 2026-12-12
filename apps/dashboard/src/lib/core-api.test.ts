// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import {
  CORE_API_TIMEOUT_MS,
  CoreApiError,
  CoreApiUnreachableError,
  getReadiness,
  type Readiness,
} from "@/lib/core-api";

// The example payload from docs/api/v1.md.
const DEGRADED: Readiness = {
  status: "degraded",
  service: "core-api",
  version: "0.1.0",
  checks: {
    postgres: { status: "ok", critical: true, latency_ms: 2 },
    redis: { status: "ok", critical: false, latency_ms: 1 },
    inference: { status: "unavailable", critical: false, latency_ms: null, error: "unreachable" },
  },
};

const REQUEST_ID = "req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c";

function jsonResponse(body: unknown, status = 200, contentType = "application/json"): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": contentType, "x-request-id": REQUEST_ID },
  });
}

function problemResponse(status: number, problem: Record<string, unknown>): Response {
  return jsonResponse(problem, status, "application/problem+json; charset=utf-8");
}

/** Resolves with what getReadiness() rejected with, and fails if it resolved. */
function readinessFailure(): Promise<unknown> {
  return getReadiness().then(
    () => {
      throw new Error("expected getReadiness() to fail");
    },
    (error: unknown) => error,
  );
}

let fetchMock: MockInstance<typeof fetch>;
let consoleError: MockInstance<typeof console.error>;

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", "http://core-api.test:8080");
  // Each test stubs its own answer; nothing ever reaches the network.
  fetchMock = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected fetch"));
  consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("getReadiness() success", () => {
  it("returns the typed readiness payload", async () => {
    fetchMock.mockResolvedValue(jsonResponse(DEGRADED));

    await expect(getReadiness()).resolves.toEqual(DEGRADED);
    expect(consoleError).not.toHaveBeenCalled();
  });

  it("calls GET /health/ready uncached and with a timeout", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    fetchMock.mockResolvedValue(jsonResponse(DEGRADED));

    await getReadiness();

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0] ?? [];
    expect(String(url)).toBe("http://core-api.test:8080/health/ready");
    expect(init).toMatchObject({ method: "GET", cache: "no-store", redirect: "manual" });
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    expect(timeout).toHaveBeenCalledWith(CORE_API_TIMEOUT_MS);
  });

  it("keeps a base path from TRUVIA_API_URL", async () => {
    vi.stubEnv("TRUVIA_API_URL", "http://gateway.test/core/");
    fetchMock.mockResolvedValue(jsonResponse(DEGRADED));

    await getReadiness();

    expect(String(fetchMock.mock.calls[0]?.[0])).toBe("http://gateway.test/core/health/ready");
  });

  it("returns the payload of a 503, where a critical dependency is down", async () => {
    const unavailable: Readiness = {
      ...DEGRADED,
      status: "unavailable",
      checks: {
        ...DEGRADED.checks,
        postgres: { status: "unavailable", critical: true, latency_ms: null, error: "timeout" },
      },
    };
    fetchMock.mockResolvedValue(jsonResponse(unavailable, 503));

    await expect(getReadiness()).resolves.toEqual(unavailable);
  });

  it("ignores unknown fields and keeps unknown enum values", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse({
        ...DEGRADED,
        status: "maintenance",
        uptime_seconds: 12,
        checks: {
          ...DEGRADED.checks,
          inference: { status: "ok", critical: false, latency_ms: 4, detectors: 0, region: "x" },
        },
      }),
    );

    const readiness = await getReadiness();

    expect(readiness.status).toBe("maintenance");
    expect(readiness).not.toHaveProperty("uptime_seconds");
    expect(readiness.checks.inference).toEqual({
      status: "ok",
      critical: false,
      latency_ms: 4,
      detectors: 0,
    });
  });
});

describe("getReadiness() when the Core API answers with an error", () => {
  it("throws a CoreApiError with the problem code and request id", async () => {
    fetchMock.mockResolvedValue(
      problemResponse(500, {
        type: "urn:truvia:problem:internal_error",
        title: "Internal error",
        status: 500,
        code: "internal_error",
        detail: "An unexpected error occurred.",
        request_id: "req_00000000000000000000000000000001",
      }),
    );

    const error = await readinessFailure();

    expect(error).toBeInstanceOf(CoreApiError);
    expect(error).toMatchObject({
      status: 500,
      code: "internal_error",
      requestId: "req_00000000000000000000000000000001",
    });
  });

  it("treats a problem+json body as an error even with a 503 status", async () => {
    fetchMock.mockResolvedValue(
      problemResponse(503, { code: "service_unavailable", status: 503, title: "Unavailable" }),
    );

    const error = await readinessFailure();

    // No request_id in the body: the X-Request-Id header is used instead.
    expect(error).toMatchObject({ status: 503, code: "service_unavailable", requestId: REQUEST_ID });
  });

  it.each([
    ["an HTML error page", () => new Response("<h1>Bad gateway</h1>", { status: 502 })],
    ["a payload that is not readiness", () => jsonResponse({ status: "ok" })],
    ["malformed JSON", () => new Response("{", { status: 200 })],
    ["a redirect", () => new Response(null, { status: 302, headers: { location: "/elsewhere" } })],
    ["a problem without a valid code", () => problemResponse(500, { code: "Not A Code" })],
    ["a readiness payload with an unexpected status", () => jsonResponse(DEGRADED, 404)],
  ])("reports %s as bad_response", async (_label, response) => {
    const res = response();
    fetchMock.mockResolvedValue(res);

    const error = await readinessFailure();

    expect(error).toBeInstanceOf(CoreApiError);
    expect(error).toMatchObject({ status: res.status, code: "bad_response" });
  });

  it("drops a request id that is not a valid Truvia request id", async () => {
    fetchMock.mockResolvedValue(
      new Response("oops", { status: 500, headers: { "x-request-id": "<script>alert(1)</script>" } }),
    );

    await expect(readinessFailure()).resolves.toMatchObject({ requestId: null });
  });

  it("logs the failure with log-safe fields only", async () => {
    fetchMock.mockResolvedValue(
      new Response("<p>internal page body</p>", {
        status: 502,
        headers: { "content-type": "text/html", "x-request-id": REQUEST_ID },
      }),
    );

    await readinessFailure();

    expect(consoleError).toHaveBeenCalledOnce();
    const line = String(consoleError.mock.calls[0]?.[0]);
    expect(JSON.parse(line)).toEqual({
      level: "error",
      service: "dashboard",
      event: "core_api_error",
      operation: "getReadiness",
      status: 502,
      code: "bad_response",
      request_id: REQUEST_ID,
    });
    expect(line).not.toContain("core-api.test");
    expect(line).not.toContain("internal page body");
  });
});

describe("getReadiness() when the Core API does not answer", () => {
  it("reports a timeout when no response arrives in time", async () => {
    // Stand-in for AbortSignal.timeout(CORE_API_TIMEOUT_MS) once the deadline has passed.
    vi.spyOn(AbortSignal, "timeout").mockReturnValue(
      AbortSignal.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")),
    );
    // Like the real fetch: never answers on its own, rejects with the signal's reason.
    fetchMock.mockImplementation(
      (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          const signal = init?.signal;
          if (signal?.aborted) reject(signal.reason);
          signal?.addEventListener("abort", () => reject(signal.reason));
        }),
    );

    const error = await readinessFailure();

    expect(error).toBeInstanceOf(CoreApiUnreachableError);
    expect(error).toMatchObject({ reason: "timeout" });
  });

  it("reports a timeout while the body is still arriving", async () => {
    const stalledBody = new ReadableStream({
      start(controller) {
        controller.error(new DOMException("The operation was aborted due to timeout", "TimeoutError"));
      },
    });
    fetchMock.mockResolvedValue(new Response(stalledBody, { status: 200 }));

    await expect(readinessFailure()).resolves.toMatchObject({ reason: "timeout" });
  });

  it("reports unreachable when the connection fails", async () => {
    fetchMock.mockRejectedValue(
      new TypeError("fetch failed", { cause: new Error("connect ECONNREFUSED 10.0.0.7:8080") }),
    );

    const error = await readinessFailure();

    expect(error).toBeInstanceOf(CoreApiUnreachableError);
    expect(error).toMatchObject({ reason: "unreachable" });
    expect(JSON.parse(String(consoleError.mock.calls[0]?.[0]))).toEqual({
      level: "error",
      service: "dashboard",
      event: "core_api_unreachable",
      operation: "getReadiness",
      reason: "unreachable",
    });
  });

  it("does not swallow errors that are not transport failures", async () => {
    // For example the control-flow errors Next.js throws from fetch during prerendering.
    const internal = new Error("framework control flow");
    fetchMock.mockRejectedValue(internal);

    await expect(getReadiness()).rejects.toBe(internal);
  });
});
