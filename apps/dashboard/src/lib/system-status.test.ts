// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { EnvError } from "@/lib/env";
import { loadSystemStatus } from "@/lib/system-status";

const READY = {
  status: "ok",
  service: "core-api",
  version: "0.1.0",
  checks: { postgres: { status: "ok", critical: true, latency_ms: 3 } },
};

let fetchMock: MockInstance<typeof fetch>;

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", "http://core-api.test:8080");
  fetchMock = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected fetch"));
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("loadSystemStatus", () => {
  it("returns the readiness payload", async () => {
    fetchMock.mockResolvedValue(Response.json(READY));

    await expect(loadSystemStatus()).resolves.toEqual({ kind: "ready", readiness: READY });
  });

  it("turns a failed connection into the unreachable state", async () => {
    fetchMock.mockRejectedValue(new TypeError("fetch failed"));

    await expect(loadSystemStatus()).resolves.toEqual({ kind: "unreachable", reason: "unreachable" });
  });

  it("turns a Core API error into the error state", async () => {
    fetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({ code: "rate_limited", status: 429, request_id: "req_0123456789abcdef" }),
        { status: 429, headers: { "content-type": "application/problem+json" } },
      ),
    );

    await expect(loadSystemStatus()).resolves.toEqual({
      kind: "error",
      status: 429,
      code: "rate_limited",
      requestId: "req_0123456789abcdef",
    });
  });

  it("lets unexpected errors propagate", async () => {
    vi.stubEnv("TRUVIA_API_URL", undefined);

    await expect(loadSystemStatus()).rejects.toBeInstanceOf(EnvError);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
