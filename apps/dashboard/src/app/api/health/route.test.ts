// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import packageJson from "../../../../package.json";
import { dynamic, GET } from "@/app/api/health/route";

describe("GET /api/health", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("reports liveness with the service name and version", async () => {
    const res = GET();

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/^application\/json/);
    expect(await res.json()).toEqual({
      status: "ok",
      service: "dashboard",
      version: packageJson.version,
    });
  });

  it("is rendered per request and never cached", () => {
    expect(dynamic).toBe("force-dynamic");
    expect(GET().headers.get("cache-control")).toBe("no-store");
  });

  it("does not depend on the Core API or its configuration", () => {
    vi.stubEnv("TRUVIA_API_URL", undefined);
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected fetch"));

    expect(GET().status).toBe(200);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
