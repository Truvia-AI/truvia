// @vitest-environment node
import { describe, expect, it } from "vitest";
import { GET } from "@/app/api/health/route";
import packageJson from "../../../../package.json";

describe("GET /api/health", () => {
  it("returns 200 with status, service and version, uncached", async () => {
    const response = GET();

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      status: "ok",
      service: "verify",
      version: packageJson.version,
    });
  });
});
