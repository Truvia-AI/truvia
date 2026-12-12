// @vitest-environment node
import { modifyRouteRegex } from "next/dist/lib/redirect-status";
import { getPathMatch } from "next/dist/shared/lib/router/utils/path-match";
import { describe, expect, it } from "vitest";
import nextConfig from "../next.config";

async function headerRules() {
  return (await nextConfig.headers?.()) ?? [];
}

/**
 * Header values Next would send for a path. The matcher is built the way Next builds
 * custom header routes at runtime (`buildCustomRoute` in next/dist/server/lib/router-utils/
 * filesystem.js), so this follows Next's own `source` semantics.
 */
async function headersFor(path: string): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  for (const rule of await headerRules()) {
    const match = getPathMatch(rule.source, {
      strict: true,
      removeUnnamedParams: true,
      regexModifier: (regex) => modifyRouteRegex(regex),
    });
    if (match(path) === false) continue;
    for (const { key, value } of rule.headers) result[key] = value;
  }
  return result;
}

const SECURITY_HEADERS = {
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex",
  "X-Content-Type-Options": "nosniff",
  "Permissions-Policy": "camera=(self), microphone=(self)",
};

describe("next.config.ts headers", () => {
  it.each(["/", "/session", "/session/4fb1027a8dce1a75", "/invalid", "/s/tvcs_x", "/api/health", "/robots.txt", "/missing/page"])(
    "sends the security headers and no-store on %s",
    async (path) => {
      expect(await headersFor(path)).toEqual({ ...SECURITY_HEADERS, "Cache-Control": "no-store" });
    },
  );

  it("leaves hashed build assets cacheable but still hardened", async () => {
    const headers = await headersFor("/_next/static/chunks/0abc123.js");
    expect(headers).toEqual(SECURITY_HEADERS);
    expect(headers).not.toHaveProperty("Cache-Control");
  });
});

describe("next.config.ts options", () => {
  it("builds a standalone server without the X-Powered-By header", () => {
    expect(nextConfig.output).toBe("standalone");
    expect(nextConfig.poweredByHeader).toBe(false);
  });

  it("keeps raw request paths and Server Function arguments out of dev logs", () => {
    expect(nextConfig.logging).toEqual({ incomingRequests: false, serverFunctions: false });
  });
});
