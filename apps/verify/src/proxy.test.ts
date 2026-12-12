// @vitest-environment node
import { unstable_doesMiddlewareMatch } from "next/experimental/testing/server";
import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import { config, proxy } from "@/proxy";

const NONCE_IN_SCRIPT_SRC = /script-src 'self' 'nonce-([A-Za-z0-9+/_-]+={0,2})' 'strict-dynamic'/;

function run(path = "/session/4fb1027a8dce1a75") {
  return proxy(new NextRequest(`http://localhost:3001${path}`));
}

describe("proxy", () => {
  it("sets a nonce CSP on the response", () => {
    const csp = run().headers.get("content-security-policy") ?? "";

    expect(csp).toMatch(NONCE_IN_SCRIPT_SRC);
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("form-action 'self'");
  });

  it("forwards the same policy and nonce on the request so Next stamps its scripts", () => {
    const response = run();
    const csp = response.headers.get("content-security-policy") ?? "";
    const nonce = NONCE_IN_SCRIPT_SRC.exec(csp)?.[1];

    // NextResponse.next({ request: { headers } }) encodes request overrides this way.
    expect(response.headers.get("x-middleware-request-content-security-policy")).toBe(csp);
    expect(response.headers.get("x-middleware-request-x-nonce")).toBe(nonce);
  });

  it("uses a fresh nonce for every request", () => {
    const first = run().headers.get("content-security-policy");
    const second = run().headers.get("content-security-policy");
    expect(first).not.toBe(second);
  });
});

describe("proxy matcher", () => {
  it.each(["/session/4fb1027a8dce1a75", "/session", "/s/tvcs_x", "/invalid", "/"])(
    "runs on %s, so the page gets a nonce CSP",
    (path) => {
      expect(unstable_doesMiddlewareMatch({ config, url: path })).toBe(true);
    },
  );

  it.each(["/api/health", "/_next/static/chunks/a.js"])("skips %s", (path) => {
    expect(unstable_doesMiddlewareMatch({ config, url: path })).toBe(false);
  });
});
