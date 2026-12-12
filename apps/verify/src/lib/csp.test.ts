// @vitest-environment node
import { describe, expect, it } from "vitest";
import { buildCsp, generateNonce } from "@/lib/csp";

// The pattern Next uses to extract the nonce from the request CSP header.
const NEXT_NONCE_SOURCE = /^'nonce-([A-Za-z0-9+/_-]+={0,2})'$/;

function directives(csp: string): Map<string, string> {
  return new Map(
    csp.split("; ").map((directive) => {
      const [name, ...sources] = directive.split(" ");
      return [name, sources.join(" ")];
    }),
  );
}

describe("generateNonce", () => {
  it("generates unique nonces Next can parse", () => {
    const nonce = generateNonce();
    expect(nonce).not.toBe(generateNonce());
    expect(`'nonce-${nonce}'`).toMatch(NEXT_NONCE_SOURCE);
  });
});

describe("buildCsp", () => {
  it("is exactly the production policy", () => {
    expect(directives(buildCsp("abc123==", false))).toEqual(
      new Map([
        ["default-src", "'self'"],
        ["script-src", "'self' 'nonce-abc123==' 'strict-dynamic'"],
        ["style-src", "'self' 'nonce-abc123=='"],
        ["img-src", "'self' data:"],
        ["connect-src", "'self'"],
        ["frame-ancestors", "'none'"],
        ["base-uri", "'none'"],
        ["form-action", "'self'"],
        ["object-src", "'none'"],
      ]),
    );
  });

  it("allows no third-party origins and no unsafe sources in production", () => {
    const csp = buildCsp("abc123==", false);
    expect(csp).not.toMatch(/https?:|\*|unsafe-/);
  });

  it("relaxes only what next dev needs", () => {
    const dev = directives(buildCsp("abc123==", true));
    expect(dev.get("script-src")).toBe("'self' 'nonce-abc123==' 'strict-dynamic' 'unsafe-eval'");
    expect(dev.get("style-src")).toBe("'self' 'unsafe-inline'");
    expect(dev.get("frame-ancestors")).toBe("'none'");
  });
});
