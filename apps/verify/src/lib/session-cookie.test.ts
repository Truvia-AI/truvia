// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  FALLBACK_LIFETIME_SECONDS,
  cookieValues,
  deriveSessionCookie,
  fallbackLifetime,
  isSessionBind,
  lifetimeUntil,
  sessionPath,
  sessionSetCookie,
} from "@/lib/session-cookie";

describe("deriveSessionCookie", () => {
  it("gives a __Secure- cookie with Secure for an https origin", () => {
    expect(deriveSessionCookie("https://verify.example.com")).toEqual({
      ok: true,
      cookie: { name: "__Secure-truvia_cs", secure: true },
    });
  });

  it("accepts an https origin with a port or a trailing slash", () => {
    expect(deriveSessionCookie("https://verify.example.com:8443/")).toEqual({
      ok: true,
      cookie: { name: "__Secure-truvia_cs", secure: true },
    });
  });

  it.each(["http://localhost:3001", "http://127.0.0.1:3001", "http://[::1]:3001", "http://LOCALHOST"])(
    "gives truvia_cs without Secure for plain http on loopback (%s)",
    (value) => {
      expect(deriveSessionCookie(value)).toEqual({
        ok: true,
        cookie: { name: "truvia_cs", secure: false },
      });
    },
  );

  it.each([
    ["plain http on a public host", "http://verify.example.com"],
    ["plain http on a look-alike host", "http://localhost.example.com"],
    ["plain http on another loopback address", "http://127.0.0.2:3001"],
    ["plain http on a trailing-dot host", "http://localhost.:3001"],
    ["another scheme", "ftp://localhost"],
    ["a relative URL", "/verify"],
    ["garbage", "not a url"],
    ["an empty string", ""],
    ["a path", "https://example.com/verify"],
    ["a query", "https://verify.example.com/?a=1"],
    ["an empty query", "https://verify.example.com/?"],
    ["a fragment", "https://verify.example.com/#x"],
    ["an empty fragment", "https://verify.example.com/#"],
    ["credentials", "https://user:secret@verify.example.com"],
  ])("rejects %s", (_name, value) => {
    expect(deriveSessionCookie(value).ok).toBe(false);
  });

  it("never echoes the input in the reason", () => {
    const result = deriveSessionCookie("https://user:hunter2@verify.example.com");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).not.toMatch(/hunter2|verify\.example\.com/);
  });
});

const BIND = "4fb1027a8dce1a75";
const TOKEN = "tvcs_jbyXsAQ2QEsriPIWfXKyBUaJH20OeZGSyxKCptx0uJ0";

describe("isSessionBind", () => {
  it("accepts 16 lowercase hex characters", () => {
    expect(isSessionBind(BIND)).toBe(true);
  });

  it.each([
    ["uppercase", BIND.toUpperCase()],
    ["15 characters", BIND.slice(1)],
    ["17 characters", `${BIND}0`],
    ["padding", ` ${BIND}`],
    ["non-hex", "g".repeat(16)],
    ["empty", ""],
    ["a non-string", 42],
  ])("rejects %s", (_name, value) => {
    expect(isSessionBind(value)).toBe(false);
  });
});

describe("sessionPath", () => {
  it("is the tab's session route", () => {
    expect(sessionPath(BIND)).toBe(`/session/${BIND}`);
  });
});

describe("lifetimeUntil", () => {
  const expiresAt = new Date("2030-01-01T00:30:00Z");

  it("gives Expires = expires_at and Max-Age = whole seconds left", () => {
    expect(lifetimeUntil(expiresAt, new Date("2030-01-01T00:00:00Z"))).toEqual({
      expires: expiresAt,
      maxAge: 1800,
    });
  });

  it("rounds a partial second down", () => {
    expect(lifetimeUntil(expiresAt, new Date("2030-01-01T00:00:00.400Z")).maxAge).toBe(1799);
  });

  it("floors Max-Age at 0 when expires_at has passed", () => {
    expect(lifetimeUntil(expiresAt, new Date("2030-01-01T01:00:00Z")).maxAge).toBe(0);
  });
});

describe("fallbackLifetime", () => {
  it("lasts the longest session TTL (86 400 s) from now", () => {
    expect(FALLBACK_LIFETIME_SECONDS).toBe(86_400);
    expect(fallbackLifetime(new Date("2030-01-01T00:00:00Z"))).toEqual({
      expires: new Date("2030-01-02T00:00:00Z"),
      maxAge: 86_400,
    });
  });
});

describe("sessionSetCookie", () => {
  const lifetime = { expires: new Date("2030-01-01T00:30:00Z"), maxAge: 1800 };

  it("is HttpOnly, SameSite=Lax, scoped to /session/<bind>, Secure on https, with Expires and Max-Age", () => {
    expect(sessionSetCookie({ name: "__Secure-truvia_cs", secure: true }, TOKEN, BIND, lifetime)).toBe(
      `__Secure-truvia_cs=${TOKEN}; Path=/session/${BIND}; Expires=Tue, 01 Jan 2030 00:30:00 GMT; ` +
        "Max-Age=1800; Secure; HttpOnly; SameSite=Lax",
    );
  });

  it("omits Secure for plain-http loopback and never sets a Domain", () => {
    const header = sessionSetCookie({ name: "truvia_cs", secure: false }, TOKEN, BIND, lifetime);
    expect(header).toBe(
      `truvia_cs=${TOKEN}; Path=/session/${BIND}; Expires=Tue, 01 Jan 2030 00:30:00 GMT; ` +
        "Max-Age=1800; HttpOnly; SameSite=Lax",
    );
    expect(header).not.toMatch(/Domain|Secure/i);
  });

  it("refuses a value or bind that could inject attributes", () => {
    const cookie = { name: "truvia_cs", secure: false } as const;
    expect(() => sessionSetCookie(cookie, `${TOKEN}; Path=/`, BIND, lifetime)).toThrow();
    expect(() => sessionSetCookie(cookie, TOKEN, "../x; Domain=evil", lifetime)).toThrow();
  });
});

describe("cookieValues", () => {
  it("returns every value sent under the name, in header order", () => {
    expect(cookieValues("a=1; truvia_cs=one; b=2;truvia_cs=two", "truvia_cs")).toEqual(["one", "two"]);
  });

  it("matches the name exactly", () => {
    expect(cookieValues("xtruvia_cs=1; truvia_csx=2; Truvia_cs=3; truvia_cs=4", "truvia_cs")).toEqual(["4"]);
  });

  it("returns nothing for a missing or empty header", () => {
    expect(cookieValues(null, "truvia_cs")).toEqual([]);
    expect(cookieValues("", "truvia_cs")).toEqual([]);
  });

  it("keeps '=' inside a value and trims spaces around pairs", () => {
    expect(cookieValues("  truvia_cs=a=b  ;  other=1", "truvia_cs")).toEqual(["a=b"]);
  });
});
