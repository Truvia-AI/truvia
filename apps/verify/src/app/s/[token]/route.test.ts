// @vitest-environment node
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { GET } from "@/app/s/[token]/route";
import {
  BIND_A,
  BIND_B,
  CORE_URL,
  TOKEN_A,
  TOKEN_B,
  clientSessionBody,
  jsonResponse,
  problemResponse,
} from "@/test/fixtures";

let fetchMock: MockInstance<typeof fetch>;
let logged: string[];

function call(token: string) {
  return GET(new NextRequest(`http://localhost:3001/s/${encodeURIComponent(token)}`), {
    params: Promise.resolve({ token }),
  });
}

function expectNoStoreNoReferrer(response: Response) {
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(response.headers.get("referrer-policy")).toBe("no-referrer");
}

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", CORE_URL);
  vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
  fetchMock = vi.spyOn(globalThis, "fetch");
  logged = [];
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      logged.push(args.map(String).join(" "));
    });
  }
});

afterEach(() => {
  vi.useRealTimers();
  // Whatever happened, no log line may carry the token or the raw path.
  for (const line of logged) {
    expect(line).not.toContain(TOKEN_A);
    expect(line).not.toContain("/s/tvcs");
  }
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const CORE_DATE = { date: "Tue, 01 Jan 2030 00:00:00 GMT" };

/** The response's single Set-Cookie header. */
function setCookieOf(response: Response): string {
  const all = response.headers.getSetCookie();
  expect(all).toHaveLength(1);
  return all[0];
}

describe("GET /s/[token]", () => {
  it("validates the token with the Core, sets a cookie for its session path and 303s there", async () => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(), 200, CORE_DATE));

    const response = await call(TOKEN_A);

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`/session/${BIND_A}`);
    expectNoStoreNoReferrer(response);
    expect(await response.text()).toBe("");

    expect(fetchMock).toHaveBeenCalledOnce();
    const [input, init] = fetchMock.mock.calls[0];
    expect(String(input)).toBe(`${CORE_URL}/v1/client/session`);
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN_A}`);

    expect(setCookieOf(response)).toBe(
      `truvia_cs=${TOKEN_A}; Path=/session/${BIND_A}; Expires=Tue, 01 Jan 2030 00:30:00 GMT; ` +
        "Max-Age=1800; HttpOnly; SameSite=Lax",
    );
  });

  it("scopes each session's cookie to its own path", async () => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(), 200, CORE_DATE));

    const response = await call(TOKEN_B);

    expect(response.headers.get("location")).toBe(`/session/${BIND_B}`);
    expect(setCookieOf(response)).toMatch(new RegExp(`^truvia_cs=${TOKEN_B}; Path=/session/${BIND_B};`));
  });

  it("measures Max-Age against the server clock when the Core sends no Date", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2030-01-01T00:20:00.250Z"));
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody()));

    const setCookie = setCookieOf(await call(TOKEN_A));

    expect(setCookie).toContain("; Max-Age=599;");
    expect(setCookie).toContain("; Expires=Tue, 01 Jan 2030 00:30:00 GMT;");
  });

  it("prefers the Core's Date over the server clock", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2030-01-01T00:29:00Z"));
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(), 200, CORE_DATE));

    expect(setCookieOf(await call(TOKEN_A))).toContain("; Max-Age=1800;");
  });

  it("floors Max-Age at 0", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(clientSessionBody(), 200, { date: "Tue, 01 Jan 2030 01:00:00 GMT" }),
    );

    expect(setCookieOf(await call(TOKEN_A))).toContain("; Max-Age=0;");
  });

  it("uses a Secure __Secure- cookie, still path-scoped, when the public origin is https", async () => {
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(), 200, CORE_DATE));

    const response = await call(TOKEN_A);

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe(`/session/${BIND_A}`);
    const setCookie = setCookieOf(response);
    expect(setCookie.startsWith(`__Secure-truvia_cs=${TOKEN_A}; Path=/session/${BIND_A};`)).toBe(true);
    expect(setCookie).toContain("; Secure;");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).not.toMatch(/Domain/i);
  });

  it.each([
    ["garbage", "not-a-token"],
    ["too short", "tvcs_short"],
    ["too long", `${TOKEN_A}x`],
    ["an API key", `tvsk_test_${"a".repeat(43)}`],
    ["a non-base62 character", `${TOKEN_A.slice(0, -1)}!`],
  ])("303s %s to /invalid without calling the Core", async (_name, token) => {
    const response = await call(token);

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/invalid");
    expectNoStoreNoReferrer(response);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("303s to /invalid when the Core answers 401", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));

    const response = await call(TOKEN_A);

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/invalid");
    expectNoStoreNoReferrer(response);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([
    ["a 503", () => fetchMock.mockResolvedValue(problemResponse(503, "service_unavailable"))],
    ["a 429", () => fetchMock.mockResolvedValue(problemResponse(429, "rate_limited"))],
    ["an unexpected status", () => fetchMock.mockResolvedValue(problemResponse(400, "bad_request"))],
    ["a network error", () => fetchMock.mockRejectedValue(new TypeError("fetch failed"))],
    ["a malformed body", () => fetchMock.mockResolvedValue(jsonResponse({ object: "client_session" }))],
  ])(
    "on %s, keeps the token for 24 h and 303s to the session page, which retries",
    async (_name, arrange) => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2030-01-01T00:00:00Z"));
      arrange();

      const response = await call(TOKEN_A);

      expect(response.status).toBe(303);
      expect(response.headers.get("location")).toBe(`/session/${BIND_A}`);
      expectNoStoreNoReferrer(response);
      expect(setCookieOf(response)).toBe(
        `truvia_cs=${TOKEN_A}; Path=/session/${BIND_A}; Expires=Wed, 02 Jan 2030 00:00:00 GMT; ` +
          "Max-Age=86400; HttpOnly; SameSite=Lax",
      );
      expect(logged.some((line) => line.includes('"route":"/s/[token]"'))).toBe(true);
    },
  );
});
