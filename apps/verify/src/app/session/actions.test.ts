// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import {
  INITIAL_ACTION_STATE,
  RATE_LIMITED_NOTICE,
  SESSION_MISMATCH_NOTICE,
  UNAVAILABLE_NOTICE,
} from "@/app/session/action-state";
import { completeAction, startAction } from "@/app/session/actions";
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

const { request, refreshMock } = vi.hoisted(() => ({
  /** The Cookie header the browser sends with the action POST, as name=value pairs. */
  request: { cookies: [] as string[] },
  refreshMock: vi.fn(),
}));

vi.mock("next/headers", () => ({
  headers: async () => new Headers(request.cookies.length ? { cookie: request.cookies.join("; ") } : {}),
}));
vi.mock("next/cache", () => ({ refresh: refreshMock }));

let fetchMock: MockInstance<typeof fetch>;

function form(bind?: string): FormData {
  const data = new FormData();
  if (bind !== undefined) data.set("bind", bind);
  return data;
}

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", CORE_URL);
  vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
  request.cookies = [`truvia_cs=${TOKEN_A}`];
  fetchMock = vi.spyOn(globalThis, "fetch");
  vi.spyOn(console, "info").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  request.cookies = [];
  refreshMock.mockReset();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe.each([
  ["startAction", startAction, "/v1/client/session/start"],
  ["completeAction", completeAction, "/v1/client/session/complete"],
] as const)("%s", (_name, action, path) => {
  it("calls the Core with the cookie's token and refreshes when the bind matches", async () => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });

    expect(fetchMock).toHaveBeenCalledOnce();
    const [input, init] = fetchMock.mock.calls[0];
    expect(String(input)).toBe(`${CORE_URL}${path}`);
    expect(init?.method).toBe("POST");
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN_A}`);
    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it("acts only on the cookie whose token hashes to the form's bind", async () => {
    // Another link opened in this browser added a cookie for its own session.
    request.cookies = [`truvia_cs=${TOKEN_B}`, `truvia_cs=${TOKEN_A}`];
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get("authorization")).toBe(`Bearer ${TOKEN_A}`);
  });

  it("does nothing on another session's bind and tells the user to reopen their link", async () => {
    await expect(action(INITIAL_ACTION_STATE, form(BIND_B))).resolves.toEqual({
      notice: SESSION_MISMATCH_NOTICE,
    });
    expect(SESSION_MISMATCH_NOTICE).toContain("Reopen the link from the site you were verifying with.");
    expect(SESSION_MISMATCH_NOTICE).not.toMatch(/reload/i);
    expect(fetchMock).not.toHaveBeenCalled();
    // The re-render shows this route's own state, never the other session.
    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it("ignores a malformed cookie next to a valid one", async () => {
    request.cookies = ["truvia_cs=tvcs_tampered", `truvia_cs=${TOKEN_A}`];
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("acts through the __Secure- cookie on https and ignores other names", async () => {
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");
    request.cookies = [`truvia_cs=${TOKEN_B}`, `__Host-truvia_cs=${TOKEN_B}`, `__Secure-truvia_cs=${TOKEN_A}`];
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_B))).resolves.toEqual({
      notice: SESSION_MISMATCH_NOTICE,
    });
    expect(fetchMock).not.toHaveBeenCalled();

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("treats a missing bind as a mismatch", async () => {
    await expect(action(INITIAL_ACTION_STATE, form())).resolves.toEqual({
      notice: SESSION_MISMATCH_NOTICE,
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("treats a non-form payload as a mismatch", async () => {
    const payload = { bind: BIND_A } as unknown as FormData;
    await expect(action(INITIAL_ACTION_STATE, payload)).resolves.toEqual({
      notice: SESSION_MISMATCH_NOTICE,
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reads the token only from the cookie, never from the form", async () => {
    request.cookies = [];
    const data = form(BIND_A);
    data.set("token", TOKEN_A);

    await expect(action(INITIAL_ACTION_STATE, data)).resolves.toEqual({ notice: null });

    expect(fetchMock).not.toHaveBeenCalled();
    // Re-render: without a cookie the page shows the invalid-link content.
    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it("re-renders the current state on 409", async () => {
    fetchMock.mockResolvedValue(problemResponse(409, "invalid_state"));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });

    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it("re-renders on 401 so the page shows the invalid-link content", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({ notice: null });

    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it.each([
    ["a network failure or timeout", () => fetchMock.mockRejectedValue(new TypeError("fetch failed"))],
    ["a 503", () => fetchMock.mockResolvedValue(problemResponse(503, "service_unavailable"))],
    ["an unexpected status", () => fetchMock.mockResolvedValue(problemResponse(400, "bad_request"))],
    ["a malformed body", () => fetchMock.mockResolvedValue(jsonResponse({ object: "client_session" }))],
  ])("returns a retry notice and re-renders the real state on %s", async (_name, arrange) => {
    arrange();

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({
      notice: UNAVAILABLE_NOTICE,
    });
    // The call may have gone through (e.g. complete timed out while the Core kept
    // processing): the re-render shows the session's actual status.
    expect(refreshMock).toHaveBeenCalledOnce();
  });

  it("returns a wait notice when rate limited", async () => {
    fetchMock.mockResolvedValue(problemResponse(429, "rate_limited"));

    await expect(action(INITIAL_ACTION_STATE, form(BIND_A))).resolves.toEqual({
      notice: RATE_LIMITED_NOTICE,
    });
  });
});
