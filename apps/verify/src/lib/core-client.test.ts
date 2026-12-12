// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import {
  CoreApiError,
  completeClientSession,
  getClientSession,
  readClientSession,
  startClientSession,
} from "@/lib/core-client";
import {
  CORE_URL,
  TOKEN_A,
  clientSessionBody,
  jsonResponse,
  problemResponse,
} from "@/test/fixtures";

let fetchMock: MockInstance<typeof fetch>;

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", CORE_URL);
  vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
  fetchMock = vi.spyOn(globalThis, "fetch");
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

/** The single fetch call's URL and init. */
function lastCall(): { url: string; init: RequestInit } {
  expect(fetchMock).toHaveBeenCalledOnce();
  const [input, init] = fetchMock.mock.calls[0];
  return { url: String(input), init: init ?? {} };
}

async function failure(promise: Promise<unknown>): Promise<CoreApiError> {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(CoreApiError);
  return error as CoreApiError;
}

describe("getClientSession", () => {
  it("calls GET /v1/client/session with the bearer token, no-store and a timeout", async () => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody()));

    await getClientSession(TOKEN_A);

    const { url, init } = lastCall();
    expect(url).toBe(`${CORE_URL}/v1/client/session`);
    expect(init.method).toBe("GET");
    expect(new Headers(init.headers).get("authorization")).toBe(`Bearer ${TOKEN_A}`);
    expect(init.cache).toBe("no-store");
    expect(init.redirect).toBe("error");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(init.body).toBeUndefined();
  });

  it.each([
    ["http://gw.test/core", "http://gw.test/core/v1/client/session"],
    ["http://gw.test/core/", "http://gw.test/core/v1/client/session"],
    ["http://gw.test/a/b//", "http://gw.test/a/b/v1/client/session"],
    ["http://core.test/", "http://core.test/v1/client/session"],
  ])("keeps a base path from TRUVIA_API_URL (%s)", async (base, expected) => {
    vi.stubEnv("TRUVIA_API_URL", base);
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody()));

    await getClientSession(TOKEN_A);

    expect(lastCall().url).toBe(expected);
  });

  it("returns the typed client session", async () => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(getClientSession(TOKEN_A)).resolves.toEqual({
      object: "client_session",
      status: "in_progress",
      expires_at: "2030-01-01T00:30:00Z",
      return_url: "https://app.example.com/after-verification",
      checks: [
        {
          id: "chk_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c",
          key: "face_liveness",
          engine: "face_liveness",
          status: "pending",
          availability: "unavailable",
        },
      ],
    });
  });

  it("ignores unknown fields and maps unknown enum values conservatively", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(
        clientSessionBody({
          status: "paused",
          return_url: null,
          future_field: { nested: true },
          checks: [
            { id: "chk_1", key: "k", engine: "telepathy", status: "queued", availability: "maybe", extra: 1 },
          ],
        }),
      ),
    );

    const session = await getClientSession(TOKEN_A);

    expect(session.status).toBe("unknown");
    expect(session.return_url).toBeNull();
    expect(session).not.toHaveProperty("future_field");
    expect(session.checks).toEqual([
      { id: "chk_1", key: "k", engine: "unknown", status: "unknown", availability: "unavailable" },
    ]);
  });

  it("treats a missing return_url as null", async () => {
    const body: Record<string, unknown> = clientSessionBody();
    delete body.return_url;
    fetchMock.mockResolvedValue(jsonResponse(body));
    await expect(getClientSession(TOKEN_A)).resolves.toMatchObject({ return_url: null });
  });

  it("maps 401 to invalid_or_expired", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));

    const error = await failure(getClientSession(TOKEN_A));

    expect(error.kind).toBe("invalid_or_expired");
    expect(error.status).toBe(401);
  });

  it("parses problem+json into the error", async () => {
    fetchMock.mockResolvedValue(problemResponse(503, "service_unavailable"));

    const error = await failure(getClientSession(TOKEN_A));

    expect(error.kind).toBe("unavailable");
    expect(error.problem).toEqual({
      type: "urn:truvia:problem:service_unavailable",
      title: "service_unavailable",
      status: 503,
      code: "service_unavailable",
      detail: "Problem detail.",
      request_id: "req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c",
    });
  });

  it("drops problem fields that are not in the expected format", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ status: 500, code: "Bad Code!", request_id: "abc", title: "Oops" }), {
        status: 500,
        headers: { "content-type": "application/problem+json; charset=utf-8" },
      }),
    );

    const error = await failure(getClientSession(TOKEN_A));

    expect(error.problem).toEqual({ status: 500, title: "Oops" });
  });

  it("maps 429 to rate_limited and other 5xx to unavailable", async () => {
    fetchMock.mockResolvedValueOnce(problemResponse(429, "rate_limited"));
    expect((await failure(getClientSession(TOKEN_A))).kind).toBe("rate_limited");

    fetchMock.mockResolvedValueOnce(new Response("upstream error", { status: 502 }));
    const error = await failure(getClientSession(TOKEN_A));
    expect(error.kind).toBe("unavailable");
    expect(error.problem).toBeNull();
  });

  it("maps other statuses to unexpected", async () => {
    fetchMock.mockResolvedValue(problemResponse(404, "not_found"));
    const error = await failure(getClientSession(TOKEN_A));
    expect(error.kind).toBe("unexpected");
    expect(error.problem?.code).toBe("not_found");
  });

  it.each([
    ["not JSON", new Response("<html>", { status: 200 })],
    ["a different object", () => jsonResponse(clientSessionBody({ object: "verification_session" }))],
    ["a missing status", () => jsonResponse(clientSessionBody({ status: undefined }))],
    ["an invalid expires_at", () => jsonResponse(clientSessionBody({ expires_at: "tomorrow" }))],
    ["checks that are not an array", () => jsonResponse(clientSessionBody({ checks: {} }))],
  ])("rejects a 200 with %s as unexpected", async (_name, response) => {
    fetchMock.mockResolvedValue(typeof response === "function" ? response() : response);
    expect((await failure(getClientSession(TOKEN_A))).kind).toBe("unexpected");
  });

  it("maps a network failure to unavailable without keeping the cause", async () => {
    fetchMock.mockRejectedValue(new TypeError(`fetch failed for ${CORE_URL}/v1/client/session`));

    const error = await failure(getClientSession(TOKEN_A));

    expect(error.kind).toBe("unavailable");
    expect(error.status).toBeNull();
    expect(error.cause).toBeUndefined();
    expect(error.message).toBe("Core API request failed: unavailable");
  });

  it("maps a timeout to unavailable", async () => {
    fetchMock.mockRejectedValue(new DOMException("The operation timed out.", "TimeoutError"));
    expect((await failure(getClientSession(TOKEN_A))).kind).toBe("unavailable");
  });

  it("bounds the session read with a 5 s timeout signal", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody()));

    await getClientSession(TOKEN_A);

    expect(timeout).toHaveBeenCalledExactlyOnceWith(5_000);
    expect(lastCall().init.signal).toBe(timeout.mock.results[0].value);
  });

  it("refuses a malformed token without calling the Core", async () => {
    const error = await failure(getClientSession("tvcs_short"));
    expect(error.kind).toBe("invalid_or_expired");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("never puts the token in an error message", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));
    const error = await failure(getClientSession(TOKEN_A));
    expect(error.message).not.toContain(TOKEN_A);
    expect(JSON.stringify(error)).not.toContain(TOKEN_A);
  });
});

describe("readClientSession", () => {
  it("returns the session and the Core's Date header", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(clientSessionBody(), 200, { date: "Tue, 01 Jan 2030 00:00:00 GMT" }),
    );

    const { session, coreDate } = await readClientSession(TOKEN_A);

    expect(session.expires_at).toBe("2030-01-01T00:30:00Z");
    expect(coreDate).toEqual(new Date("2030-01-01T00:00:00Z"));
    expect(lastCall().url).toBe(`${CORE_URL}/v1/client/session`);
  });

  it.each([
    ["missing", undefined],
    ["unparseable", "yesterday-ish"],
  ])("gives a null coreDate when the Date header is %s", async (_name, date) => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(), 200, date ? { date } : {}));

    expect((await readClientSession(TOKEN_A)).coreDate).toBeNull();
  });

  it("fails like getClientSession", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));

    expect((await failure(readClientSession(TOKEN_A))).kind).toBe("invalid_or_expired");
  });
});

describe("startClientSession / completeClientSession", () => {
  it.each([
    ["start", startClientSession, "/v1/client/session/start"],
    ["complete", completeClientSession, "/v1/client/session/complete"],
  ] as const)("%s POSTs an empty JSON object with the bearer token", async (_name, call, path) => {
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await expect(call(TOKEN_A)).resolves.toMatchObject({ status: "in_progress" });

    const { url, init } = lastCall();
    const headers = new Headers(init.headers);
    expect(url).toBe(`${CORE_URL}${path}`);
    expect(init.method).toBe("POST");
    expect(init.body).toBe("{}");
    expect(headers.get("content-type")).toBe("application/json");
    expect(headers.get("authorization")).toBe(`Bearer ${TOKEN_A}`);
    expect(init.cache).toBe("no-store");
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it("maps 409 to invalid_state with the problem code", async () => {
    fetchMock.mockResolvedValue(problemResponse(409, "invalid_state"));

    const error = await failure(startClientSession(TOKEN_A));

    expect(error.kind).toBe("invalid_state");
    expect(error.status).toBe(409);
    expect(error.problem?.code).toBe("invalid_state");
    expect(error.problem?.request_id).toBe("req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c");
  });

  it("maps 401 on complete to invalid_or_expired", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));
    expect((await failure(completeClientSession(TOKEN_A))).kind).toBe("invalid_or_expired");
  });

  it.each([
    ["start", startClientSession, 10_000],
    ["complete", completeClientSession, 20_000],
  ] as const)("bounds %s with its own timeout signal", async (_name, call, timeoutMs) => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    fetchMock.mockResolvedValue(jsonResponse(clientSessionBody({ status: "in_progress" })));

    await call(TOKEN_A);

    expect(timeout).toHaveBeenCalledExactlyOnceWith(timeoutMs);
  });
});
