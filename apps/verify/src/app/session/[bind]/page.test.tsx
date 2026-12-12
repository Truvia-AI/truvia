import { act, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import SessionPage from "@/app/session/[bind]/page";
import { STEP_UNAVAILABLE } from "@/app/session/session-view";
import { INVALID_LINK_TITLE } from "@/components/messages";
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

const { request, router } = vi.hoisted(() => ({
  /** The Cookie header the browser sends, as name=value pairs in order. */
  request: { cookies: [] as string[] },
  router: { refresh: vi.fn() },
}));

vi.mock("next/headers", () => ({
  headers: async () => new Headers(request.cookies.length ? { cookie: request.cookies.join("; ") } : {}),
}));
vi.mock("next/navigation", () => ({ useRouter: () => router }));
vi.mock("next/cache", () => ({ refresh: vi.fn() }));

let fetchMock: MockInstance<typeof fetch>;

/** Renders the async Server Component the way Next would, with the Core mocked. */
async function renderPage(body?: Record<string, unknown>, bind: string = BIND_A) {
  if (body) fetchMock.mockResolvedValue(jsonResponse(clientSessionBody(body)));
  return render(await SessionPage({ params: Promise.resolve({ bind }), searchParams: Promise.resolve({}) }));
}

function heading(): HTMLElement {
  return screen.getByRole("heading", { level: 1 });
}

function bearer(): string | null {
  const [, init] = fetchMock.mock.calls[0];
  return new Headers(init?.headers).get("authorization");
}

beforeEach(() => {
  vi.stubEnv("TRUVIA_API_URL", CORE_URL);
  vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
  request.cookies = [`truvia_cs=${TOKEN_A}`];
  fetchMock = vi.spyOn(globalThis, "fetch");
  vi.spyOn(console, "info").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  request.cookies = [];
  router.refresh.mockReset();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("/session/[bind]", () => {
  it("created: lists the steps with labels, flags unavailable ones and offers Start", async () => {
    await renderPage({ status: "created" });

    expect(heading()).toHaveTextContent("Verify it's you");
    const steps = within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem");
    expect(steps).toHaveLength(1);
    expect(steps[0]).toHaveTextContent("Selfie and liveness check");
    expect(steps[0]).toHaveTextContent(STEP_UNAVAILABLE);

    expect(screen.getByRole("button", { name: "Start" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Submit" })).toBeNull();
    // The form is bound to the session it was rendered for.
    expect(document.querySelector('input[type="hidden"][name="bind"]')).toHaveValue(BIND_A);

    const [input, init] = fetchMock.mock.calls[0];
    expect(String(input)).toBe(`${CORE_URL}/v1/client/session`);
    expect(new Headers(init?.headers).get("authorization")).toBe(`Bearer ${TOKEN_A}`);
  });

  it("labels each engine kind, hides passive checks and marks only unavailable steps", async () => {
    await renderPage({
      checks: [
        { id: "chk_1", key: "document", engine: "document", status: "pending", availability: "available" },
        { id: "chk_2", key: "device", engine: "bot_device", status: "pending", availability: "unavailable" },
        { id: "chk_3", key: "new_kind", engine: "brainwave", status: "pending", availability: "unavailable" },
      ],
    });

    const steps = within(screen.getByRole("list", { name: "Steps" })).getAllByRole("listitem");
    expect(steps).toHaveLength(2);
    expect(steps[0]).toHaveTextContent("Identity document check");
    expect(steps[0]).not.toHaveTextContent(STEP_UNAVAILABLE);
    expect(steps[1]).toHaveTextContent("Additional verification step");
    expect(steps[1]).toHaveTextContent(STEP_UNAVAILABLE);
    expect(screen.queryByText("Device check")).toBeNull();
  });

  it("in_progress: offers Submit, bound to the session", async () => {
    await renderPage({ status: "in_progress" });

    expect(screen.getByRole("button", { name: "Submit" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Start" })).toBeNull();
    expect(document.querySelector('input[name="bind"]')).toHaveValue(BIND_A);
  });

  it("processing: shows Processing and refreshes every 2 s until unmounted", async () => {
    vi.useFakeTimers();
    const view = await renderPage({ status: "processing" });

    expect(heading()).toHaveTextContent("Processing");
    expect(screen.queryByRole("button")).toBeNull();
    expect(router.refresh).not.toHaveBeenCalled();

    act(() => vi.advanceTimersByTime(2_000));
    expect(router.refresh).toHaveBeenCalledTimes(1);
    act(() => vi.advanceTimersByTime(4_000));
    expect(router.refresh).toHaveBeenCalledTimes(3);

    // A new status renders another view; the poller unmounts and stops.
    view.unmount();
    act(() => vi.advanceTimersByTime(10_000));
    expect(router.refresh).toHaveBeenCalledTimes(3);
  });

  it("completed: says submitted, links back to the business and never shows an outcome", async () => {
    // Even if a decision leaked into the response, it must not reach the page.
    await renderPage({
      status: "completed",
      decision: { outcome: "rejected", risk: { score: 0.9, level: "critical" } },
    });

    expect(heading()).toHaveTextContent("Verification submitted");
    const link = screen.getByRole("link", { name: "Return to app.example.com" });
    expect(link).toHaveAttribute("href", "https://app.example.com/after-verification");
    expect(link).toHaveAttribute("rel", "noreferrer");
    expect(screen.queryByRole("button")).toBeNull();
    expect(document.body.textContent).not.toMatch(
      /verified|rejected|review|unable|approved|declined|passed|failed|risk|critical|outcome/i,
    );
  });

  it("completed: keeps the port of a loopback return URL in the link text", async () => {
    await renderPage({ status: "completed", return_url: "http://localhost:8000/done" });

    expect(screen.getByRole("link", { name: "Return to localhost:8000" })).toHaveAttribute(
      "href",
      "http://localhost:8000/done",
    );
  });

  it.each([
    ["no return_url", null],
    ["a javascript: URL", "javascript:alert(document.cookie)"],
    ["plain http on a public host", "http://app.example.com/done"],
  ])("completed: shows no link for %s", async (_name, returnUrl) => {
    await renderPage({ status: "completed", return_url: returnUrl });

    expect(heading()).toHaveTextContent("Verification submitted");
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText("You can close this page.")).toBeInTheDocument();
  });

  it.each([
    ["canceled", "This verification is no longer active"],
    ["expired", "This verification has expired"],
    ["a future status", "This verification can't continue here"],
  ])("%s: shows a neutral message and no actions", async (status, title) => {
    await renderPage({ status: status === "a future status" ? "suspended" : status });

    expect(heading()).toHaveTextContent(title);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("shows the invalid-link content without calling the Core when there is no cookie", async () => {
    request.cookies = [];

    await renderPage();

    expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("shows the invalid-link content for a malformed cookie", async () => {
    request.cookies = ["truvia_cs=tvcs_tampered"];

    await renderPage();

    expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("uses only the cookie whose token hashes to the route's bind", async () => {
    // Another link opened in this browser added a cookie for its own session.
    request.cookies = [`truvia_cs=${TOKEN_B}`, `truvia_cs=${TOKEN_A}`];

    await renderPage({ status: "created" }, BIND_A);

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(bearer()).toBe(`Bearer ${TOKEN_A}`);
    expect(document.querySelector('input[name="bind"]')).toHaveValue(BIND_A);
  });

  it("never shows another session than the route's, even when its cookie is sent", async () => {
    request.cookies = [`truvia_cs=${TOKEN_A}`];

    await renderPage({ status: "created" }, BIND_B);

    expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ["uppercase hex", BIND_A.toUpperCase()],
    ["too short", BIND_A.slice(0, 15)],
    ["too long", `${BIND_A}0`],
    ["not hex", "zzzzzzzzzzzzzzzz"],
    ["a token", TOKEN_A],
  ])("shows the invalid-link content for a route bind that is %s", async (_name, bind) => {
    request.cookies = [`truvia_cs=${TOKEN_A}`];

    await renderPage({ status: "created" }, bind);

    expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("shows the invalid-link content when the Core answers 401", async () => {
    fetchMock.mockResolvedValue(problemResponse(401, "unauthenticated"));

    await renderPage();

    expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
  });

  it.each([
    ["unavailable", () => fetchMock.mockResolvedValue(problemResponse(503, "service_unavailable"))],
    ["rate limited", () => fetchMock.mockResolvedValue(problemResponse(429, "rate_limited"))],
    ["unreachable", () => fetchMock.mockRejectedValue(new TypeError("fetch failed"))],
  ])("shows a retry message for this session's page when the Core is %s", async (_name, arrange) => {
    arrange();

    await renderPage();

    expect(heading()).toHaveTextContent("We can't load this verification right now");
    expect(screen.getByRole("link", { name: "Try again" })).toHaveAttribute("href", `/session/${BIND_A}`);
  });

  it.each(["truvia_cs", "__Host-truvia_cs"])(
    "ignores the %s cookie name when the public origin is https",
    async (name) => {
      vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");
      request.cookies = [`${name}=${TOKEN_A}`];

      await renderPage({ status: "created" });
      expect(heading()).toHaveTextContent(INVALID_LINK_TITLE);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it("finds the session through the __Secure- cookie on https", async () => {
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");
    request.cookies = [`__Secure-truvia_cs=${TOKEN_A}`];

    await renderPage({ status: "created" });
    expect(screen.getByRole("button", { name: "Start" })).toBeInTheDocument();
  });
});
