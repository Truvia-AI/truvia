import "server-only";
import { z } from "zod";
import { isClientToken } from "@/lib/client-token";
import { serverEnv } from "@/lib/env";

// Client for the Core's hosted-page API (docs/api/v1.md, "Hosted-page (client) API").
// Server-side only: the client token never reaches browser JavaScript.

const SESSION_STATUSES = [
  "created",
  "in_progress",
  "processing",
  "completed",
  "expired",
  "canceled",
] as const;
const ENGINE_KINDS = ["face_liveness", "document", "voice", "media", "bot_device", "challenge"] as const;
const CHECK_STATUSES = ["pending", "running", "completed", "errored"] as const;

export type SessionStatus = (typeof SESSION_STATUSES)[number];
export type EngineKind = (typeof ENGINE_KINDS)[number];
export type CheckStatus = (typeof CHECK_STATUSES)[number];

/**
 * v1 enums are open: values added later must not break this app. An unknown value becomes
 * "unknown", which the UI treats conservatively (§12).
 */
function openEnum<const T extends readonly string[]>(values: T) {
  const known: ReadonlySet<string> = new Set(values);
  return z
    .string()
    .transform((value): T[number] | "unknown" => (known.has(value) ? (value as T[number]) : "unknown"));
}

const ClientCheckSchema = z.object({
  id: z.string(),
  key: z.string(),
  engine: openEnum(ENGINE_KINDS),
  status: openEnum(CHECK_STATUSES),
  // Anything but an explicit "available" counts as unavailable.
  availability: z
    .string()
    .transform((value): "available" | "unavailable" => (value === "available" ? "available" : "unavailable")),
});

// Unknown fields are stripped (tolerant reader); known fields are validated.
const ClientSessionSchema = z.object({
  object: z.literal("client_session"),
  status: openEnum(SESSION_STATUSES),
  expires_at: z.iso.datetime({ offset: true }),
  return_url: z
    .string()
    .nullish()
    .transform((value) => value ?? null),
  checks: z.array(ClientCheckSchema),
});

export type ClientCheck = z.output<typeof ClientCheckSchema>;
export type ClientSession = z.output<typeof ClientSessionSchema>;

/** RFC 9457 problem details as the Core sends them (architecture §11). */
const ProblemSchema = z.object({
  type: z.string().optional().catch(undefined),
  title: z.string().optional().catch(undefined),
  status: z.number().int().optional().catch(undefined),
  code: z
    .string()
    .regex(/^[a-z][a-z0-9_]{0,63}$/)
    .optional()
    .catch(undefined),
  detail: z.string().optional().catch(undefined),
  request_id: z
    .string()
    .regex(/^req_[0-9a-f]{32}$/)
    .optional()
    .catch(undefined),
});

export type Problem = z.output<typeof ProblemSchema>;

/**
 * - `invalid_or_expired`: 401. The token is malformed, unknown or past `expires_at`.
 * - `invalid_state`: 409. The lifecycle transition is not allowed from the current status.
 * - `rate_limited`: 429.
 * - `unavailable`: the Core could not be reached in time, or answered 5xx.
 * - `unexpected`: any other status, or a response that breaks the contract.
 */
export type CoreErrorKind =
  | "invalid_or_expired"
  | "invalid_state"
  | "rate_limited"
  | "unavailable"
  | "unexpected";

/** A failed Core call. The message holds only the kind and HTTP status, never a token. */
export class CoreApiError extends Error {
  readonly kind: CoreErrorKind;
  /** HTTP status, or null when no response arrived. */
  readonly status: number | null;
  /** Parsed problem+json body, when the Core sent one. */
  readonly problem: Problem | null;

  constructor(kind: CoreErrorKind, status: number | null = null, problem: Problem | null = null) {
    super(status === null ? `Core API request failed: ${kind}` : `Core API request failed: ${kind} (HTTP ${status})`);
    this.name = "CoreApiError";
    this.kind = kind;
    this.status = status;
    this.problem = problem;
  }
}

type Endpoint = {
  method: "GET" | "POST";
  path: "/v1/client/session" | "/v1/client/session/start" | "/v1/client/session/complete";
  timeoutMs: number;
};

const GET_SESSION: Endpoint = { method: "GET", path: "/v1/client/session", timeoutMs: 5_000 };
const START: Endpoint = { method: "POST", path: "/v1/client/session/start", timeoutMs: 10_000 };
// Complete runs the policy's checks. If this times out, the Core still finishes in the
// background (architecture §5.6). The action then reports `unavailable` and re-renders the
// page, which shows the session's real status (`processing` until the Core finishes).
const COMPLETE: Endpoint = { method: "POST", path: "/v1/client/session/complete", timeoutMs: 20_000 };

/** A session read, with the Core's clock at the time of the response. */
export type ClientSessionRead = {
  session: ClientSession;
  /** The response's `Date` header, or null when it is missing or unparseable. */
  coreDate: Date | null;
};

/** GET /v1/client/session. Works on terminal sessions too, until `expires_at`. */
export async function getClientSession(token: string): Promise<ClientSession> {
  return (await callCore(token, GET_SESSION)).session;
}

/** GET /v1/client/session, plus the Core's `Date` (for the cookie's Max-Age, §9). */
export function readClientSession(token: string): Promise<ClientSessionRead> {
  return callCore(token, GET_SESSION);
}

/** POST /v1/client/session/start: `created` -> `in_progress`; no-op when `in_progress`. */
export async function startClientSession(token: string): Promise<ClientSession> {
  return (await callCore(token, START)).session;
}

/** POST /v1/client/session/complete: `in_progress` -> `processing` -> normally `completed`. */
export async function completeClientSession(token: string): Promise<ClientSession> {
  return (await callCore(token, COMPLETE)).session;
}

async function callCore(token: string, endpoint: Endpoint): Promise<ClientSessionRead> {
  // The Core format-checks too; checking here keeps malformed values off the wire.
  if (!isClientToken(token)) throw new CoreApiError("invalid_or_expired");

  const { apiUrl } = serverEnv();
  const isPost = endpoint.method === "POST";

  let response: Response;
  let text: string;
  try {
    response = await fetch(coreUrl(apiUrl, endpoint.path), {
      method: endpoint.method,
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
        ...(isPost ? { "Content-Type": "application/json" } : {}),
      },
      body: isPost ? "{}" : undefined,
      cache: "no-store",
      // The Core never redirects; refusing keeps the bearer token from following one.
      redirect: "error",
      signal: AbortSignal.timeout(endpoint.timeoutMs),
    });
    text = await response.text();
  } catch {
    // Timeout, refused connection or redirect. The cause is dropped on purpose: it can
    // carry the request URL, and nothing here may echo request details.
    throw new CoreApiError("unavailable");
  }

  if (response.ok) {
    const parsed = ClientSessionSchema.safeParse(parseJson(text));
    if (!parsed.success) throw new CoreApiError("unexpected", response.status);
    return { session: parsed.data, coreDate: parseHttpDate(response.headers.get("date")) };
  }

  throw new CoreApiError(kindForStatus(response.status), response.status, parseProblem(response, text));
}

/** Appends `path` to the Core base URL, keeping any base path (`http://gw/core/`). */
function coreUrl(base: string, path: Endpoint["path"]): URL {
  const url = new URL(base);
  url.pathname = `${url.pathname.replace(/\/+$/, "")}${path}`;
  return url;
}

function kindForStatus(status: number): CoreErrorKind {
  if (status === 401) return "invalid_or_expired";
  if (status === 409) return "invalid_state";
  if (status === 429) return "rate_limited";
  if (status >= 500) return "unavailable";
  return "unexpected";
}

function parseProblem(response: Response, text: string): Problem | null {
  const contentType = response.headers.get("content-type") ?? "";
  if (!/^application\/(problem\+)?json\b/i.test(contentType)) return null;
  const parsed = ProblemSchema.safeParse(parseJson(text));
  return parsed.success ? parsed.data : null;
}

function parseHttpDate(value: string | null): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
