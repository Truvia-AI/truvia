import { isLoopbackHost } from "@/lib/loopback";

/**
 * The cookie that carries the client token from /s/[token] to /session/<bind>
 * (architecture §9). Its name and Secure flag follow the scheme of TRUVIA_VERIFY_BASE_URL,
 * never NODE_ENV. Each cookie is scoped to its own session's path, so the name is
 * `__Secure-` rather than `__Host-` (which requires Path=/).
 */
export type SessionCookieSettings =
  | { name: "__Secure-truvia_cs"; secure: true }
  | { name: "truvia_cs"; secure: false };

export type SessionCookieResult =
  | { ok: true; cookie: SessionCookieSettings }
  | { ok: false; reason: string };

/**
 * Derives the session cookie from the verify app's public origin (TRUVIA_VERIFY_BASE_URL):
 * - `https:` gives `__Secure-truvia_cs` with Secure;
 * - `http:` is accepted only when the host is exactly localhost, 127.0.0.1 or [::1],
 *   and gives `truvia_cs` without Secure;
 * - anything else is rejected.
 *
 * The reason never echoes the input.
 */
export function deriveSessionCookie(baseUrl: string): SessionCookieResult {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return { ok: false, reason: "must be an absolute URL" };
  }

  // The app is served from the root of its origin: cookie paths and redirects assume it.
  if (url.username || url.password || url.pathname !== "/" || /[?#]/.test(baseUrl)) {
    return {
      ok: false,
      reason: "must be an origin (scheme, host, optional port) without credentials, path, query or fragment",
    };
  }

  if (url.protocol === "https:") {
    return { ok: true, cookie: { name: "__Secure-truvia_cs", secure: true } };
  }
  if (url.protocol === "http:" && isLoopbackHost(url.hostname)) {
    return { ok: true, cookie: { name: "truvia_cs", secure: false } };
  }
  return {
    ok: false,
    reason: "must use https; plain http is allowed only for localhost, 127.0.0.1 or [::1]",
  };
}

/** `hex(SHA-256(token))[0..16]`, see sessionBind in client-token.ts. */
const BIND_PATTERN = /^[0-9a-f]{16}$/;

/** True for a well-formed session bind (16 lowercase hex characters). */
export function isSessionBind(value: unknown): value is string {
  return typeof value === "string" && BIND_PATTERN.test(value);
}

/** The tab's session route, which is also the cookie's Path. */
export function sessionPath(bind: string): `/session/${string}` {
  return `/session/${bind}`;
}

/**
 * The longest session TTL the Core allows (`MAX_TTL_SECONDS`, 86 400 s). Used as the
 * cookie lifetime when the Core could not tell us `expires_at` (architecture §9).
 */
export const FALLBACK_LIFETIME_SECONDS = 86_400;

/**
 * `Expires` is an absolute date that some browsers compare with a skewed device clock.
 * `Max-Age` counts from the browser's own clock and takes precedence (RFC 6265 §5.3), so
 * both are sent.
 */
export type CookieLifetime = { expires: Date; maxAge: number };

/**
 * Expires = `expires_at`; Max-Age = whole seconds left until `expires_at`, measured against
 * `now` (the Core's `Date` header when available, so both times come from one clock),
 * floored at 0.
 */
export function lifetimeUntil(expiresAt: Date, now: Date): CookieLifetime {
  const seconds = Math.floor((expiresAt.getTime() - now.getTime()) / 1000);
  return { expires: expiresAt, maxAge: Math.max(0, seconds) };
}

/** FALLBACK_LIFETIME_SECONDS from `now`. */
export function fallbackLifetime(now: Date): CookieLifetime {
  return {
    expires: new Date(now.getTime() + FALLBACK_LIFETIME_SECONDS * 1000),
    maxAge: FALLBACK_LIFETIME_SECONDS,
  };
}

/** Characters RFC 6265 allows in a cookie value (no quotes, `;`, `,`, `\`, spaces or controls). */
const COOKIE_VALUE_PATTERN = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+$/;

/**
 * The Set-Cookie header value: `HttpOnly; SameSite=Lax; Path=/session/<bind>`, no `Domain`,
 * `Expires` and `Max-Age`, plus `Secure` on https. Built by hand because Next's
 * `cookies.set` rewrites `Expires` to now + Max-Age.
 */
export function sessionSetCookie(
  cookie: SessionCookieSettings,
  value: string,
  bind: string,
  lifetime: CookieLifetime,
): string {
  if (!COOKIE_VALUE_PATTERN.test(value) || !isSessionBind(bind)) {
    throw new Error("sessionSetCookie: invalid cookie value or bind");
  }
  return [
    `${cookie.name}=${value}`,
    `Path=${sessionPath(bind)}`,
    `Expires=${lifetime.expires.toUTCString()}`,
    `Max-Age=${lifetime.maxAge}`,
    ...(cookie.secure ? ["Secure"] : []),
    "HttpOnly",
    "SameSite=Lax",
  ].join("; ");
}

/**
 * Every value sent under `name` in a Cookie request header, in header order. Next's
 * `cookies().getAll(name)` keeps only one value per name (it parses into a Map), but a
 * browser may send several cookies with the same name (different paths or domains).
 */
export function cookieValues(header: string | null, name: string): string[] {
  if (!header) return [];
  const values: string[] = [];
  for (const pair of header.split(";")) {
    const trimmed = pair.trim();
    const splitAt = trimmed.indexOf("=");
    if (splitAt > 0 && trimmed.slice(0, splitAt) === name) values.push(trimmed.slice(splitAt + 1));
  }
  return values;
}
