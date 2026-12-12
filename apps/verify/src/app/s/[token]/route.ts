import { NextResponse, type NextRequest } from "next/server";
import { isClientToken, sessionBind } from "@/lib/client-token";
import { CoreApiError, readClientSession } from "@/lib/core-client";
import { serverEnv } from "@/lib/env";
import { logCoreError, logEvent } from "@/lib/log";
import {
  fallbackLifetime,
  lifetimeUntil,
  sessionPath,
  sessionSetCookie,
  type CookieLifetime,
} from "@/lib/session-cookie";

const ROUTE = "/s/[token]";

/**
 * Hand-built 303 with a relative Location: `request.url` carries the server's own host,
 * not the public one, and `redirect()` would answer 307.
 */
function seeOther(location: `/session/${string}` | "/invalid"): NextResponse {
  return new NextResponse(null, {
    status: 303,
    headers: { Location: location, "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" },
  });
}

/**
 * Token -> HttpOnly cookie exchange (architecture §9). The token is format-checked, then
 * validated with the Core, stored in a cookie scoped to `/session/<bind>`, and the 303 to
 * that path takes it out of the address bar. Each tab is tied to its session by the URL:
 * opening another link adds a cookie for another path and never changes what an open tab
 * shows. Logs carry the route template only, never the path or token.
 */
export async function GET(_request: NextRequest, ctx: RouteContext<"/s/[token]">): Promise<NextResponse> {
  const { token } = await ctx.params;
  if (!isClientToken(token)) {
    logEvent("info", { route: ROUTE, event: "token_rejected", reason: "format" });
    return seeOther("/invalid");
  }

  let lifetime: CookieLifetime;
  try {
    const { session, coreDate } = await readClientSession(token);
    lifetime = lifetimeUntil(new Date(session.expires_at), coreDate ?? new Date());
  } catch (error) {
    if (!(error instanceof CoreApiError)) throw error;
    logCoreError(ROUTE, error);
    if (error.kind === "invalid_or_expired") return seeOther("/invalid");
    // The Core could not answer (unavailable, rate limited, unexpected). Keep the
    // format-checked token: the session page re-validates on every render and offers
    // "Try again" until the Core answers, then shows the real state or the invalid-link
    // content.
    lifetime = fallbackLifetime(new Date());
  }

  const bind = sessionBind(token);
  const response = seeOther(sessionPath(bind));
  response.headers.append("Set-Cookie", sessionSetCookie(serverEnv().sessionCookie, token, bind, lifetime));
  return response;
}
