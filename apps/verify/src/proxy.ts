import { NextResponse, type NextRequest } from "next/server";
import { buildCsp, generateNonce } from "@/lib/csp";

/**
 * Per-request nonce CSP. Next reads the nonce from the *request* CSP header while
 * rendering and stamps it on its own scripts and styles, so the policy goes on the
 * forwarded request as well as on the response. Every HTML route renders per request
 * (root layout: `dynamic = "force-dynamic"`), otherwise its scripts would carry no nonce.
 *
 * The static headers (no-referrer, noindex, no-store, nosniff, Permissions-Policy) are
 * set for every path in next.config.ts, which also covers what this matcher skips.
 */
export function proxy(request: NextRequest) {
  const nonce = generateNonce();
  const csp = buildCsp(nonce, process.env.NODE_ENV === "development");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
