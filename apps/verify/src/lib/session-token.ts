import "server-only";
import { headers } from "next/headers";
import { isClientToken, sessionBind } from "@/lib/client-token";
import { serverEnv } from "@/lib/env";
import { cookieValues } from "@/lib/session-cookie";

/**
 * Every well-formed client token in the session cookies sent with this request. Pages and
 * Server Actions read tokens only from here.
 *
 * Each cookie is scoped to `Path=/session/<bind>` of its own session, so a request to
 * /session/<bind> normally carries one. More than one can arrive (a stale or foreign
 * cookie with a wider path), so the raw Cookie header is read: Next's `cookies()` keeps
 * a single value per name.
 */
export async function readSessionTokens(): Promise<string[]> {
  const { sessionCookie } = serverEnv();
  const header = (await headers()).get("cookie");
  return cookieValues(header, sessionCookie.name).filter(isClientToken);
}

/** The token whose `sessionBind` is `bind`, or null when no cookie belongs to that session. */
export async function readSessionToken(bind: string): Promise<string | null> {
  return findTokenForBind(await readSessionTokens(), bind);
}

export function findTokenForBind(tokens: readonly string[], bind: unknown): string | null {
  if (typeof bind !== "string") return null;
  return tokens.find((token) => sessionBind(token) === bind) ?? null;
}
