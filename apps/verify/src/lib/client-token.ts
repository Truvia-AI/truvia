import "server-only";
import { createHash } from "node:crypto";

/** `tvcs_` + 43 base62 characters (architecture §5.4). */
const CLIENT_TOKEN_PATTERN = /^tvcs_[0-9A-Za-z]{43}$/;

/** Format check only. The Core decides whether a well-formed token is valid. */
export function isClientToken(value: unknown): value is string {
  return typeof value === "string" && CLIENT_TOKEN_PATTERN.test(value);
}

/**
 * `hex(SHA-256(token))[0..16]`: the session's route (/session/<bind>), its cookie's Path,
 * and a field in every Server Action form, so a page and its actions only ever use the
 * session in their URL (architecture §9). The value is public (it is in the URL and the
 * HTML), so a plain comparison is fine.
 */
export function sessionBind(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex").slice(0, 16);
}
