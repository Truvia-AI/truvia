import { isLoopbackHost } from "@/lib/loopback";

const MAX_RETURN_URL_LENGTH = 2048;

export type ReturnLink = {
  /** The stored URL exactly as received: Truvia never appends anything (architecture §9). */
  href: string;
  /** Host (and port, if any) shown in "Return to <host>". */
  host: string;
};

/**
 * Re-checks a return URL before it is rendered as a link: absolute `https`, or `http` with
 * the exact host localhost, 127.0.0.1 or [::1]. The Core validated it on creation; this
 * keeps `javascript:`, `data:` and plain-http hosts out of the page if anything upstream
 * ever goes wrong. Credentials and fragments are refused, as on creation.
 */
export function returnLink(value: string | null | undefined): ReturnLink | null {
  if (!value || value.length > MAX_RETURN_URL_LENGTH || value.includes("#")) return null;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }

  if (url.username || url.password) return null;
  const allowed =
    url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHost(url.hostname));
  return allowed ? { href: value, host: url.host } : null;
}
