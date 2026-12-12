import "server-only";
import { z } from "zod";
import { deriveSessionCookie } from "@/lib/session-cookie";

/** "is required" when unset, otherwise the rule that failed. Never the value itself. */
function message(rule: string) {
  return (issue: { input?: unknown }) => (issue.input === undefined ? "is required" : rule);
}

const EnvSchema = z
  .object({
    /** Internal Core API URL, used server-side only. */
    TRUVIA_API_URL: z
      // abort: stop here on failure, so each problem is reported once.
      .url({ protocol: /^https?$/, abort: true, error: message("must be an absolute http(s) URL") })
      .refine(
        (value) => {
          // fetch() refuses URLs with credentials. A query or fragment would be dropped
          // when the Core path is appended, and `?` / `#` with nothing after them leave no
          // trace in the parsed URL, so check the raw value too. A base path is kept.
          const url = URL.parse(value);
          return url !== null && url.username === "" && url.password === "" && !/[?#]/.test(value);
        },
        { error: "must not contain credentials, a query string or a fragment" },
      ),
    /** Public origin of this app. Its scheme decides the session cookie (§9). */
    TRUVIA_VERIFY_BASE_URL: z
      .string({ error: message("must be a string") })
      .transform((value, ctx) => {
        const result = deriveSessionCookie(value);
        if (!result.ok) {
          ctx.addIssue({ code: "custom", message: result.reason });
          return z.NEVER;
        }
        return result.cookie;
      }),
  })
  .transform((env) => ({
    apiUrl: env.TRUVIA_API_URL,
    sessionCookie: env.TRUVIA_VERIFY_BASE_URL,
  }));

export type ServerEnv = z.output<typeof EnvSchema>;

/**
 * Validates the server environment. Read at call time, never at module top level, so the
 * values come from the runtime environment and `next build` needs none of them.
 *
 * Throws an Error whose message names each invalid variable and never echoes a value.
 */
export function serverEnv(): ServerEnv {
  const parsed = EnvSchema.safeParse(process.env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((issue) => `${issue.path.join(".")} ${issue.message}`);
    throw new Error(`Invalid server environment: ${problems.join("; ")}`);
  }
  return parsed.data;
}
