import "server-only";
import { z } from "zod";

const EnvSchema = z.object({
  // Internal base URL of the Core API (architecture §13). Used only by server-side code;
  // it is deliberately not a NEXT_PUBLIC_* variable, so it never reaches a browser.
  TRUVIA_API_URL: z
    .url({
      protocol: /^https?$/,
      // Stop here on failure, so each problem is reported once.
      abort: true,
      error: (issue) =>
        issue.input === undefined || issue.input === ""
          ? "is required"
          : "must be an absolute http(s) URL",
    })
    .refine(
      (value) => {
        const url = URL.parse(value);
        // fetch() rejects URLs with credentials, and its error message echoes them.
        return (
          url !== null &&
          url.username === "" &&
          url.password === "" &&
          url.search === "" &&
          url.hash === ""
        );
      },
      { error: "must not contain credentials, a query string or a fragment" },
    ),
});

export type ServerEnv = z.infer<typeof EnvSchema>;

/** Invalid configuration. The message names each variable and never echoes a value. */
export class EnvError extends Error {
  readonly variables: readonly string[];

  constructor(problems: readonly { variable: string; message: string }[]) {
    super(
      `Invalid server environment: ${problems.map((p) => `${p.variable} ${p.message}`).join("; ")}`,
    );
    this.name = "EnvError";
    this.variables = problems.map((p) => p.variable);
  }
}

/**
 * Validates the server environment and returns it typed.
 *
 * Called at startup (src/instrumentation.ts) and at call time by server code, never at
 * module top level, so values come from the runtime environment rather than from whatever
 * existed during `next build`.
 */
export function serverEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): ServerEnv {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    throw new EnvError(
      parsed.error.issues.map((issue) => ({
        variable: issue.path.join("."),
        message: issue.message,
      })),
    );
  }
  return parsed.data;
}
