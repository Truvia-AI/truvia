import "server-only";
import { CoreApiError, type CoreErrorKind } from "@/lib/core-client";

/**
 * Route templates only: raw paths carry client tokens (/s/<token>) and are never logged.
 * `#action` marks a Server Action posted to that page.
 */
type RouteTemplate = "/s/[token]" | "/session/[bind]" | "/session/[bind]#action";

/**
 * Everything a log line may contain (architecture §10): route templates, enum values,
 * HTTP status, problem code and the Core's request id. Never tokens, cookies, URLs,
 * bodies or return URLs. The closed field set keeps it that way.
 */
type LogFields = {
  route: RouteTemplate;
  event: "token_rejected" | "core_error" | "bind_mismatch";
  reason?: "format" | "cookie_missing";
  kind?: CoreErrorKind | "internal";
  status?: number;
  code?: string;
  request_id?: string;
};

type LogLevel = "info" | "warn" | "error";

export function logEvent(level: LogLevel, fields: LogFields): void {
  const line = JSON.stringify({ time: new Date().toISOString(), level, service: "verify", ...fields });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.info(line);
}

/**
 * Logs a failed Core call. An invalid or expired token is an expected outcome for end
 * users (info); rate limiting is a warning; everything else is an error.
 */
export function logCoreError(route: RouteTemplate, error: unknown): void {
  if (!(error instanceof CoreApiError)) {
    logEvent("error", { route, event: "core_error", kind: "internal" });
    return;
  }
  const level: LogLevel =
    error.kind === "invalid_or_expired" || error.kind === "invalid_state"
      ? "info"
      : error.kind === "rate_limited"
        ? "warn"
        : "error";
  logEvent(level, {
    route,
    event: "core_error",
    kind: error.kind,
    ...(error.status === null ? {} : { status: error.status }),
    ...(error.problem?.code ? { code: error.problem.code } : {}),
    ...(error.problem?.request_id ? { request_id: error.problem.request_id } : {}),
  });
}
