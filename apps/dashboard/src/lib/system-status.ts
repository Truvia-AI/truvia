import "server-only";
import {
  CoreApiError,
  CoreApiUnreachableError,
  getReadiness,
  type Readiness,
  type UnreachableReason,
} from "@/lib/core-api";

/** What the Overview's system status panel shows. */
export type SystemStatus =
  | { kind: "ready"; readiness: Readiness }
  | { kind: "unreachable"; reason: UnreachableReason }
  | { kind: "error"; status: number; code: string; requestId: string | null };

/**
 * Reads Core API readiness and turns the expected failures into displayable states.
 * Anything unexpected propagates to Next.js' error handling.
 */
export async function loadSystemStatus(): Promise<SystemStatus> {
  try {
    return { kind: "ready", readiness: await getReadiness() };
  } catch (error) {
    if (error instanceof CoreApiUnreachableError) {
      return { kind: "unreachable", reason: error.reason };
    }
    if (error instanceof CoreApiError) {
      return { kind: "error", status: error.status, code: error.code, requestId: error.requestId };
    }
    throw error;
  }
}
