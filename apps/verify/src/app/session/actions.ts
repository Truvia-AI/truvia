"use server";

import { refresh } from "next/cache";
import {
  RATE_LIMITED_NOTICE,
  SESSION_MISMATCH_NOTICE,
  UNAVAILABLE_NOTICE,
  type ActionState,
} from "@/app/session/action-state";
import { CoreApiError, completeClientSession, startClientSession } from "@/lib/core-client";
import { logCoreError, logEvent } from "@/lib/log";
import { findTokenForBind, readSessionTokens } from "@/lib/session-token";

const ACTION_ROUTE = "/session/[bind]#action";

/** Start the session the page was rendered for: `created` -> `in_progress`. */
export async function startAction(_state: ActionState, formData: FormData): Promise<ActionState> {
  return runBoundAction(formData, startClientSession);
}

/** Submit the session the page was rendered for: `in_progress` -> `processing`. */
export async function completeAction(_state: ActionState, formData: FormData): Promise<ActionState> {
  return runBoundAction(formData, completeClientSession);
}

/**
 * Server Actions are public endpoints (architecture §9):
 * - the token comes only from the HttpOnly session cookies, never from the form;
 * - the action uses the cookie whose token hashes to the form's `bind`. The browser sends
 *   an action POST to /session/<bind> only the cookie scoped to that path, so a form whose
 *   bind is not the route's finds no cookie and does nothing;
 * - Next checks the Origin header.
 */
async function runBoundAction(
  formData: FormData,
  call: (token: string) => Promise<unknown>,
): Promise<ActionState> {
  const tokens = await readSessionTokens();
  if (tokens.length === 0) {
    // Nothing to act on. The re-render shows the invalid-link content.
    logEvent("info", { route: ACTION_ROUTE, event: "token_rejected", reason: "cookie_missing" });
    refresh();
    return { notice: null };
  }

  const submitted = formData instanceof FormData ? formData.get("bind") : null;
  const token = findTokenForBind(tokens, submitted);
  if (!token) {
    // The form is not for the session this route's cookie belongs to: do nothing. The
    // re-render shows this route's own state (the invalid-link content without a cookie).
    logEvent("info", { route: ACTION_ROUTE, event: "bind_mismatch" });
    refresh();
    return { notice: SESSION_MISMATCH_NOTICE };
  }

  try {
    await call(token);
  } catch (error) {
    if (!(error instanceof CoreApiError)) throw error;
    logCoreError(ACTION_ROUTE, error);
    switch (error.kind) {
      case "invalid_state": // 409: the session moved on; re-render its current state.
      case "invalid_or_expired": // 401: the re-render shows the invalid-link content.
        refresh();
        return { notice: null };
      case "rate_limited":
        return { notice: RATE_LIMITED_NOTICE };
      case "unavailable":
      case "unexpected":
        // The call may still have gone through: a `complete` that timed out keeps
        // processing in the Core. Re-render so the page shows the real status; the
        // notice stays only if the same form is rendered again.
        refresh();
        return { notice: UNAVAILABLE_NOTICE };
    }
  }

  refresh();
  return { notice: null };
}
