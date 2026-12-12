// Shared by the Server Actions and the client form. A "use server" file may only export
// async functions, so the state type and notices live here.

export type ActionState = { notice: string | null };

export const INITIAL_ACTION_STATE: ActionState = { notice: null };

export const SESSION_MISMATCH_NOTICE =
  "This page can't continue this verification. Reopen the link from the site you were verifying with.";

export const UNAVAILABLE_NOTICE = "We couldn't reach the verification service. Please try again.";

export const RATE_LIMITED_NOTICE = "Too many attempts. Please wait a moment and try again.";
