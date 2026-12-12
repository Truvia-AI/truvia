import { SessionView } from "@/app/session/session-view";
import { InvalidLink, ServiceUnavailable } from "@/components/messages";
import { CoreApiError, getClientSession, type ClientSession } from "@/lib/core-client";
import { logCoreError } from "@/lib/log";
import { isSessionBind, sessionPath } from "@/lib/session-cookie";
import { readSessionToken } from "@/lib/session-token";

/**
 * The view of the session in the URL: only the cookie whose token hashes to the route's
 * `bind` is used, so a link opened later in this browser cannot change what this tab
 * shows (architecture §9). Dynamic: rendered, and re-validated with the Core, on every
 * request.
 */
export default async function SessionPage({ params }: PageProps<"/session/[bind]">) {
  const { bind } = await params;
  if (!isSessionBind(bind)) return <InvalidLink />;

  const token = await readSessionToken(bind);
  if (!token) return <InvalidLink />;

  let session: ClientSession;
  try {
    session = await getClientSession(token);
  } catch (error) {
    if (!(error instanceof CoreApiError)) throw error;
    logCoreError("/session/[bind]", error);
    return error.kind === "invalid_or_expired" ? (
      <InvalidLink />
    ) : (
      <ServiceUnavailable retryHref={sessionPath(bind)} />
    );
  }

  return <SessionView session={session} bind={bind} />;
}
