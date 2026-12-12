import { PageShell } from "@/components/page-shell";

export const INVALID_LINK_TITLE = "This verification link is invalid or has expired.";

/**
 * Shown at /invalid, at /session, and by /session/<bind> without a cookie for that session.
 * Deliberately no details.
 */
export function InvalidLink() {
  return (
    <PageShell title={INVALID_LINK_TITLE}>
      <p className="text-muted">
        If you still need to verify, return to the site that sent you here and start again.
      </p>
    </PageShell>
  );
}

/** The Core could not be reached or answered with an error. `retryHref`: this session's page. */
export function ServiceUnavailable({ retryHref }: { retryHref: string }) {
  return (
    <PageShell title={"We can't load this verification right now"}>
      <p className="text-muted">Please try again in a moment.</p>
      <p>
        <a className="font-medium text-accent underline underline-offset-4" href={retryHref}>
          Try again
        </a>
      </p>
    </PageShell>
  );
}
