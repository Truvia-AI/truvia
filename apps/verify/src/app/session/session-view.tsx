import { ActionForm } from "@/app/session/action-form";
import { completeAction, startAction } from "@/app/session/actions";
import { RefreshWhileProcessing } from "@/app/session/refresh-while-processing";
import { PageShell } from "@/components/page-shell";
import type { ClientCheck, ClientSession } from "@/lib/core-client";
import { engineLabel } from "@/lib/engine-labels";
import { returnLink } from "@/lib/return-url";

export const STEP_UNAVAILABLE = "This step isn't available yet";

const START_AGAIN = "If you still need to verify, return to the site that sent you here and start again.";

/**
 * The end user's view of a session, by lifecycle status. It never shows an outcome: the
 * client API does not return one, and `completed` only means *submitted*.
 */
export function SessionView({ session, bind }: { session: ClientSession; bind: string }) {
  switch (session.status) {
    case "created":
      return (
        <PageShell title={"Verify it's you"}>
          <p>Complete the steps below to continue.</p>
          <CheckList checks={session.checks} />
          <ActionForm action={startAction} bind={bind} label="Start" pendingLabel="Starting…" />
        </PageShell>
      );
    case "in_progress":
      return (
        <PageShell title={"Verify it's you"}>
          <p>When you have finished the steps below, submit your verification.</p>
          <CheckList checks={session.checks} />
          <ActionForm action={completeAction} bind={bind} label="Submit" pendingLabel="Submitting…" />
        </PageShell>
      );
    case "processing":
      return (
        <PageShell title="Processing">
          <p role="status">
            Your verification is being processed. This page updates automatically.
          </p>
          <RefreshWhileProcessing />
        </PageShell>
      );
    case "completed": {
      const link = returnLink(session.return_url);
      return (
        <PageShell title="Verification submitted">
          <p>Thank you. Your verification has been submitted.</p>
          {link ? (
            <a
              href={link.href}
              rel="noreferrer"
              className="self-start rounded-lg bg-accent px-4 py-2.5 text-sm font-semibold text-accent-foreground hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
            >
              Return to {link.host}
            </a>
          ) : (
            <p className="text-muted">You can close this page.</p>
          )}
        </PageShell>
      );
    }
    case "canceled":
      return (
        <PageShell title="This verification is no longer active">
          <p className="text-muted">{START_AGAIN}</p>
        </PageShell>
      );
    case "expired":
      return (
        <PageShell title="This verification has expired">
          <p className="text-muted">{START_AGAIN}</p>
        </PageShell>
      );
    case "unknown":
      return (
        <PageShell title={"This verification can't continue here"}>
          <p className="text-muted">{START_AGAIN}</p>
        </PageShell>
      );
    default: {
      // Compile-time exhaustiveness: a status added to ClientSession must be handled above.
      const unhandled: never = session.status;
      return unhandled;
    }
  }
}

function CheckList({ checks }: { checks: ClientCheck[] }) {
  // The Core already omits passive checks (bot_device) from the client view (§7).
  const steps = checks.filter((check) => check.engine !== "bot_device");
  if (steps.length === 0) {
    return <p className="text-muted">No steps need your input.</p>;
  }

  return (
    <ol aria-label="Steps" className="divide-y divide-border rounded-xl border border-border">
      {steps.map((check) => (
        <li key={check.id} className="px-4 py-3">
          <p className="font-medium">{engineLabel(check.engine)}</p>
          {check.availability === "available" ? null : <p className="text-muted">{STEP_UNAVAILABLE}</p>}
        </li>
      ))}
    </ol>
  );
}
