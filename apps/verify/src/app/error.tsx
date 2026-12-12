"use client"; // Error boundaries must be Client Components.

import { PageShell } from "@/components/page-shell";

/** Generic fallback for unexpected render errors. Shows no error details. */
export default function ErrorPage({ retry }: { retry: () => void }) {
  return (
    <PageShell title="Something went wrong">
      <p className="text-muted">
        Please try again. If the problem continues, return to the site that sent you here.
      </p>
      <button
        type="button"
        onClick={() => retry()}
        className="self-start rounded-lg bg-accent px-4 py-2.5 text-sm font-semibold text-accent-foreground hover:opacity-90"
      >
        Try again
      </button>
    </PageShell>
  );
}
