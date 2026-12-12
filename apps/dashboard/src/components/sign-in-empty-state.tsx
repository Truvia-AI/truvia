import type { ReactNode } from "react";
import { InlineCode } from "@/components/inline-code";

/**
 * Honest empty state for resource pages. Dashboard sign-in is the next milestone
 * (architecture §4.3, §17); until then the dashboard has no access to tenant data.
 */
export function SignInEmptyState({ children }: { children: ReactNode }) {
  return (
    <section
      aria-labelledby="sign-in-empty-state-title"
      className="rounded-xl border border-dashed border-zinc-300 bg-white px-6 py-10"
    >
      <div className="mx-auto max-w-xl text-center">
        <div
          aria-hidden="true"
          className="mx-auto grid size-10 place-items-center rounded-full bg-zinc-100 text-zinc-500"
        >
          <svg viewBox="0 0 20 20" fill="currentColor" className="size-5">
            <path
              fillRule="evenodd"
              d="M10 1a4.5 4.5 0 0 0-4.5 4.5V9H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-6a2 2 0 0 0-2-2h-.5V5.5A4.5 4.5 0 0 0 10 1Zm3 8V5.5a3 3 0 1 0-6 0V9h6Z"
              clipRule="evenodd"
            />
          </svg>
        </div>
        <h2 id="sign-in-empty-state-title" className="mt-4 text-base font-semibold text-zinc-900">
          Dashboard sign-in is not available yet
        </h2>
        <p className="mt-2 text-sm text-zinc-600">
          Until it is, the dashboard cannot read your organization&apos;s data, so there is
          nothing to show here.
        </p>
        <div className="mt-2 text-sm text-zinc-600">{children}</div>
      </div>

      <div className="mx-auto mt-8 max-w-xl rounded-lg bg-zinc-50 p-4 text-left text-sm">
        <h3 className="font-medium text-zinc-900">Get started without the dashboard</h3>
        <dl className="mt-3 space-y-3">
          <div>
            <dt>
              <InlineCode>make bootstrap</InlineCode>
            </dt>
            <dd className="mt-1 text-zinc-600">
              Run it in the repository root to create a tenant, a project and an API key. The
              key is printed once, so store it in your secret manager.
            </dd>
          </div>
          <div>
            <dt>
              <InlineCode>docs/api/v1.md</InlineCode>
            </dt>
            <dd className="mt-1 text-zinc-600">
              The API your backend calls to create policies and verification sessions and to
              read decisions.
            </dd>
          </div>
        </dl>
      </div>
    </section>
  );
}
