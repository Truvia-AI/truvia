import type { Metadata } from "next";
import { PageHeader } from "@/components/page-header";
import { InlineCode } from "@/components/inline-code";
import { SystemStatusPanel } from "@/components/system-status-panel";
import { loadSystemStatus } from "@/lib/system-status";

export const metadata: Metadata = { title: "Overview" };

// Readiness is read from the Core API on every request: never prerender this page, so
// `next build` needs no runtime environment.
export const dynamic = "force-dynamic";

export default async function OverviewPage() {
  const status = await loadSystemStatus();
  return (
    <>
      <PageHeader
        title="Overview"
        description="Health of the Truvia Core API and the services it depends on."
      />
      <div className="space-y-6">
        <SystemStatusPanel status={status} />
        <section
          aria-labelledby="getting-started-title"
          className="rounded-xl border border-zinc-200 bg-white px-5 py-4 shadow-xs"
        >
          <h2 id="getting-started-title" className="text-base font-semibold text-zinc-900">
            Getting started
          </h2>
          <p className="mt-1 text-sm text-zinc-600">
            Dashboard sign-in is not available yet. Create a tenant, a project and an API key
            with <InlineCode>make bootstrap</InlineCode>, then integrate your backend with the API
            described in <InlineCode>docs/api/v1.md</InlineCode>.
          </p>
        </section>
      </div>
    </>
  );
}
