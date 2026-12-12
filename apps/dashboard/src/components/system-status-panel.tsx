import type { ReactNode } from "react";
import type { DependencyCheck, Readiness } from "@/lib/core-api";
import type { SystemStatus } from "@/lib/system-status";

type Tone = "ok" | "warn" | "bad" | "neutral";

const TONE_CLASSES: Record<Tone, string> = {
  ok: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  warn: "bg-amber-50 text-amber-800 ring-amber-600/20",
  bad: "bg-red-50 text-red-700 ring-red-600/20",
  neutral: "bg-zinc-100 text-zinc-700 ring-zinc-500/20",
};

/** Dependencies the Core API reports today, in display order (docs/api/v1.md). */
const KNOWN_DEPENDENCIES = [
  { key: "postgres", name: "PostgreSQL" },
  { key: "redis", name: "Redis" },
  { key: "inference", name: "Inference service" },
] as const;

/**
 * Maps a status from the open v1 enum to a label and tone. Unrecognized values are
 * shown as unknown, never as healthy.
 */
function describeStatus(status: string): { label: string; tone: Tone } {
  switch (status) {
    case "ok":
      return { label: "Operational", tone: "ok" };
    case "degraded":
      return { label: "Degraded", tone: "warn" };
    case "unavailable":
      return { label: "Unavailable", tone: "bad" };
    default:
      return { label: status === "" ? "Unknown" : `Unknown (${status})`, tone: "neutral" };
  }
}

function summarize(status: string): string {
  switch (status) {
    case "ok":
      return "All dependencies are healthy.";
    case "degraded":
      return "The Core API is serving requests, but a non-critical dependency is failing.";
    case "unavailable":
      return "A critical dependency is failing, so the Core API is not ready to serve requests.";
    default:
      return "The Core API reported a status this dashboard does not recognize.";
  }
}

function Badge({ label, tone }: { label: string; tone: Tone }) {
  return (
    <span
      data-tone={tone}
      className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap ring-1 ring-inset ${TONE_CLASSES[tone]}`}
    >
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {label}
    </span>
  );
}

function NotAvailable({ label }: { label: string }) {
  return (
    <>
      <span aria-hidden="true">—</span>
      <span className="sr-only">{label}</span>
    </>
  );
}

function formatLatency(ms: number): string {
  return ms < 1 ? "< 1 ms" : `${Math.round(ms)} ms`;
}

function overallBadge(status: SystemStatus): { label: string; tone: Tone } {
  switch (status.kind) {
    case "ready":
      return describeStatus(status.readiness.status);
    case "unreachable":
      return { label: "Unreachable", tone: "bad" };
    case "error":
      return { label: "Error", tone: "bad" };
  }
}

/** Core API readiness, as reported by GET /health/ready. Pure: the page loads the data. */
export function SystemStatusPanel({ status }: { status: SystemStatus }) {
  return (
    <section
      aria-labelledby="system-status-title"
      className="overflow-hidden rounded-xl border border-zinc-200 bg-white shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-200 px-5 py-4">
        <div>
          <h2 id="system-status-title" className="text-base font-semibold text-zinc-900">
            System status
          </h2>
          <p className="mt-1 text-sm text-zinc-500">
            Core API readiness, checked each time this page loads.
          </p>
        </div>
        <div data-testid="overall-status">
          <Badge {...overallBadge(status)} />
        </div>
      </div>
      {status.kind === "ready" && <ReadyDetails readiness={status.readiness} />}
      {status.kind === "unreachable" && (
        <Notice title="Core API unreachable">
          {status.reason === "timeout"
            ? "The Core API did not respond in time."
            : "The dashboard could not connect to the Core API."}{" "}
          Check that the core-api service is running and that{" "}
          <code className="font-mono text-[0.9em]">TRUVIA_API_URL</code> points to it. This page
          checks again each time it loads.
        </Notice>
      )}
      {status.kind === "error" && (
        <Notice title="Core API error">
          {status.code === "bad_response"
            ? "The Core API sent a response this dashboard could not use."
            : "The Core API answered with an error, so its readiness is unknown."}
          <dl className="mt-3 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
            <dt className="text-zinc-500">HTTP status</dt>
            <dd className="text-zinc-900 tabular-nums">{status.status}</dd>
            <dt className="text-zinc-500">Code</dt>
            <dd className="font-mono text-zinc-900">{status.code}</dd>
            {status.requestId !== null && (
              <>
                <dt className="text-zinc-500">Request ID</dt>
                <dd className="font-mono break-all text-zinc-900">{status.requestId}</dd>
              </>
            )}
          </dl>
          {status.requestId !== null && (
            <p className="mt-3 text-xs text-zinc-500">
              Include the request ID when you report this problem.
            </p>
          )}
        </Notice>
      )}
    </section>
  );
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="px-5 py-5">
      <h3 className="text-sm font-semibold text-zinc-900">{title}</h3>
      <div className="mt-1 text-sm text-zinc-600">{children}</div>
    </div>
  );
}

function ReadyDetails({ readiness }: { readiness: Readiness }) {
  const known = new Set<string>(KNOWN_DEPENDENCIES.map((dependency) => dependency.key));
  const rows: { key: string; name: string; check: DependencyCheck | undefined }[] = [
    ...KNOWN_DEPENDENCIES.map(({ key, name }) => ({ key, name, check: readiness.checks[key] })),
    // Dependencies added to the Core API after this dashboard was built.
    ...Object.keys(readiness.checks)
      .filter((key) => !known.has(key))
      .sort()
      .map((key) => ({ key, name: key, check: readiness.checks[key] })),
  ];

  return (
    <>
      <div className="px-5 py-4">
        <p className="text-sm text-zinc-700">{summarize(readiness.status)}</p>
        <p className="mt-1 text-xs text-zinc-500">
          Reported by <span className="font-mono">{readiness.service}</span>{" "}
          <span className="font-mono">{readiness.version}</span>
        </p>
      </div>
      <div className="overflow-x-auto border-t border-zinc-200">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Core API dependencies</caption>
          <thead className="bg-zinc-50 text-xs font-medium text-zinc-500">
            <tr>
              <th scope="col" className="px-5 py-2 font-medium">
                Dependency
              </th>
              <th scope="col" className="px-5 py-2 font-medium">
                Status
              </th>
              <th scope="col" className="px-5 py-2 font-medium">
                Critical
              </th>
              <th scope="col" className="px-5 py-2 text-right font-medium">
                Latency
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100">
            {rows.map((row) => (
              <DependencyRow key={row.key} name={row.name} check={row.check} />
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function DependencyRow({ name, check }: { name: string; check: DependencyCheck | undefined }) {
  return (
    <tr>
      <th scope="row" className="px-5 py-3 font-medium whitespace-nowrap text-zinc-900">
        {name}
      </th>
      <td className="px-5 py-3">
        {check === undefined ? (
          <Badge label="Not reported" tone="neutral" />
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <Badge {...describeStatus(check.status)} />
            {check.error != null && (
              <span className="font-mono text-xs text-zinc-500">{check.error}</span>
            )}
            {check.detectors != null && (
              <span className="text-xs text-zinc-500">
                {check.detectors} {check.detectors === 1 ? "detector" : "detectors"}
              </span>
            )}
          </div>
        )}
      </td>
      <td className="px-5 py-3 text-zinc-700">
        {check === undefined ? <NotAvailable label="Unknown" /> : check.critical ? "Yes" : "No"}
      </td>
      <td className="px-5 py-3 text-right text-zinc-700 tabular-nums">
        {check?.latency_ms == null ? (
          <NotAvailable label="Not measured" />
        ) : (
          formatLatency(check.latency_ms)
        )}
      </td>
    </tr>
  );
}
