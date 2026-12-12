import { PageShell } from "@/components/page-shell";

export default function NotFound() {
  return (
    <PageShell title="Page not found">
      <p className="text-muted">Open the verification link you received to continue.</p>
    </PageShell>
  );
}
