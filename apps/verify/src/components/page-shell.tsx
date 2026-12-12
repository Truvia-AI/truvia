import type { ReactNode } from "react";

/** The card every page renders into: a product label, one heading and the body. */
export function PageShell({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <main className="w-full max-w-md rounded-2xl border border-border bg-surface p-6 shadow-sm sm:p-8">
      <p className="text-xs font-semibold tracking-widest text-muted uppercase">Truvia</p>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight text-balance">{title}</h1>
      {children ? <div className="mt-4 flex flex-col gap-4 text-sm leading-6">{children}</div> : null}
    </main>
  );
}
