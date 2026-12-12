import type { ReactNode } from "react";

/** An inline command, path or endpoint. */
export function InlineCode({ children }: { children: ReactNode }) {
  return (
    <code className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-[0.85em] text-zinc-900">
      {children}
    </code>
  );
}
