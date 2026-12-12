import type { Metadata } from "next";
import Link from "next/link";
import { SidebarNav } from "@/components/sidebar-nav";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "Truvia", template: "%s · Truvia" },
  description: "Truvia customer dashboard",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full">
      <body className="flex min-h-full flex-col bg-zinc-50 font-sans text-zinc-900 antialiased">
        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-4 focus:z-50 focus:rounded-md focus:bg-white focus:px-3 focus:py-2 focus:text-sm focus:shadow"
        >
          Skip to content
        </a>
        <header className="sticky top-0 z-40 border-b border-zinc-200 bg-white">
          <div className="flex h-14 items-center gap-3 px-4 sm:px-6">
            <Link href="/" className="flex items-center gap-2 text-base font-semibold tracking-tight">
              <span
                aria-hidden="true"
                className="grid size-7 place-items-center rounded-md bg-zinc-900 text-sm font-bold text-white"
              >
                T
              </span>
              Truvia
            </Link>
            <span aria-hidden="true" className="text-zinc-300">
              /
            </span>
            <span className="text-sm text-zinc-500">Dashboard</span>
          </div>
        </header>
        <div className="flex flex-1 flex-col md:flex-row">
          <aside className="border-b border-zinc-200 bg-white md:w-56 md:shrink-0 md:border-r md:border-b-0">
            <SidebarNav />
          </aside>
          <main id="main" className="min-w-0 flex-1 px-4 py-8 sm:px-6 lg:px-10">
            <div className="mx-auto max-w-5xl">{children}</div>
          </main>
        </div>
      </body>
    </html>
  );
}
