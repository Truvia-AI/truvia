import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Truvia verification",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

// Every route must render per request so Next can stamp the per-request CSP nonce on its
// scripts (src/proxy.ts). Set once here; it applies to every page under this layout.
export const dynamic = "force-dynamic";

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="flex min-h-full flex-col items-center px-4 py-12 sm:py-20">{children}</body>
    </html>
  );
}
