import type { NextConfig } from "next";

/**
 * Static security headers for every response: pages, redirects, route handlers, static
 * files and error pages, including requests the proxy matcher skips (/api, prefetches,
 * assets). The per-request nonce CSP is set in src/proxy.ts.
 */
const securityHeaders = [
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Robots-Tag", value: "noindex" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Permissions-Policy", value: "camera=(self), microphone=(self)" },
];

/**
 * `no-store` everywhere except hashed build assets (/_next/static/*): identical for every
 * user and content-addressed, so they keep Next's `immutable` caching. A rule here would
 * otherwise replace it (observed with the standalone server).
 */
const NOT_BUILD_ASSETS = "/:path((?!_next/static/).*)";

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  // Keep `next dev` from writing or refreshing AGENTS.md in the app directory.
  agentRules: false,
  experimental: {
    agentUpgrade: false,
  },
  // The dev server logs raw request paths (/s/<client token>) and Server Function
  // arguments. Neither may reach a log (architecture §9, §10).
  logging: {
    incomingRequests: false,
    serverFunctions: false,
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      { source: NOT_BUILD_ASSETS, headers: [{ key: "Cache-Control", value: "no-store" }] },
    ];
  },
};

export default nextConfig;
