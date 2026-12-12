import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  resolve: {
    // Vite 8 resolves tsconfig "paths" (the @/* alias) natively.
    tsconfigPaths: true,
    alias: {
      // `server-only` throws unless resolved with the "react-server" condition, which
      // Vitest does not use. Point it at the package's own no-op file.
      "server-only": fileURLToPath(new URL("./node_modules/server-only/empty.js", import.meta.url)),
    },
  },
  test: {
    // Components render in jsdom; server modules opt into `// @vitest-environment node`.
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["./vitest.setup.ts"],
  },
});
