// Runs once per server process, before it handles requests (never during `next build`).
// Next only logs an error thrown here and keeps serving 500s, so exit explicitly to fail
// fast on invalid configuration. The message names the variable and never its value.
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { serverEnv } = await import("@/lib/env");
    try {
      serverEnv();
    } catch (error) {
      console.error(error instanceof Error ? error.message : "Invalid server environment");
      process.exit(1);
    }
  }
}
