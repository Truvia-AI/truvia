// Runs once per server process, before it handles requests (never during `next build`).
// Next.js only logs an error thrown here and keeps serving 500s, so exit explicitly to
// fail fast on invalid configuration (architecture §13, §16.1).
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { EnvError, serverEnv } = await import("@/lib/env");
    try {
      serverEnv();
    } catch (error) {
      // EnvError messages name the variables and never echo their values.
      console.error(error instanceof EnvError ? error.message : "Invalid server environment");
      process.exit(1);
    }
  }
}
