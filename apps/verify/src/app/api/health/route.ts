import packageJson from "../../../../package.json";

// Rendered per request, never prerendered at build time.
export const dynamic = "force-dynamic";

/** Liveness: the process is up. No dependencies (architecture §11). */
export function GET(): Response {
  return Response.json(
    { status: "ok", service: "verify", version: packageJson.version },
    { headers: { "Cache-Control": "no-store" } },
  );
}
