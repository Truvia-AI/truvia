import { SERVICE_NAME, SERVICE_VERSION } from "@/lib/app-info";

// Liveness: the process is up. It has no dependencies, so it never calls the Core API.
// Rendered per request; never prerendered at build time.
export const dynamic = "force-dynamic";

export function GET(): Response {
  return Response.json(
    { status: "ok", service: SERVICE_NAME, version: SERVICE_VERSION },
    { headers: { "Cache-Control": "no-store" } },
  );
}
