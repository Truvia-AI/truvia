import "server-only";
import packageJson from "../../package.json";

/** Service name reported by GET /api/health (the Core API reports `core-api`). */
export const SERVICE_NAME = "dashboard";

/** Version of this build, compiled in from package.json at `next build`. */
export const SERVICE_VERSION: string = packageJson.version;
