import type { EngineKind } from "@/lib/core-client";

const ENGINE_LABELS: Record<EngineKind, string> = {
  face_liveness: "Selfie and liveness check",
  document: "Identity document check",
  voice: "Voice check",
  media: "Photo or video check",
  bot_device: "Device check",
  challenge: "Interactive challenge",
};

/** Human-readable name of a step. Engine kinds added later get a generic label. */
export function engineLabel(engine: EngineKind | "unknown"): string {
  return engine === "unknown" ? "Additional verification step" : ENGINE_LABELS[engine];
}
