"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

export const PROCESSING_POLL_INTERVAL_MS = 2_000;

/**
 * Re-renders the page every 2 s while the session is `processing`. Once the status
 * changes, the page renders another state and this component unmounts, which stops it.
 */
export function RefreshWhileProcessing() {
  const router = useRouter();

  useEffect(() => {
    const timer = window.setInterval(() => router.refresh(), PROCESSING_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [router]);

  return null;
}
