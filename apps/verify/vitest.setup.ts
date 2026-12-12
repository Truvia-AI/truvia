import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// Vitest does not enable globals, so Testing Library cannot register its own auto-cleanup.
afterEach(() => {
  cleanup();
});
