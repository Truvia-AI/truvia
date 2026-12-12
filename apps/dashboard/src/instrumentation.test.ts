// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { register } from "@/instrumentation";

function spyOnExit() {
  // Record the call instead of ending the test process.
  return vi.spyOn(process, "exit").mockImplementation((() => undefined) as typeof process.exit);
}

describe("register() at server startup", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it.each([
    ["missing", undefined],
    ["invalid", "ftp://admin:hunter2@core-api"],
  ])(
    "exits with status 1 when TRUVIA_API_URL is %s, naming the variable but not its value",
    async (_label, value) => {
      vi.stubEnv("NEXT_RUNTIME", "nodejs");
      vi.stubEnv("TRUVIA_API_URL", value);
      const exit = spyOnExit();
      const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});

      await register();

      expect(exit).toHaveBeenCalledWith(1);
      expect(consoleError).toHaveBeenCalledOnce();
      const message = String(consoleError.mock.calls[0]?.[0]);
      expect(message).toMatch(/^Invalid server environment: TRUVIA_API_URL /);
      expect(message).not.toContain("hunter2");
    },
  );

  it("lets the server start when TRUVIA_API_URL is valid", async () => {
    vi.stubEnv("NEXT_RUNTIME", "nodejs");
    vi.stubEnv("TRUVIA_API_URL", "http://core-api:8080");
    const exit = spyOnExit();

    await register();

    expect(exit).not.toHaveBeenCalled();
  });

  it("does nothing outside the Node.js runtime", async () => {
    vi.stubEnv("NEXT_RUNTIME", "edge");
    vi.stubEnv("TRUVIA_API_URL", undefined);
    const exit = spyOnExit();

    await register();

    expect(exit).not.toHaveBeenCalled();
  });
});
