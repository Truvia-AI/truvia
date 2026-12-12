// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { register } from "@/instrumentation";

let exitMock: MockInstance<typeof process.exit>;
let errorMock: MockInstance<typeof console.error>;

beforeEach(() => {
  vi.stubEnv("NEXT_RUNTIME", "nodejs");
  exitMock = vi.spyOn(process, "exit").mockImplementation(() => undefined as never);
  errorMock = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("register", () => {
  it("starts normally with a valid environment", async () => {
    vi.stubEnv("TRUVIA_API_URL", "http://core-api:8080");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");

    await register();

    expect(exitMock).not.toHaveBeenCalled();
  });

  it("exits with 1 and names the invalid variable without echoing its value", async () => {
    vi.stubEnv("TRUVIA_API_URL", "http://core-api:8080");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://verify.example.com");

    await register();

    expect(exitMock).toHaveBeenCalledExactlyOnceWith(1);
    const message = String(errorMock.mock.calls[0]?.[0]);
    expect(message).toContain("TRUVIA_VERIFY_BASE_URL");
    expect(message).not.toContain("verify.example.com");
  });

  it("exits when a variable is missing", async () => {
    vi.stubEnv("TRUVIA_API_URL", undefined);
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");

    await register();

    expect(exitMock).toHaveBeenCalledExactlyOnceWith(1);
    expect(String(errorMock.mock.calls[0]?.[0])).toContain("TRUVIA_API_URL");
  });
});
