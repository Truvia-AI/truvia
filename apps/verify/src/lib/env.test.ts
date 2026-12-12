// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { serverEnv } from "@/lib/env";

function errorMessage(): string {
  try {
    serverEnv();
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  throw new Error("serverEnv() did not throw");
}

describe("serverEnv", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("derives the __Secure- cookie from an https public origin", () => {
    vi.stubEnv("TRUVIA_API_URL", "http://core-api:8080");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com");
    expect(serverEnv()).toEqual({
      apiUrl: "http://core-api:8080",
      sessionCookie: { name: "__Secure-truvia_cs", secure: true },
    });
  });

  it("derives the plain cookie from a loopback http origin", () => {
    vi.stubEnv("TRUVIA_API_URL", "http://localhost:8080");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
    expect(serverEnv().sessionCookie).toEqual({ name: "truvia_cs", secure: false });
  });

  it("names a missing variable", () => {
    vi.stubEnv("TRUVIA_API_URL", undefined);
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
    expect(errorMessage()).toBe("Invalid server environment: TRUVIA_API_URL is required");
  });

  it("names both variables when both are missing", () => {
    vi.stubEnv("TRUVIA_API_URL", undefined);
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", undefined);
    expect(errorMessage()).toBe(
      "Invalid server environment: TRUVIA_API_URL is required; TRUVIA_VERIFY_BASE_URL is required",
    );
  });

  it("rejects a non-http Core URL without echoing it", () => {
    vi.stubEnv("TRUVIA_API_URL", "ftp://core-api");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
    expect(errorMessage()).toBe(
      "Invalid server environment: TRUVIA_API_URL must be an absolute http(s) URL",
    );
  });

  it.each([
    ["credentials", "http://user:hunter2@core-api:8080"],
    ["a user name only", "http://hunter2@core-api:8080"],
    ["a query", "http://core-api:8080/?hunter2=1"],
    ["an empty query", "http://core-api:8080/?"],
    ["a fragment", "http://core-api:8080/#hunter2"],
    ["an empty fragment", "http://core-api:8080/#"],
  ])("rejects a Core URL with %s without echoing it", (_name, value) => {
    vi.stubEnv("TRUVIA_API_URL", value);
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
    const message = errorMessage();
    expect(message).toBe(
      "Invalid server environment: TRUVIA_API_URL must not contain credentials, a query string or a fragment",
    );
    expect(message).not.toMatch(/hunter2|core-api/);
  });

  it("accepts a Core URL with a base path", () => {
    vi.stubEnv("TRUVIA_API_URL", "http://gw:8080/core/");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001");
    expect(serverEnv().apiUrl).toBe("http://gw:8080/core/");
  });

  it("rejects plain http on a public host without echoing the value", () => {
    vi.stubEnv("TRUVIA_API_URL", "http://core-api:8080");
    vi.stubEnv("TRUVIA_VERIFY_BASE_URL", "http://verify.example.com");
    const message = errorMessage();
    expect(message).toMatch(/^Invalid server environment: TRUVIA_VERIFY_BASE_URL must use https/);
    expect(message).not.toContain("verify.example.com");
    expect(message).not.toContain("core-api");
  });
});
