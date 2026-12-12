// @vitest-environment node
import { describe, expect, it } from "vitest";
import { EnvError, serverEnv } from "@/lib/env";

function envError(env: Record<string, string | undefined>): EnvError {
  try {
    serverEnv(env);
  } catch (error) {
    if (error instanceof EnvError) return error;
    throw error;
  }
  throw new Error("expected serverEnv to throw");
}

describe("serverEnv", () => {
  it.each([
    "http://core-api:8080",
    "https://core.internal.example",
    "http://localhost:8080/",
    "http://[::1]:8080/core",
  ])("accepts %s", (url) => {
    expect(serverEnv({ TRUVIA_API_URL: url })).toEqual({ TRUVIA_API_URL: url });
  });

  it("returns only the variables it validates", () => {
    expect(serverEnv({ TRUVIA_API_URL: "http://core-api:8080", PATH: "/usr/bin" })).toEqual({
      TRUVIA_API_URL: "http://core-api:8080",
    });
  });

  it.each([undefined, ""])("requires TRUVIA_API_URL (%j)", (value) => {
    const error = envError({ TRUVIA_API_URL: value });
    expect(error.message).toBe("Invalid server environment: TRUVIA_API_URL is required");
    expect(error.variables).toEqual(["TRUVIA_API_URL"]);
  });

  it.each(["not a url", "core-api:8080", "/health", "ftp://core-api", "javascript:alert(1)"])(
    "rejects %j without echoing it",
    (value) => {
      const error = envError({ TRUVIA_API_URL: value });
      expect(error.message).toBe(
        "Invalid server environment: TRUVIA_API_URL must be an absolute http(s) URL",
      );
      expect(error.message).not.toContain(value);
    },
  );

  it.each([
    "http://admin:s3cret@core-api:8080",
    "http://core-api:8080/?token=s3cret",
    "http://core-api:8080/#s3cret",
  ])("rejects credentials, query strings and fragments without echoing them (%j)", (value) => {
    const error = envError({ TRUVIA_API_URL: value });
    expect(error.message).toBe(
      "Invalid server environment: TRUVIA_API_URL must not contain credentials, a query string or a fragment",
    );
    expect(error.message).not.toContain("s3cret");
  });
});
