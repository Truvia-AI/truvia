// @vitest-environment node
import { describe, expect, it } from "vitest";
import { returnLink } from "@/lib/return-url";

describe("returnLink", () => {
  it("accepts https and keeps the URL exactly as stored", () => {
    const value = "https://app.example.com/after-verification?flow=signup";
    expect(returnLink(value)).toEqual({ href: value, host: "app.example.com" });
  });

  it("shows the port in the host when there is one", () => {
    expect(returnLink("https://app.example.com:8443/done")?.host).toBe("app.example.com:8443");
  });

  it.each([
    ["localhost", "http://localhost:8000/done", "localhost:8000"],
    ["127.0.0.1", "http://127.0.0.1/done", "127.0.0.1"],
    ["[::1]", "http://[::1]:5173/done", "[::1]:5173"],
  ])("accepts plain http on exactly %s", (_name, value, host) => {
    expect(returnLink(value)).toEqual({ href: value, host });
  });

  it.each([
    ["missing", null],
    ["undefined", undefined],
    ["empty", ""],
    ["plain http on a public host", "http://app.example.com/done"],
    ["plain http on a look-alike host", "http://localhost.evil.example/done"],
    ["plain http on another loopback address", "http://127.0.0.2/done"],
    ["javascript:", "javascript:alert(1)"],
    ["javascript: with an embedded newline", "java\nscript:alert(1)"],
    ["data:", "data:text/html,<script>alert(1)</script>"],
    ["a relative URL", "/after-verification"],
    ["a protocol-relative URL", "//app.example.com/done"],
    ["credentials", "https://user:pass@app.example.com/done"],
    ["a fragment", "https://app.example.com/done#token"],
    ["longer than 2048 characters", `https://app.example.com/${"a".repeat(2048)}`],
  ])("rejects %s", (_name, value) => {
    expect(returnLink(value)).toBeNull();
  });
});
