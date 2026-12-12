// @vitest-environment node
import { describe, expect, it } from "vitest";
import { isClientToken, sessionBind } from "@/lib/client-token";
import { BIND_A, BIND_B, TOKEN_A, TOKEN_B } from "@/test/fixtures";

describe("isClientToken", () => {
  it("accepts tvcs_ followed by exactly 43 base62 characters", () => {
    expect(isClientToken(TOKEN_A)).toBe(true);
    expect(isClientToken(`tvcs_${"0".repeat(43)}`)).toBe(true);
    expect(isClientToken(`tvcs_${"Zz9".repeat(14)}a`)).toBe(true);
  });

  it.each([
    ["empty", ""],
    ["prefix only", "tvcs_"],
    ["42 characters", `tvcs_${"a".repeat(42)}`],
    ["44 characters", `tvcs_${"a".repeat(44)}`],
    ["wrong prefix", `tvcx_${"a".repeat(43)}`],
    ["upper-case prefix", `TVCS_${"a".repeat(43)}`],
    ["API key", `tvsk_test_${"a".repeat(43)}`],
    ["non-base62 character", `tvcs_${"a".repeat(42)}-`],
    ["URL-encoded character", `tvcs_${"a".repeat(40)}%2F`],
    ["trailing newline", `${TOKEN_A}\n`],
    ["leading space", ` ${TOKEN_A}`],
    ["non-ASCII digit", `tvcs_${"a".repeat(42)}٣`],
  ])("rejects %s", (_name, value) => {
    expect(isClientToken(value)).toBe(false);
  });

  it("rejects non-strings", () => {
    expect(isClientToken(undefined)).toBe(false);
    expect(isClientToken(null)).toBe(false);
    expect(isClientToken(42)).toBe(false);
  });
});

describe("sessionBind", () => {
  it("is the first 16 hex characters of SHA-256(token)", () => {
    expect(sessionBind(TOKEN_A)).toBe(BIND_A);
    expect(sessionBind(TOKEN_B)).toBe(BIND_B);
  });

  it("is lower-case hex of length 16", () => {
    expect(sessionBind(TOKEN_A)).toMatch(/^[0-9a-f]{16}$/);
  });
});
