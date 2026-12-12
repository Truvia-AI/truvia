// @vitest-environment node
import { describe, expect, it } from "vitest";
import { findTokenForBind } from "@/lib/session-token";
import { BIND_A, BIND_B, TOKEN_A, TOKEN_B } from "@/test/fixtures";

describe("findTokenForBind", () => {
  it("picks the token whose bind matches, whatever the order", () => {
    expect(findTokenForBind([TOKEN_B, TOKEN_A], BIND_A)).toBe(TOKEN_A);
    expect(findTokenForBind([TOKEN_A, TOKEN_B], BIND_B)).toBe(TOKEN_B);
  });

  it("gives null when no token belongs to the bind", () => {
    expect(findTokenForBind([TOKEN_A], BIND_B)).toBeNull();
    expect(findTokenForBind([], BIND_A)).toBeNull();
  });

  it("rejects a missing, empty, padded, uppercase or non-string bind", () => {
    expect(findTokenForBind([TOKEN_A], null)).toBeNull();
    expect(findTokenForBind([TOKEN_A], "")).toBeNull();
    expect(findTokenForBind([TOKEN_A], ` ${BIND_A}`)).toBeNull();
    expect(findTokenForBind([TOKEN_A], BIND_A.toUpperCase())).toBeNull();
    expect(findTokenForBind([TOKEN_A], new File([BIND_A], "bind.txt"))).toBeNull();
  });
});
