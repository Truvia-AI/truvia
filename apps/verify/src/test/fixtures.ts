// Test-only helpers. Nothing here is imported by application code.

/** Two well-formed client tokens and their binds (first 16 hex chars of SHA-256). */
export const TOKEN_A = "tvcs_jbyXsAQ2QEsriPIWfXKyBUaJH20OeZGSyxKCptx0uJ0";
export const BIND_A = "4fb1027a8dce1a75";
export const TOKEN_B = "tvcs_iFqMT5PXMJiHk1munZdHz79sAANKO1xNZTFAHPES66g";
export const BIND_B = "945af4c7117d61f3";

export const CORE_URL = "http://core.test";

/** A client_session body as the Core returns it (docs/api/v1.md). */
export function clientSessionBody(overrides: Record<string, unknown> = {}) {
  return {
    object: "client_session",
    status: "created",
    expires_at: "2030-01-01T00:30:00Z",
    return_url: "https://app.example.com/after-verification",
    checks: [
      {
        id: "chk_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c",
        key: "face_liveness",
        engine: "face_liveness",
        status: "pending",
        availability: "unavailable",
      },
    ],
    ...overrides,
  };
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

/** An RFC 9457 problem response in the Core's shape (architecture §11). */
export function problemResponse(status: number, code: string): Response {
  return new Response(
    JSON.stringify({
      type: `urn:truvia:problem:${code}`,
      title: code,
      status,
      code,
      detail: "Problem detail.",
      request_id: "req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c",
    }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}
