// Pure helpers (no Next.js imports) so they can be unit-tested and imported by proxy.ts.

/** 128 random bits, base64. Next only accepts nonces matching [A-Za-z0-9+/_-]+={0,2}. */
export function generateNonce(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
}

/** Per-request Content-Security-Policy. The app loads no third-party resources. */
export function buildCsp(nonce: string, isDev: boolean): string {
  return [
    "default-src 'self'",
    // 'unsafe-eval' only in development: React uses eval for dev-only debugging.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    // Development injects nonce-less <style> tags for CSS HMR. Browsers ignore
    // 'unsafe-inline' whenever a nonce is present, so development omits the nonce.
    isDev ? "style-src 'self' 'unsafe-inline'" : `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "object-src 'none'",
  ].join("; ");
}
