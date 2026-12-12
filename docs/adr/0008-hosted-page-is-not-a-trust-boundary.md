# The hosted page is not a trust boundary: decisions are fetched server-side only

The requirements say a business must verify results server-side and never trust a browser redirect or a client-side "verified" flag, and anyone holding a session's client token can script the hosted-page API, so nothing that reaches the end user's browser carries the result. The hosted page never shows the outcome, and the end user is sent back to the return URL exactly as stored, with nothing appended. The business obtains the decision only server-to-server, with its API key, for the session id it stored when creating the session.

## Considered Options

- **Single-use links (redeem and rotate).** Not adopted: a re-opened link must keep working until the session expires. Instead the link, which carries the client token, is treated like a password, since whoever holds it controls the session until it is submitted: it is returned only once, at session creation, exchanged for an HttpOnly cookie when opened so that it leaves the address bar, never logged raw, and masked at the edge.

## Consequences

- The business allows the action only if that session is `completed` with outcome `verified`, its external reference matches, and it has not already authorized another action. `processing` means pending, and `completed` alone does not mean verified.
