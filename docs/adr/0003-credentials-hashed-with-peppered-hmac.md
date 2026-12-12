# Credentials stored as peppered HMAC-SHA256 and looked up by hash

API keys and client tokens are 256-bit random secrets, so Truvia stores each as an HMAC-SHA256 under a key derived from a server-side root secret (the pepper), with a separate derived key per credential type, and authenticates by looking that hash up in a unique index; the plaintext is shown exactly once. The pepper means a database leak alone does not let anyone verify guessed credentials offline, and domain separation means one derived key cannot forge the other credential type.

## Considered Options

- **bcrypt or argon2.** Not used: slow, salted hashes protect low-entropy secrets such as passwords, which these are not. Salting also rules out finding a credential by its hash, so every request would need a separate identifier plus a deliberately slow comparison.

## Consequences

- Rotating the pepper invalidates every credential at once, including the client tokens of sessions in progress, because the hashes cannot be recomputed without plaintexts Truvia never kept. Rotation is a manual runbook, not automated (architecture §5.4): re-issue every key with `truvia admin create-key`, then revoke the old ones with `truvia admin revoke-key`.
- The scheme covers only secrets Truvia has to verify. Secrets Truvia must use itself, such as the future webhook signing secrets, are the opposite case: they must be stored encrypted and recoverable.
