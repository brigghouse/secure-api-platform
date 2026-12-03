# ADR 0002: Rotating refresh tokens with family revocation on reuse

Status: accepted

## Context

Short access tokens limit the damage of a stolen token, but users must not log in every
five minutes. A refresh token fixes that, and becomes the most valuable thing to steal.

## Decision

- Logging in creates a **family** (`token_families`): one session with a fixed absolute
  expiry (`REFRESH_TOKEN_HOURS`, default 12). Rotation never extends it.
- Each refresh token is 256 random bits (`secrets.token_urlsafe(32)`), opaque rather than a
  JWT, and stored only as a SHA-256 hash. A fast hash is enough because the input cannot be
  guessed; the point is that a database dump contains no usable tokens.
- Each refresh token is **single use**. Redeeming one marks it used with a conditional
  `UPDATE ... WHERE used_at IS NULL` and issues a new access + refresh pair in the same
  family. Two concurrent redemptions cannot both succeed: only one `UPDATE` changes a row.
- Presenting a **used** token means two parties hold it. The whole family is revoked, every
  unexpired access token issued in it goes on the denylist (each refresh-token row records
  the `jti` of the access token issued with it), the event is written to the audit log in
  the same transaction, and `incident_api_refresh_token_reuse_total` is incremented.
- Access tokens carry `sid` (the family ID), so logout can end the whole session.

## Consequences

- A thief who uses a stolen refresh token first gets at most one rotation before the real
  user's next refresh kills the session for both. If the thief is second, the theft is
  detected immediately.
- A client that retries a refresh after a network error (same token twice) is logged out.
  There is deliberately no grace window; clients must serialise refreshes.
- Each login adds rows; expired families and their tokens are purged on login.

## Alternatives rejected

- **Long-lived access tokens only**: no revocation, long exposure.
- **Refresh tokens as JWTs**: they would need a server-side record anyway to be single-use,
  so the signature buys nothing, and an access/refresh confusion bug becomes possible.
- **Argon2 for refresh-token hashes**: costs CPU on every refresh to protect against
  guessing that is already infeasible.
