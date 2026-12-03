# ADR 0004: Short access tokens plus a denylist, not short tokens alone

Status: accepted

## Context

A JWT is valid until it expires. Two common ways to make logout and compromise response
real: keep access tokens so short that revocation does not matter, or check every token
against a server-side denylist.

## Decision

Do both:

- Access tokens live 5 minutes (`ACCESS_TOKEN_MINUTES`).
- Every authenticated request runs one indexed lookup that combines "user exists" with
  "this `jti` is not revoked" (`NOT EXISTS` on `revoked_tokens`).
- A denylist row stores the `jti` and the token's own expiry, and is deleted once the
  token would have expired anyway, so the table holds at most a few minutes of revocations.

## Why not short tokens alone

- "Logout" would leave a working token for up to 5 minutes. For an incident tracker that
  stores details of live intrusions, a stolen session must stop working the moment it is
  detected (refresh-token reuse, ADR 0002) or the user logs out.
- Without a server-side record, refresh-token reuse detection could kill the refresh token
  but not the access tokens already handed out from it.

## Why not a session table instead of JWTs

The denylist is only consulted for revoked tokens, which are rare and short-lived. A full
session lookup would work as well at this scale, but would make the JWT pointless. The
current design keeps stateless verification (signature, expiry, audience) and adds one
cheap negative lookup.

## Consequences

- One extra indexed query per request (folded into the user lookup, so no extra round trip).
- The denylist is in the database, so it is shared by every replica, unlike the login
  throttle.
- If the database is down, authentication fails closed.
