"""Sessions: short access tokens, rotating refresh tokens and the access-token denylist.

- Logging in starts a *family* (a session). Each refresh token is single use: redeeming it
  marks it used and issues a new access + refresh pair in the same family.
- Presenting a refresh token that was already used means two parties hold it, so the
  whole family is revoked and its unexpired access tokens go on the denylist.
- Logout revokes the caller's family the same way.
- Denylist rows expire with the token they block, and expired rows are purged.

Design notes: docs/adr/0002-refresh-token-rotation.md and 0004-denylist-and-short-tokens.md.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from . import audit
from .config import Settings
from .db import Connection, Database, iso, now
from .security import create_access_token, hash_refresh_token, new_refresh_token


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


class InvalidRefreshToken(Exception):
    """Unknown, expired or revoked refresh token."""


class RefreshTokenReused(InvalidRefreshToken):
    """A used refresh token was presented again; its family has been revoked."""

    def __init__(self, username: str) -> None:
        super().__init__("refresh token reuse")
        self.username = username


class TokenService:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def start_session(self, conn: Connection, user_id: int) -> TokenPair:
        family = secrets.token_urlsafe(16)
        created = datetime.now(UTC)
        expires = created + timedelta(hours=self.settings.refresh_token_hours)
        conn.execute(
            "INSERT INTO token_families (id, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (family, user_id, iso(created), iso(expires)),
        )
        return self._issue(conn, user_id, family)

    def rotate(self, refresh_token: str) -> TokenPair:
        """Redeem a refresh token for a new access + refresh pair in the same family."""
        token_hash = hash_refresh_token(refresh_token)
        with self.db.transaction() as conn:
            row = conn.one(
                "SELECT r.family_id, f.user_id, f.expires_at, f.revoked_at, u.username FROM refresh_tokens r"
                " JOIN token_families f ON f.id = r.family_id JOIN users u ON u.id = f.user_id WHERE r.token_hash = ?",
                (token_hash,),
            )
            if row is None or row["revoked_at"] is not None or row["expires_at"] <= now():
                raise InvalidRefreshToken
            # Claim the token atomically: of two concurrent redemptions only one updates a row.
            claimed = conn.execute(
                "UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL", (now(), token_hash)
            )
            if claimed:
                return self._issue(conn, row["user_id"], row["family_id"])
            self.revoke_family(conn, row["family_id"])
            audit.record(conn, row["username"], "token.reuse", "session revoked")
        # Raised after the transaction commits, so the revocation sticks.
        raise RefreshTokenReused(row["username"])

    def revoke_access(self, conn: Connection, jti: str, expires_at: int) -> None:
        expiry = iso(datetime.fromtimestamp(expires_at, UTC))
        conn.execute("INSERT INTO revoked_tokens (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING", (jti, expiry))

    def revoke_family(self, conn: Connection, family_id: str) -> None:
        conn.execute("UPDATE token_families SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now(), family_id))
        conn.execute(
            "INSERT INTO revoked_tokens (jti, expires_at)"
            " SELECT access_jti, access_expires_at FROM refresh_tokens WHERE family_id = ? AND access_expires_at > ?"
            " ON CONFLICT (jti) DO NOTHING",
            (family_id, now()),
        )

    def purge_expired(self, conn: Connection) -> None:
        """Drop denylist rows and families that can no longer matter."""
        at = now()
        conn.execute("DELETE FROM revoked_tokens WHERE expires_at <= ?", (at,))
        conn.execute("DELETE FROM refresh_tokens WHERE family_id IN (SELECT id FROM token_families WHERE expires_at <= ?)", (at,))
        conn.execute("DELETE FROM token_families WHERE expires_at <= ?", (at,))

    def _issue(self, conn: Connection, user_id: int, family_id: str) -> TokenPair:
        minutes = self.settings.access_token_minutes
        access, jti, access_expires = create_access_token(self.settings.secret_key, user_id, family_id, minutes)
        refresh = new_refresh_token()
        conn.execute(
            "INSERT INTO refresh_tokens (token_hash, family_id, access_jti, access_expires_at, issued_at) VALUES (?, ?, ?, ?, ?)",
            (hash_refresh_token(refresh), family_id, jti, iso(access_expires), now()),
        )
        return TokenPair(access, refresh, minutes * 60)
