"""Password hashing, access tokens and login throttling."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import deque
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()
# Verifying against this hash for unknown users keeps the response time the
# same whether or not the username exists (no user enumeration by timing).
_DUMMY_HASH = _hasher.hash("not-a-real-password-placeholder")
ALGORITHM = "HS256"
ISSUER = AUDIENCE = "incident-tracker-api"
REQUIRED_CLAIMS = ["exp", "iat", "sub", "jti", "sid", "iss", "aud"]


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_access_token(secret: str, user_id: int, session_id: str, minutes: int) -> tuple[str, str, datetime]:
    """Return (token, jti, expiry). `sid` ties the token to its refresh-token family."""
    issued = datetime.now(UTC)
    expires = issued + timedelta(minutes=minutes)
    jti = secrets.token_urlsafe(16)
    claims = {
        "sub": str(user_id),  # the immutable id, not the username
        "sid": session_id,
        "jti": jti,
        "iat": issued,
        "exp": expires,
        "iss": ISSUER,
        "aud": AUDIENCE,
    }
    return jwt.encode(claims, secret, algorithm=ALGORITHM), jti, expires


def decode_access_token(secret: str, token: str) -> dict:
    # Pinning the algorithm list blocks "alg: none" and algorithm-confusion tokens.
    return jwt.decode(
        token, secret, algorithms=[ALGORITHM], audience=AUDIENCE, issuer=ISSUER, options={"require": REQUIRED_CLAIMS}
    )


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    # 256 random bits cannot be guessed, so a fast hash is enough: its job is only that a
    # copy of the database does not contain usable tokens.
    return hashlib.sha256(token.encode()).hexdigest()


class LoginThrottle:
    """Sliding-window limit on failed logins per username and per client IP.

    Keys whose failures have all aged out are dropped, so spraying random usernames
    cannot grow memory without bound. In-process only: see README "Limits".
    """

    def __init__(self, attempts: int, window_seconds: int, sweep_above: int = 10_000) -> None:
        self.attempts = attempts
        self.window = window_seconds
        self.sweep_above = sweep_above
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()  # endpoints run in a thread pool

    def _count(self, key: str, at: float) -> int:
        q = self._failures.get(key)
        if q is None:
            return 0
        while q and at - q[0] > self.window:
            q.popleft()
        if not q:
            del self._failures[key]
        return len(q)

    def blocked(self, *keys: str) -> bool:
        at = time.monotonic()
        with self._lock:
            return any(self._count(k, at) >= self.attempts for k in keys)

    def fail(self, *keys: str) -> None:
        at = time.monotonic()
        with self._lock:
            if len(self._failures) > self.sweep_above:
                for k in list(self._failures):
                    self._count(k, at)
            for k in keys:
                self._failures.setdefault(k, deque()).append(at)

    def reset(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._failures.pop(k, None)

    def __len__(self) -> int:
        return len(self._failures)
