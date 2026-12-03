"""Password hashing, tokens and login throttling."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()
# Verifying against this hash for unknown users keeps the response time the
# same whether or not the username exists (no user enumeration by timing).
_DUMMY_HASH = _hasher.hash("not-a-real-password-placeholder")
ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_token(secret: str, subject: str, role: str, minutes: int) -> str:
    issued = datetime.now(UTC)
    claims = {"sub": subject, "role": role, "iat": issued, "exp": issued + timedelta(minutes=minutes)}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def decode_token(secret: str, token: str) -> dict:
    # Pinning the algorithm list blocks "alg: none" and algorithm-confusion tokens.
    return jwt.decode(token, secret, algorithms=[ALGORITHM], options={"require": ["exp", "sub", "role"]})


class LoginThrottle:
    """Sliding-window limit on failed logins per username and per client IP."""

    def __init__(self, attempts: int, window_seconds: int) -> None:
        self.attempts = attempts
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, at: float) -> deque[float]:
        q = self._failures[key]
        while q and at - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, *keys: str) -> bool:
        at = time.monotonic()
        return any(len(self._prune(k, at)) >= self.attempts for k in keys)

    def fail(self, *keys: str) -> None:
        at = time.monotonic()
        for k in keys:
            self._prune(k, at).append(at)

    def reset(self, *keys: str) -> None:
        for k in keys:
            self._failures.pop(k, None)
