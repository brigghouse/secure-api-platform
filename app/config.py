"""Runtime settings, read from environment variables only.

Nothing secret has a usable default: the service refuses to start without
SECRET_KEY, so a forgotten variable fails loudly instead of running with a
known key.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    secret_key: str
    database_path: str
    token_minutes: int
    login_attempts: int
    login_window_seconds: int


def load_settings() -> Settings:
    secret = os.environ.get("SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError("SECRET_KEY must be set and at least 32 characters long")
    return Settings(
        secret_key=secret,
        database_path=os.environ.get("DATABASE_PATH", "incidents.db"),
        token_minutes=int(os.environ.get("TOKEN_MINUTES", "30")),
        login_attempts=int(os.environ.get("LOGIN_ATTEMPTS", "5")),
        login_window_seconds=int(os.environ.get("LOGIN_WINDOW_SECONDS", "300")),
    )
