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
    database_url: str = "sqlite:///incidents.db"
    access_token_minutes: int = 5
    refresh_token_hours: int = 12
    login_attempts: int = 5
    login_window_seconds: int = 300
    metrics_enabled: bool = True
    docs_enabled: bool = False


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def _database_url() -> str:
    # DATABASE_URL selects the engine; DATABASE_PATH (version 1) still means a SQLite file.
    if url := os.environ.get("DATABASE_URL"):
        return url
    if path := os.environ.get("DATABASE_PATH"):
        return f"sqlite:///{path}"
    return Settings.database_url


def load_settings() -> Settings:
    secret = os.environ.get("SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError("SECRET_KEY must be set and at least 32 characters long")
    return Settings(
        secret_key=secret,
        database_url=_database_url(),
        # TOKEN_MINUTES is the version 1 name, still honoured so existing deployments keep working.
        access_token_minutes=int(os.environ.get("ACCESS_TOKEN_MINUTES", os.environ.get("TOKEN_MINUTES", "5"))),
        refresh_token_hours=int(os.environ.get("REFRESH_TOKEN_HOURS", "12")),
        login_attempts=int(os.environ.get("LOGIN_ATTEMPTS", "5")),
        login_window_seconds=int(os.environ.get("LOGIN_WINDOW_SECONDS", "300")),
        metrics_enabled=_flag("METRICS_ENABLED", True),
        docs_enabled=_flag("DOCS_ENABLED", False),
    )
