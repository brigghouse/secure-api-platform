"""Data access for SQLite and Postgres behind one small interface.

The rest of the app writes each query once:
- placeholders are `?`; for Postgres they are rewritten to `%s`. Values are always bound as
  parameters, never formatted into SQL, so the SQL text must not contain a literal `?` or `%`.
- rows come back as plain dicts;
- a unique or foreign-key violation raises `IntegrityError` on either engine.

Schema changes are plain SQL files in `migrations/<engine>/`, applied in name order and
recorded in `schema_migrations`.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

MIGRATIONS = Path(__file__).parent / "migrations"
SQLITE_PREFIX = "sqlite:///"
POSTGRES_PREFIXES = ("postgresql://", "postgres://")
# Any constant works; it only has to be the same for every replica running migrations.
MIGRATION_LOCK_ID = 7_301_449


class IntegrityError(Exception):
    """A constraint violation, whichever engine raised it."""


def now() -> str:
    return iso(datetime.now(UTC))


def iso(moment: datetime) -> str:
    # Fixed format and time zone, so string comparison orders timestamps correctly.
    return moment.astimezone(UTC).isoformat(timespec="seconds")


class Connection:
    """One transaction's worth of queries."""

    def __init__(self, raw: sqlite3.Connection | psycopg.Connection, dialect: str) -> None:
        self._raw = raw
        self.dialect = dialect

    def _run(self, sql: str, params: Sequence[Any]):
        if self.dialect == "postgres":
            sql = sql.replace("?", "%s")
        try:
            return self._raw.execute(sql, tuple(params))
        except (sqlite3.IntegrityError, psycopg.IntegrityError) as exc:
            raise IntegrityError(str(exc)) from exc

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        """Run a statement and return the number of rows it changed."""
        return self._run(sql, params).rowcount

    def one(self, sql: str, params: Sequence[Any] = ()) -> dict | None:
        row = self._run(sql, params).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql: str, params: Sequence[Any] = ()) -> list[dict]:
        return [dict(row) for row in self._run(sql, params).fetchall()]


class Database:
    def __init__(self, url: str) -> None:
        self._pool: ConnectionPool | None = None
        if url.startswith(SQLITE_PREFIX):
            self.dialect = "sqlite"
            self._path = url.removeprefix(SQLITE_PREFIX)
        elif url.startswith(POSTGRES_PREFIXES):
            self.dialect = "postgres"
            self._pool = ConnectionPool(url, open=False, min_size=1, max_size=10, kwargs={"row_factory": dict_row})
        else:
            raise ValueError("DATABASE_URL must start with sqlite:/// or postgresql://")

    def open(self) -> None:
        """Connect and bring the schema up to date. Called once at startup."""
        if self._pool is not None:
            self._pool.open(wait=True, timeout=30)
        self.migrate()

    def close(self) -> None:
        if self._pool is not None:
            self._pool.close()

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        """Commit if the block completes, roll back if it raises."""
        if self._pool is not None:
            with self._pool.connection() as raw:  # the pool commits or rolls back for us
                yield Connection(raw, "postgres")
            return
        # Autocommit mode plus an explicit BEGIN makes DDL transactional too. IMMEDIATE takes
        # the write lock up front, so two writers queue instead of failing with "database is
        # locked" halfway through (fine for the single instance SQLite is meant for).
        raw = sqlite3.connect(self._path, isolation_level=None, timeout=10)
        raw.row_factory = sqlite3.Row
        try:
            raw.execute("PRAGMA foreign_keys = ON")
            raw.execute("BEGIN IMMEDIATE")
            try:
                yield Connection(raw, "sqlite")
            except BaseException:
                raw.execute("ROLLBACK")
                raise
            raw.execute("COMMIT")
        finally:
            raw.close()

    def migrate(self) -> list[str]:
        """Apply pending migrations in one transaction and return their names."""
        applied = []
        with self.transaction() as conn:
            if self.dialect == "postgres":
                # Replicas starting together must not run the same migration twice.
                conn.execute("SELECT pg_advisory_xact_lock(?)", (MIGRATION_LOCK_ID,))
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
            done = {row["version"] for row in conn.all("SELECT version FROM schema_migrations")}
            for path in sorted((MIGRATIONS / self.dialect).glob("*.sql")):
                if path.stem in done:
                    continue
                for statement in _statements(path.read_text()):
                    conn.execute(statement)
                conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", (path.stem, now()))
                applied.append(path.stem)
        return applied

    def ping(self) -> bool:
        try:
            with self.transaction() as conn:
                conn.one("SELECT 1 AS ok")
            return True
        except Exception:  # any failure means "not ready"; the reason is logged by the caller
            return False


def _statements(script: str) -> list[str]:
    """Split a migration file on `;`. Migrations must not contain `;` inside literals."""
    lines = [line for line in script.splitlines() if not line.lstrip().startswith("--")]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]
