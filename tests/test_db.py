"""Data-access layer and migrations."""

import sqlite3

import pytest

from app.db import Database, IntegrityError

V1_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'analyst')), created_at TEXT NOT NULL);
CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT NOT NULL,
    severity TEXT NOT NULL, status TEXT NOT NULL, mitre_technique TEXT, owner_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT NOT NULL);
INSERT INTO users (username, password_hash, role, created_at) VALUES ('admin', 'x', 'admin', '2026-01-01T00:00:00+00:00');
INSERT INTO audit_log (at, actor, action, target) VALUES ('2026-01-01T00:00:00+00:00', 'admin', 'login.ok', '127.0.0.1');
"""


def test_migrations_upgrade_a_version_1_database_in_place(tmp_path):
    path = tmp_path / "v1.db"
    with sqlite3.connect(path) as conn:
        conn.executescript(V1_SCHEMA)
    db = Database(f"sqlite:///{path}")
    db.open()
    with db.transaction() as conn:
        assert conn.one("SELECT username FROM users")["username"] == "admin"  # data survives
        assert conn.one("SELECT request_id FROM audit_log") == {"request_id": None}  # new column
        versions = [r["version"] for r in conn.all("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions == ["0001_initial", "0002_sessions_and_bootstrap"]
    assert db.migrate() == []  # idempotent


def test_migrations_are_applied_once(database_url):
    db = Database(database_url)
    db.open()
    try:
        assert db.migrate() == []
    finally:
        db.close()


def test_constraint_violations_surface_as_one_exception_type_and_roll_back(database_url):
    db = Database(database_url)
    db.open()
    try:
        row = ("dup", "h", "analyst", "2026-01-01T00:00:00+00:00")
        insert = "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)"
        with db.transaction() as conn:
            conn.execute(insert, row)
        with pytest.raises(IntegrityError), db.transaction() as conn:
            conn.execute(insert, ("other", "h", "analyst", "2026-01-01T00:00:00+00:00"))
            conn.execute(insert, row)
        with db.transaction() as conn:  # the whole failed transaction was rolled back
            assert conn.one("SELECT COUNT(*) AS n FROM users")["n"] == 1
    finally:
        db.close()


def test_unknown_database_url_is_refused():
    with pytest.raises(ValueError):
        Database("mysql://somewhere/db")
