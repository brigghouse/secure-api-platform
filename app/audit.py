"""Audit trail. Rows are written on the caller's connection, so an audit entry commits
with the change it describes or not at all."""

from __future__ import annotations

from .db import Connection, now
from .observability import REQUEST_ID


def record(conn: Connection, actor: str, action: str, target: str) -> None:
    request_id = REQUEST_ID.get()
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, target, request_id) VALUES (?, ?, ?, ?, ?)",
        (now(), actor, action, target, None if request_id == "-" else request_id),
    )
