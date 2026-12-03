"""Incident queue and audit log.

- Every endpoint needs a valid bearer token.
- Analysts can read the whole queue but change only incidents they own; admins can change any.
- Only admins can delete or read the audit log, and every write is audited.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status

from . import audit
from .auth import current_user, require_admin
from .db import Connection, now
from .models import AuditEntry, IncidentCreate, IncidentOut, IncidentUpdate, Status, errors

router = APIRouter(tags=["incidents"])

# Bounded so an out-of-range integer is a 422, not a database overflow error.
IncidentId = Annotated[int, Path(ge=1, le=2**31 - 1)]
SELECT_INCIDENT = "SELECT i.*, u.username AS owner FROM incidents i JOIN users u ON u.id = i.owner_id"


def to_out(row: dict) -> IncidentOut:
    return IncidentOut(**{k: v for k, v in row.items() if k != "owner_id"})


def fetch_incident(conn: Connection, incident_id: int) -> dict:
    row = conn.one(f"{SELECT_INCIDENT} WHERE i.id = ?", (incident_id,))  # noqa: S608 - constant SQL, bound value
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
    return row


@router.post("/incidents", response_model=IncidentOut, status_code=201, responses=errors(400, 401))
def create_incident(body: IncidentCreate, request: Request, user: dict = Depends(current_user)) -> IncidentOut:
    ts = now()
    with request.app.state.db.transaction() as conn:
        created = conn.one(
            "INSERT INTO incidents (title, description, severity, status, mitre_technique, owner_id, created_at, updated_at)"
            " VALUES (?, ?, ?, 'open', ?, ?, ?, ?) RETURNING id",
            (body.title, body.description, body.severity, body.mitre_technique, user["id"], ts, ts),
        )
        row = fetch_incident(conn, created["id"])
        audit.record(conn, user["username"], "incident.create", str(row["id"]))
    return to_out(row)


@router.get("/incidents", response_model=list[IncidentOut], responses=errors(401))
def list_incidents(
    request: Request,
    status_filter: Status | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    user: dict = Depends(current_user),
) -> list[IncidentOut]:
    query, params = SELECT_INCIDENT, []
    if status_filter:
        query += " WHERE i.status = ?"
        params.append(status_filter)
    query += " ORDER BY i.id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    with request.app.state.db.transaction() as conn:
        rows = conn.all(query, params)
    return [to_out(r) for r in rows]


@router.get("/incidents/{incident_id}", response_model=IncidentOut, responses=errors(401, 404))
def get_incident(incident_id: IncidentId, request: Request, user: dict = Depends(current_user)) -> IncidentOut:
    with request.app.state.db.transaction() as conn:
        return to_out(fetch_incident(conn, incident_id))


@router.patch("/incidents/{incident_id}", response_model=IncidentOut, responses=errors(400, 401, 403, 404))
def update_incident(
    incident_id: IncidentId, body: IncidentUpdate, request: Request, user: dict = Depends(current_user)
) -> IncidentOut:
    changes = body.model_dump(exclude_none=True)
    with request.app.state.db.transaction() as conn:
        row = fetch_incident(conn, incident_id)
        if user["role"] != "admin" and row["owner_id"] != user["id"]:
            # Object-level authorisation: knowing an ID is not enough to change it.
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not your incident")
        if not changes:  # an empty PATCH is a valid no-op
            return to_out(row)
        # Static SQL: a field left out of the request keeps its current value.
        conn.execute(
            "UPDATE incidents SET status = COALESCE(?, status), severity = COALESCE(?, severity),"
            " description = COALESCE(?, description), updated_at = ? WHERE id = ?",
            (body.status, body.severity, body.description, now(), incident_id),
        )
        row = fetch_incident(conn, incident_id)
        audit.record(conn, user["username"], "incident.update", f"{incident_id}:{','.join(changes)}")
    return to_out(row)


@router.delete("/incidents/{incident_id}", status_code=204, responses=errors(401, 403, 404))
def delete_incident(incident_id: IncidentId, request: Request, admin: dict = Depends(require_admin)) -> Response:
    with request.app.state.db.transaction() as conn:
        fetch_incident(conn, incident_id)
        conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
        audit.record(conn, admin["username"], "incident.delete", str(incident_id))
    return Response(status_code=204)


@router.get("/audit", response_model=list[AuditEntry], tags=["audit"], responses=errors(401, 403))
def audit_log(
    request: Request, limit: Annotated[int, Query(ge=1, le=500)] = 100, admin: dict = Depends(require_admin)
) -> list[AuditEntry]:
    with request.app.state.db.transaction() as conn:
        rows = conn.all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
    return [AuditEntry(**r) for r in rows]
