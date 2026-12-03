"""Incident tracker API for a small SOC team.

Rules enforced here:
- The first registered user becomes admin; after that only an admin can add users.
- Every incident endpoint needs a valid bearer token.
- Analysts can read the whole queue but change only incidents they own; admins can change any.
- Only admins can delete, and every write is recorded in the audit log.
"""

from __future__ import annotations

import logging
import sqlite3

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

from .config import Settings, load_settings
from .db import Database, now
from .models import IncidentCreate, IncidentOut, IncidentUpdate, TokenOut, UserCreate
from .security import LoginThrottle, create_token, decode_token, hash_password, verify_password

log = logging.getLogger("incident_api")
oauth2 = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = database or Database(settings.database_path)
    throttle = LoginThrottle(settings.login_attempts, settings.login_window_seconds)

    app = FastAPI(title="Incident Tracker API", version="1.0.0", docs_url="/docs", redoc_url=None)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # never leak stack traces
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "internal error"}, status_code=500)

    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token", headers={"WWW-Authenticate": "Bearer"})

    def current_user(token: str | None = Depends(oauth2)) -> sqlite3.Row:
        if not token:
            raise unauthorized
        try:
            claims = decode_token(settings.secret_key, token)
        except jwt.PyJWTError:
            raise unauthorized from None
        with db.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (claims["sub"],)).fetchone()
        # Role comes from the database, not the token, so a demoted user loses rights at once.
        if user is None:
            raise unauthorized
        return user

    def require_admin(user: sqlite3.Row = Depends(current_user)) -> sqlite3.Row:
        if user["role"] != "admin":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "admin only")
        return user

    def to_out(row: sqlite3.Row) -> IncidentOut:
        return IncidentOut(**{k: row[k] for k in row.keys() if k != "owner_id"})

    def fetch_incident(conn: sqlite3.Connection, incident_id: int) -> sqlite3.Row:
        row = conn.execute(
            "SELECT i.*, u.username AS owner FROM incidents i JOIN users u ON u.id = i.owner_id WHERE i.id = ?",
            (incident_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
        return row

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/auth/register", status_code=201)
    def register(body: UserCreate, token: str | None = Depends(oauth2)) -> dict:
        with db.connect() as conn:
            first = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        if not first:
            admin = require_admin(current_user(token))
            actor = admin["username"]
        else:
            actor = body.username
        role = "admin" if first else "analyst"
        try:
            with db.connect() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (body.username, hash_password(body.password), role, now()),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(status.HTTP_409_CONFLICT, "username taken") from None
        db.audit(actor, "user.create", f"{body.username}:{role}")
        return {"username": body.username, "role": role}

    @app.post("/auth/token", response_model=TokenOut)
    def login(request: Request, form: OAuth2PasswordRequestForm = Depends()) -> TokenOut:
        ip = request.client.host if request.client else "unknown"
        keys = (f"user:{form.username}", f"ip:{ip}")
        if throttle.blocked(*keys):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many failed logins, try later")
        with db.connect() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (form.username,)).fetchone()
        if not verify_password(user["password_hash"] if user else None, form.password):
            throttle.fail(*keys)
            db.audit(form.username, "login.fail", ip)
            # Same message for unknown user and wrong password.
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
        throttle.reset(*keys)
        db.audit(user["username"], "login.ok", ip)
        return TokenOut(access_token=create_token(settings.secret_key, user["username"], user["role"], settings.token_minutes))

    @app.post("/incidents", response_model=IncidentOut, status_code=201)
    def create_incident(body: IncidentCreate, user: sqlite3.Row = Depends(current_user)) -> IncidentOut:
        ts = now()
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO incidents (title, description, severity, status, mitre_technique, owner_id, created_at, updated_at)"
                " VALUES (?, ?, ?, 'open', ?, ?, ?, ?)",
                (body.title, body.description, body.severity, body.mitre_technique, user["id"], ts, ts),
            )
            row = fetch_incident(conn, cur.lastrowid)
        db.audit(user["username"], "incident.create", str(row["id"]))
        return to_out(row)

    @app.get("/incidents", response_model=list[IncidentOut])
    def list_incidents(
        status_filter: str | None = None, limit: int = 50, offset: int = 0, user: sqlite3.Row = Depends(current_user)
    ) -> list[IncidentOut]:
        limit = max(1, min(limit, 100))
        offset = max(0, offset)
        query = "SELECT i.*, u.username AS owner FROM incidents i JOIN users u ON u.id = i.owner_id"
        params: list = []
        if status_filter:
            query += " WHERE i.status = ?"
            params.append(status_filter)
        query += " ORDER BY i.id DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with db.connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [to_out(r) for r in rows]

    @app.get("/incidents/{incident_id}", response_model=IncidentOut)
    def get_incident(incident_id: int, user: sqlite3.Row = Depends(current_user)) -> IncidentOut:
        with db.connect() as conn:
            return to_out(fetch_incident(conn, incident_id))

    @app.patch("/incidents/{incident_id}", response_model=IncidentOut)
    def update_incident(incident_id: int, body: IncidentUpdate, user: sqlite3.Row = Depends(current_user)) -> IncidentOut:
        changes = body.model_dump(exclude_none=True)
        if not changes:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "nothing to update")
        with db.connect() as conn:
            row = fetch_incident(conn, incident_id)
            if user["role"] != "admin" and row["owner_id"] != user["id"]:
                # Object-level authorisation: knowing an ID is not enough to change it.
                raise HTTPException(status.HTTP_403_FORBIDDEN, "not your incident")
            # Static SQL: a field left out of the request keeps its current value.
            conn.execute(
                "UPDATE incidents SET status = COALESCE(?, status), severity = COALESCE(?, severity),"
                " description = COALESCE(?, description), updated_at = ? WHERE id = ?",
                (body.status, body.severity, body.description, now(), incident_id),
            )
            row = fetch_incident(conn, incident_id)
        db.audit(user["username"], "incident.update", f"{incident_id}:{','.join(changes)}")
        return to_out(row)

    @app.delete("/incidents/{incident_id}", status_code=204)
    def delete_incident(incident_id: int, admin: sqlite3.Row = Depends(require_admin)) -> Response:
        with db.connect() as conn:
            fetch_incident(conn, incident_id)
            conn.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
        db.audit(admin["username"], "incident.delete", str(incident_id))
        return Response(status_code=204)

    @app.get("/audit")
    def audit_log(limit: int = 100, admin: sqlite3.Row = Depends(require_admin)) -> list[dict]:
        with db.connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)).fetchall()
        return [dict(r) for r in rows]

    return app
