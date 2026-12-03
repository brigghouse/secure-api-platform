"""Registration, login, refresh, logout, and the dependencies that authenticate requests."""

from __future__ import annotations

import logging
import re
from dataclasses import asdict

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

from . import audit
from .db import IntegrityError, now
from .models import USERNAME, RefreshIn, TokenOut, UserCreate, UserOut, errors
from .security import decode_access_token, hash_password, verify_password
from .tokens import InvalidRefreshToken, RefreshTokenReused

log = logging.getLogger("incident_api")
router = APIRouter(tags=["auth"])
oauth2 = OAuth2PasswordBearer(tokenUrl="/auth/token", auto_error=False)
_USERNAME = re.compile(USERNAME)
MAX_PASSWORD = 128  # Argon2 cost is per byte too: never hash an unbounded string

UNAUTHORIZED = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token", headers={"WWW-Authenticate": "Bearer"})


def current_user(request: Request, token: str | None = Depends(oauth2)) -> dict:
    if not token:
        raise UNAUTHORIZED
    state = request.app.state
    try:
        claims = decode_access_token(state.settings.secret_key, token)
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, ValueError):
        raise UNAUTHORIZED from None
    with state.db.transaction() as conn:
        # One query: the user must exist and this token must not be on the denylist.
        # Role comes from the database, not the token, so a demoted user loses rights at once.
        user = conn.one(
            "SELECT id, username, role FROM users WHERE id = ? AND NOT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = ?)",
            (user_id, claims["jti"]),
        )
    if user is None:
        raise UNAUTHORIZED
    request.state.claims = claims
    return user


def require_admin(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admin only")
    return user


@router.post("/auth/register", status_code=201, response_model=UserOut, responses=errors(400, 401, 403, 409))
def register(body: UserCreate, request: Request, token: str | None = Depends(oauth2)) -> UserOut:
    """The first account becomes admin; after that only an admin can add (analyst) users."""
    db = request.app.state.db
    with db.transaction() as conn:
        first = conn.one("SELECT COUNT(*) AS n FROM users")["n"] == 0
    actor = body.username if first else require_admin(current_user(request, token))["username"]
    role = "admin" if first else "analyst"
    try:
        with db.transaction() as conn:
            if first:
                # A concurrent "first" registration fails here instead of minting a second admin.
                conn.execute("INSERT INTO bootstrap (id, admin) VALUES (1, ?)", (body.username,))
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (body.username, hash_password(body.password), role, now()),
            )
            audit.record(conn, actor, "user.create", f"{body.username}:{role}")
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "username taken") from None
    return UserOut(username=body.username, role=role)


@router.post("/auth/token", response_model=TokenOut, responses=errors(400, 401, 429))
def login(request: Request, form: OAuth2PasswordRequestForm = Depends()) -> TokenOut:
    """OAuth2 password login. Returns a short-lived access token and a single-use refresh token."""
    state = request.app.state
    ip = request.client.host if request.client else "unknown"
    # Only a well-formed username reaches the database, the audit log or the throttle keys.
    username = form.username if _USERNAME.fullmatch(form.username) else None
    password = form.password if len(form.password) <= MAX_PASSWORD else ""
    user_key, ip_key = f"user:{username or '<invalid>'}", f"ip:{ip}"
    if state.throttle.blocked(user_key, ip_key):
        state.metrics.login_throttled.inc()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed logins, try later",
            headers={"Retry-After": str(state.settings.login_window_seconds)},
        )
    user = None
    if username and password:
        with state.db.transaction() as conn:
            user = conn.one("SELECT id, username, password_hash FROM users WHERE username = ?", (username,))
    if not verify_password(user["password_hash"] if user else None, password):
        state.throttle.fail(user_key, ip_key)
        state.metrics.login_failures.inc()
        with state.db.transaction() as conn:
            audit.record(conn, username or "<invalid>", "login.fail", ip)
        # Same message for unknown user and wrong password.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials", headers={"WWW-Authenticate": "Bearer"})
    # Only the username's counter resets: one good login must not clear the IP's failures.
    state.throttle.reset(user_key)
    with state.db.transaction() as conn:
        state.tokens.purge_expired(conn)
        pair = state.tokens.start_session(conn, user["id"])
        audit.record(conn, user["username"], "login.ok", ip)
    return TokenOut(**asdict(pair))


@router.post("/auth/refresh", response_model=TokenOut, responses=errors(400, 401))
def refresh(body: RefreshIn, request: Request) -> TokenOut:
    """Swap a refresh token for a new pair. Each refresh token works once: replaying one
    revokes the whole session, including access tokens already issued from it."""
    state = request.app.state
    try:
        pair = state.tokens.rotate(body.refresh_token)
    except RefreshTokenReused:
        state.metrics.refresh_reuse.inc()
        log.warning("refresh token reused; session revoked")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh token") from None
    except InvalidRefreshToken:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh token") from None
    return TokenOut(**asdict(pair))


@router.post("/auth/logout", status_code=204, responses=errors(401))
def logout(request: Request, user: dict = Depends(current_user)) -> Response:
    """End the session: this access token, its refresh token and every token issued in the same session."""
    state, claims = request.app.state, request.state.claims
    with state.db.transaction() as conn:
        state.tokens.revoke_access(conn, claims["jti"], claims["exp"])
        state.tokens.revoke_family(conn, claims["sid"])
        audit.record(conn, user["username"], "logout", "session revoked")
    return Response(status_code=204)
