"""Request and response schemas. Every text field has a length limit."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "triage", "contained", "closed"]
MITRE = r"^T\d{4}(\.\d{3})?$"
USERNAME = r"^[a-zA-Z0-9_.-]{3,32}$"
# Postgres cannot store NUL in text (it would be a 500), so the schema forbids it.
NO_NUL = r"^[^\x00]*$"
VISIBLE = r"^[^\x00]*[^\s\x00][^\x00]*$"  # no NUL, at least one non-space character


class Strict(BaseModel):
    # Unknown fields are rejected, so a client cannot slip in "owner_id" or "role".
    # Every rule lives in the published schema (lengths, patterns, enums): no hidden
    # validators or whitespace stripping, so schema-valid input is never refused.
    model_config = ConfigDict(extra="forbid")


class UserCreate(Strict):
    username: str = Field(min_length=3, max_length=32, pattern=USERNAME)
    password: str = Field(min_length=12, max_length=128)


class UserOut(BaseModel):
    username: str
    role: Literal["admin", "analyst"]


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    expires_in: int = Field(description="Access token lifetime in seconds")


class RefreshIn(Strict):
    refresh_token: str = Field(min_length=20, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


class IncidentCreate(Strict):
    title: str = Field(min_length=3, max_length=120, pattern=VISIBLE)
    description: str = Field(min_length=1, max_length=4000, pattern=NO_NUL)
    severity: Severity
    mitre_technique: str | None = Field(default=None, pattern=MITRE, description="ATT&CK ID such as T1059 or T1059.001")


class IncidentUpdate(Strict):
    status: Status | None = None
    severity: Severity | None = None
    description: str | None = Field(default=None, min_length=1, max_length=4000, pattern=NO_NUL)


class IncidentOut(BaseModel):
    id: int
    title: str
    description: str
    severity: Severity
    status: Status
    mitre_technique: str | None
    owner: str
    created_at: str
    updated_at: str


class AuditEntry(BaseModel):
    id: int
    at: str
    actor: str
    action: str
    target: str
    request_id: str | None


class Problem(BaseModel):
    detail: str


def errors(*codes: int) -> dict:
    """OpenAPI `responses` for the error codes an endpoint can return."""
    text = {
        400: "Malformed request body",
        401: "Missing, invalid, expired or revoked credentials",
        403: "Authenticated but not allowed",
        404: "Not found",
        409: "Conflict",
        429: "Too many failed logins",
    }
    return {code: {"model": Problem, "description": text[code]} for code in codes}
