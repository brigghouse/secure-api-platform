"""Request and response schemas. Every text field has a length limit."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["open", "triage", "contained", "closed"]
MITRE = re.compile(r"^T\d{4}(\.\d{3})?$")


class Strict(BaseModel):
    # Unknown fields are rejected, so a client cannot slip in "owner_id" or "role".
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class UserCreate(Strict):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type, not a secret


class IncidentCreate(Strict):
    title: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=1, max_length=4000)
    severity: Severity
    mitre_technique: str | None = Field(default=None, max_length=9)

    @field_validator("mitre_technique")
    @classmethod
    def _mitre(cls, v: str | None) -> str | None:
        if v is not None and not MITRE.match(v):
            raise ValueError("must look like T1059 or T1059.001")
        return v


class IncidentUpdate(Strict):
    status: Status | None = None
    severity: Severity | None = None
    description: str | None = Field(default=None, min_length=1, max_length=4000)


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
