"""Shared fixtures. Set TEST_DATABASE_URL=postgresql://... to run the suite against Postgres;
otherwise each test gets a fresh SQLite file."""

import os

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

SECRET = "x" * 40
PW = "correct-horse-battery"
POSTGRES_URL = os.environ.get("TEST_DATABASE_URL")


def reset_postgres(url: str) -> None:
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE")
        conn.execute("CREATE SCHEMA public")


@pytest.fixture()
def database_url(tmp_path):
    if POSTGRES_URL:
        reset_postgres(POSTGRES_URL)
        return POSTGRES_URL
    return f"sqlite:///{tmp_path / 't.db'}"


@pytest.fixture()
def settings(database_url):
    return Settings(
        secret_key=SECRET,
        database_url=database_url,
        access_token_minutes=5,
        refresh_token_hours=1,
        login_attempts=3,
        login_window_seconds=60,
    )


@pytest.fixture()
def client(settings):
    with TestClient(create_app(settings)) as c:  # `with` runs startup: pool + migrations
        yield c


def login(client, user, pw=PW):
    r = client.post("/auth/token", data={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def token(client, user, pw=PW):
    return bearer(login(client, user, pw))


@pytest.fixture()
def admin(client):
    assert client.post("/auth/register", json={"username": "admin", "password": PW}).json()["role"] == "admin"
    return token(client, "admin")


@pytest.fixture()
def analysts(client, admin):
    for name in ("alice", "bob"):
        r = client.post("/auth/register", json={"username": name, "password": PW}, headers=admin)
        assert r.status_code == 201 and r.json()["role"] == "analyst"
    return token(client, "alice"), token(client, "bob")


def new_incident(client, headers, **extra):
    body = {
        "title": "Kerberoasting on DC01",
        "description": "RC4 TGS for svc_sql",
        "severity": "high",
        "mitre_technique": "T1558.003",
    }
    body.update(extra)
    return client.post("/incidents", json=body, headers=headers)
