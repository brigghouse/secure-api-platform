import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import Database
from app.main import create_app

SECRET = "x" * 40
PW = "correct-horse-battery"


@pytest.fixture()
def client(tmp_path):
    settings = Settings(
        secret_key=SECRET,
        database_path=str(tmp_path / "t.db"),
        token_minutes=5,
        login_attempts=3,
        login_window_seconds=60,
    )
    return TestClient(create_app(settings, Database(settings.database_path)))


def token(client, user, pw=PW):
    r = client.post("/auth/token", data={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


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


def test_health_and_security_headers(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]


def test_first_user_is_admin_then_registration_is_closed(client, admin):
    r = client.post("/auth/register", json={"username": "mallory", "password": PW})
    assert r.status_code == 401


def test_analyst_cannot_create_users(client, analysts):
    alice, _ = analysts
    r = client.post("/auth/register", json={"username": "eve12", "password": PW}, headers=alice)
    assert r.status_code == 403


def test_weak_password_and_bad_username_rejected(client):
    assert client.post("/auth/register", json={"username": "ad", "password": PW}).status_code == 422
    assert client.post("/auth/register", json={"username": "admin", "password": "short"}).status_code == 422
    assert client.post("/auth/register", json={"username": "a'; DROP TABLE--", "password": PW}).status_code == 422


def test_login_error_does_not_reveal_which_part_was_wrong(client, admin):
    unknown = client.post("/auth/token", data={"username": "nobody", "password": PW})
    wrong = client.post("/auth/token", data={"username": "admin", "password": "wrong-password-123"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def test_login_is_throttled_after_repeated_failures(client, admin):
    for _ in range(3):
        client.post("/auth/token", data={"username": "admin", "password": "wrong-password-123"})
    r = client.post("/auth/token", data={"username": "admin", "password": PW})
    assert r.status_code == 429


def test_requests_without_or_with_bad_tokens_are_rejected(client, admin):
    assert client.get("/incidents").status_code == 401
    forged = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) + 60}, "wrong-secret-" * 4, algorithm="HS256")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    none_alg = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) + 60}, None, algorithm="none")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {none_alg}"}).status_code == 401
    expired = jwt.encode({"sub": "admin", "role": "admin", "exp": int(time.time()) - 10}, SECRET, algorithm="HS256")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_create_list_and_get_incident(client, analysts):
    alice, _ = analysts
    r = new_incident(client, alice)
    assert r.status_code == 201
    inc = r.json()
    assert inc["owner"] == "alice" and inc["status"] == "open"
    assert [i["id"] for i in client.get("/incidents", headers=alice).json()] == [inc["id"]]
    assert client.get(f"/incidents/{inc['id']}", headers=alice).json()["title"] == "Kerberoasting on DC01"


def test_input_validation(client, analysts):
    alice, _ = analysts
    assert new_incident(client, alice, severity="apocalyptic").status_code == 422
    assert new_incident(client, alice, mitre_technique="T15").status_code == 422
    assert new_incident(client, alice, title="x" * 500).status_code == 422
    # Mass assignment: the client cannot choose the owner.
    assert new_incident(client, alice, owner_id=1).status_code == 422


def test_analyst_cannot_change_someone_elses_incident(client, analysts):
    alice, bob = analysts
    inc = new_incident(client, alice).json()
    r = client.patch(f"/incidents/{inc['id']}", json={"status": "closed"}, headers=bob)
    assert r.status_code == 403
    r = client.patch(f"/incidents/{inc['id']}", json={"status": "triage"}, headers=alice)
    assert r.status_code == 200 and r.json()["status"] == "triage"


def test_admin_can_change_and_delete_any_incident_and_it_is_audited(client, admin, analysts):
    alice, bob = analysts
    inc = new_incident(client, alice).json()
    assert client.patch(f"/incidents/{inc['id']}", json={"status": "contained"}, headers=admin).status_code == 200
    assert client.delete(f"/incidents/{inc['id']}", headers=bob).status_code == 403
    assert client.delete(f"/incidents/{inc['id']}", headers=admin).status_code == 204
    assert client.get(f"/incidents/{inc['id']}", headers=admin).status_code == 404
    actions = [e["action"] for e in client.get("/audit", headers=admin).json()]
    assert {"incident.create", "incident.update", "incident.delete", "login.ok"} <= set(actions)
    assert client.get("/audit", headers=alice).status_code == 403


def test_sql_injection_in_filter_is_harmless(client, analysts):
    alice, _ = analysts
    new_incident(client, alice)
    r = client.get("/incidents", params={"status_filter": "open' OR '1'='1"}, headers=alice)
    assert r.status_code == 200 and r.json() == []


def test_pagination_is_capped(client, analysts):
    alice, _ = analysts
    for i in range(3):
        new_incident(client, alice, title=f"incident {i}")
    assert len(client.get("/incidents", params={"limit": 2}, headers=alice).json()) == 2
    assert len(client.get("/incidents", params={"limit": 10_000}, headers=alice).json()) == 3


def test_missing_secret_key_refuses_to_start(monkeypatch):
    from app.config import load_settings

    monkeypatch.setenv("SECRET_KEY", "short")
    with pytest.raises(RuntimeError):
        load_settings()
