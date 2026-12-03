"""Authentication: registration, login, throttling, token validation, refresh rotation, logout."""

import threading
import time

import jwt
import pytest
from conftest import PW, SECRET, bearer, login, new_incident, token
from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app
from app.security import AUDIENCE, ISSUER, LoginThrottle


def forge(**claims):
    base = {
        "sub": "1",
        "sid": "s",
        "jti": "j",
        "iat": int(time.time()),
        "exp": int(time.time()) + 60,
        "iss": ISSUER,
        "aud": AUDIENCE,
    }
    return {"Authorization": f"Bearer {jwt.encode({**base, **claims}, SECRET, algorithm='HS256')}"}


def test_health_ready_and_security_headers(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
    assert "max-age=" in r.headers["Strict-Transport-Security"]
    assert "server" not in r.headers
    assert client.get("/ready").json() == {"status": "ready"}


def test_first_user_is_admin_then_registration_is_closed(client, admin):
    r = client.post("/auth/register", json={"username": "mallory", "password": PW})
    assert r.status_code == 401


def test_duplicate_username_is_a_conflict(client, admin):
    r = client.post("/auth/register", json={"username": "admin", "password": PW}, headers=admin)
    assert r.status_code == 409


def test_concurrent_first_registrations_create_one_admin(client):
    results = []

    def register(name):
        results.append(client.post("/auth/register", json={"username": name, "password": PW}).status_code)

    threads = [threading.Thread(target=register, args=(f"user{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # One wins; the rest either lost the bootstrap race (409) or arrived after it (401).
    assert results.count(201) == 1 and set(results) <= {201, 401, 409}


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
    malformed = client.post("/auth/token", data={"username": "x" * 5000, "password": "p" * 5000})
    assert unknown.status_code == wrong.status_code == malformed.status_code == 401
    assert unknown.json() == wrong.json() == malformed.json()


def test_login_is_throttled_after_repeated_failures(client, admin):
    for _ in range(3):
        client.post("/auth/token", data={"username": "admin", "password": "wrong-password-123"})
    r = client.post("/auth/token", data={"username": "admin", "password": PW})
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "60"


def test_failed_login_audit_never_stores_raw_input(client, admin):
    client.post("/auth/token", data={"username": "<script>" + "a" * 500, "password": "x"})
    entries = client.get("/audit", headers=admin).json()
    assert entries[0]["action"] == "login.fail" and entries[0]["actor"] == "<invalid>"


def test_throttle_forgets_old_failures_so_memory_stays_bounded(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("app.security.time.monotonic", lambda: clock[0])
    throttle = LoginThrottle(attempts=2, window_seconds=10, sweep_above=5)
    for i in range(20):
        throttle.fail(f"user:spray{i}")
    clock[0] += 11
    throttle.fail("user:late")
    assert len(throttle) == 1
    assert not throttle.blocked("user:spray0")


def test_requests_without_or_with_bad_tokens_are_rejected(client, admin):
    assert client.get("/incidents").status_code == 401
    wrong_key = jwt.encode({"sub": "1", "exp": int(time.time()) + 60}, "wrong-secret-" * 4, algorithm="HS256")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {wrong_key}"}).status_code == 401
    none_alg = jwt.encode({"sub": "1", "exp": int(time.time()) + 60}, None, algorithm="none")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {none_alg}"}).status_code == 401
    assert client.get("/incidents", headers=forge()).status_code == 200  # control: a well-formed token works
    assert client.get("/incidents", headers=forge(exp=int(time.time()) - 10)).status_code == 401
    assert client.get("/incidents", headers=forge(aud="another-service")).status_code == 401
    assert client.get("/incidents", headers=forge(iss="someone-else")).status_code == 401
    assert client.get("/incidents", headers=forge(sub="999")).status_code == 401
    assert client.get("/incidents", headers=forge(sub="not-a-number")).status_code == 401
    no_jti = jwt.encode({"sub": "1", "exp": int(time.time()) + 60, "iss": ISSUER, "aud": AUDIENCE}, SECRET, algorithm="HS256")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {no_jti}"}).status_code == 401


def test_login_issues_short_access_token_with_jti_and_session(client, admin):
    tokens = login(client, "admin")
    claims = jwt.decode(tokens["access_token"], SECRET, algorithms=["HS256"], audience=AUDIENCE)
    assert claims["exp"] - claims["iat"] == 5 * 60 == tokens["expires_in"]
    assert claims["jti"] and claims["sid"] and claims["sub"] == "1"
    assert tokens["refresh_token"] and tokens["refresh_token"] != tokens["access_token"]


def test_logout_revokes_the_token_and_its_session(client, admin):
    tokens = login(client, "admin")
    other = token(client, "admin")  # a second, independent session
    assert client.post("/auth/logout", headers=bearer(tokens)).status_code == 204
    assert client.get("/incidents", headers=bearer(tokens)).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    assert client.post("/auth/logout", headers=bearer(tokens)).status_code == 401
    assert client.get("/incidents", headers=other).status_code == 200
    assert "logout" in [e["action"] for e in client.get("/audit", headers=other).json()]


def test_refresh_rotates_the_pair(client, admin):
    first = login(client, "admin")
    r = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert r.status_code == 200
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert second["access_token"] != first["access_token"]
    assert client.get("/incidents", headers=bearer(second)).status_code == 200


def test_refresh_token_reuse_revokes_the_whole_family(client, admin):
    first = login(client, "admin")
    second = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]}).json()
    third = client.post("/auth/refresh", json={"refresh_token": second["refresh_token"]}).json()
    unrelated = token(client, "admin")

    # An attacker replays the stolen first refresh token.
    replay = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert replay.status_code == 401

    # Every token in that family is now dead, including the legitimate user's newest pair...
    assert client.post("/auth/refresh", json={"refresh_token": third["refresh_token"]}).status_code == 401
    for pair in (first, second, third):
        assert client.get("/incidents", headers=bearer(pair)).status_code == 401
    # ...but other sessions are untouched, and the event is audited and counted.
    assert client.get("/incidents", headers=unrelated).status_code == 200
    assert "token.reuse" in [e["action"] for e in client.get("/audit", headers=unrelated).json()]
    assert "incident_api_refresh_token_reuse_total 1.0" in client.get("/metrics").text


def test_refresh_rejects_unknown_and_malformed_tokens(client, admin):
    assert client.post("/auth/refresh", json={"refresh_token": "A" * 43}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": "short"}).status_code == 422
    # A refresh token is not a bearer token, and an access token is not a refresh token.
    tokens = login(client, "admin")
    assert client.get("/incidents", headers={"Authorization": f"Bearer {tokens['refresh_token']}"}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": tokens["access_token"]}).status_code == 422


def test_expired_session_cannot_be_refreshed(settings):
    from dataclasses import replace

    with TestClient(create_app(replace(settings, refresh_token_hours=0))) as c:
        c.post("/auth/register", json={"username": "admin", "password": PW})
        tokens = login(c, "admin")
        assert c.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_expired_denylist_entries_and_sessions_are_purged(client, admin):
    db, tokens = client.app.state.db, client.app.state.tokens
    with db.transaction() as conn:
        conn.execute("INSERT INTO revoked_tokens (jti, expires_at) VALUES ('old', '2000-01-01T00:00:00+00:00')")
        conn.execute("UPDATE token_families SET expires_at = '2000-01-01T00:00:00+00:00'")
    login(client, "admin")  # login purges opportunistically
    with db.transaction() as conn:
        assert conn.one("SELECT COUNT(*) AS n FROM revoked_tokens WHERE jti = 'old'")["n"] == 0
        assert conn.one("SELECT COUNT(*) AS n FROM token_families")["n"] == 1  # only the new session
        tokens.purge_expired(conn)


def test_revoked_token_cannot_create_incidents(client, analysts):
    alice, _ = analysts
    assert client.post("/auth/logout", headers=alice).status_code == 204
    assert new_incident(client, alice).status_code == 401


def test_missing_secret_key_refuses_to_start(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "short")
    with pytest.raises(RuntimeError):
        load_settings()


def test_settings_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "k" * 32)
    monkeypatch.setenv("ACCESS_TOKEN_MINUTES", "2")
    monkeypatch.setenv("METRICS_ENABLED", "false")
    monkeypatch.setenv("DOCS_ENABLED", "yes")
    s = load_settings()
    assert (s.access_token_minutes, s.metrics_enabled, s.docs_enabled) == (2, False, True)


def test_version_1_environment_names_still_work(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "k" * 32)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ACCESS_TOKEN_MINUTES", raising=False)
    monkeypatch.setenv("DATABASE_PATH", "/data/incidents.db")
    monkeypatch.setenv("TOKEN_MINUTES", "30")
    s = load_settings()
    assert (s.database_url, s.access_token_minutes) == ("sqlite:////data/incidents.db", 30)
    monkeypatch.setenv("DATABASE_URL", "postgresql://db/incidents")
    assert load_settings().database_url == "postgresql://db/incidents"
