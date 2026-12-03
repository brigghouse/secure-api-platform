"""Request IDs, JSON logs, Prometheus metrics, error handling and docs exposure."""

import json
import logging
import re
from dataclasses import replace

from conftest import PW
from fastapi.testclient import TestClient

from app.main import create_app
from app.observability import JsonFormatter


def metric(text, name, **labels):
    """Value of one sample in Prometheus text format, or None."""
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    for line in text.splitlines():
        m = re.fullmatch(rf"{name}(?:\{{(.*)\}})? (\S+)", line)
        if m and ",".join(sorted((m.group(1) or "").split(","))) == want:
            return float(m.group(2))
    return None


def test_request_id_is_echoed_or_generated(client):
    assert client.get("/health", headers={"X-Request-ID": "abc-123"}).headers["X-Request-ID"] == "abc-123"
    generated = client.get("/health").headers["X-Request-ID"]
    assert re.fullmatch(r"[0-9a-f]{32}", generated)
    # Anything that could forge or split a log line is replaced, not reflected.
    hostile = client.get("/health", headers={"X-Request-ID": 'x" injected="1'}).headers["X-Request-ID"]
    assert re.fullmatch(r"[0-9a-f]{32}", hostile)
    assert client.get("/health", headers={"X-Request-ID": "a" * 65}).headers["X-Request-ID"] != "a" * 65


def test_request_id_reaches_the_audit_log(client):
    client.post("/auth/register", json={"username": "admin", "password": PW}, headers={"X-Request-ID": "req-42"})
    r = client.post("/auth/token", data={"username": "admin", "password": PW})
    entries = client.get("/audit", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).json()
    assert {"user.create": "req-42"}.items() <= {e["action"]: e["request_id"] for e in entries}.items()


def test_each_request_is_logged_as_json_with_its_request_id(client, caplog):
    with caplog.at_level(logging.INFO, logger="incident_api"):
        client.get("/incidents/7", headers={"X-Request-ID": "trace-me"})
    record = next(r for r in caplog.records if r.getMessage() == "request")
    line = json.loads(JsonFormatter().format(record))
    assert line["request_id"] == "trace-me"
    assert line["route"] == "/incidents/{incident_id}" and line["status"] == 401
    assert line["level"] == "INFO" and line["duration_ms"] >= 0


def test_json_formatter_includes_exceptions():
    try:
        raise ValueError("boom")
    except ValueError:
        record = logging.LogRecord("t", logging.ERROR, __file__, 1, "failed", None, exc_info=__import__("sys").exc_info())
    line = json.loads(JsonFormatter().format(record))
    assert line["msg"] == "failed" and "ValueError: boom" in line["exc"] and line["request_id"] == "-"


def test_metrics_use_route_templates_and_never_usernames(client):
    client.post("/auth/register", json={"username": "admin", "password": PW})
    for _ in range(4):  # the fourth is throttled
        client.post("/auth/token", data={"username": "secret-operator", "password": "wrong-password-1"})
    client.get("/incidents/1")
    client.get("/no/such/path/for-anyone")
    client.get("/openapi.json")
    text = client.get("/metrics").text

    assert "secret-operator" not in text and "admin" not in text
    assert "for-anyone" not in text  # unmatched paths collapse into one label value
    assert metric(text, "incident_api_login_failures_total") == 3
    assert metric(text, "incident_api_login_throttled_total") == 1
    assert metric(text, "http_requests_total", method="GET", handler="/incidents/{incident_id}", status="401") == 1
    assert metric(text, "http_requests_total", method="GET", handler="unmatched", status="404") == 1
    assert metric(text, "http_requests_total", method="GET", handler="/openapi.json", status="200") == 1
    assert metric(text, "http_requests_total", method="POST", handler="/auth/token", status="429") == 1
    assert metric(text, "http_request_duration_seconds_count", method="POST", handler="/auth/register") == 1
    assert metric(text, "http_request_duration_seconds_bucket", method="POST", handler="/auth/register", le="+Inf") == 1


def test_metrics_can_be_disabled(settings):
    with TestClient(create_app(replace(settings, metrics_enabled=False))) as c:
        assert c.get("/metrics").status_code == 404


def test_unhandled_errors_are_generic_but_still_hardened_and_counted(client):
    def boom():
        raise RuntimeError("database password is hunter2")

    client.app.add_api_route("/boom", boom)
    r = client.get("/boom", headers={"X-Request-ID": "err-1"})
    assert r.status_code == 500 and r.json() == {"detail": "internal error"}
    assert "hunter2" not in r.text
    assert r.headers["X-Request-ID"] == "err-1" and r.headers["X-Content-Type-Options"] == "nosniff"
    assert metric(client.get("/metrics").text, "http_requests_total", method="GET", handler="/boom", status="500") == 1


def test_docs_are_off_by_default_and_get_their_own_csp_when_on(client, settings):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 200
    with TestClient(create_app(replace(settings, docs_enabled=True))) as c:
        r = c.get("/docs")
        assert r.status_code == 200 and "cdn.jsdelivr.net" in r.headers["Content-Security-Policy"]
        assert c.get("/health").headers["Content-Security-Policy"].startswith("default-src 'none'")


def test_readiness_fails_when_the_database_is_unreachable(client, monkeypatch):
    monkeypatch.setattr(client.app.state.db, "transaction", lambda: (_ for _ in ()).throw(OSError("down")))
    r = client.get("/ready")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}


def test_entry_point_runs_uvicorn_hardened(monkeypatch):
    import app.__main__ as entry

    seen = {}
    monkeypatch.setattr(entry.uvicorn, "run", lambda target, **kw: seen.update(kw, target=target))
    monkeypatch.setenv("PORT", "9000")
    entry.main()
    assert seen["target"] == "app.asgi:app" and seen["port"] == 9000
    assert seen["server_header"] is False and seen["access_log"] is False
    assert seen["log_config"]["formatters"]["json"]["()"] is JsonFormatter


def test_asgi_module_builds_the_app_from_the_environment(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("SECRET_KEY", "k" * 32)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'env.db'}")
    import app.asgi

    assert importlib.reload(app.asgi).app.title == "Incident Tracker API"
