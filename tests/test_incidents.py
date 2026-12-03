"""Incident queue: object- and function-level authorisation, validation, injection, audit."""

from conftest import new_incident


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
    assert new_incident(client, alice, mitre_technique="T1059\n").status_code == 422
    assert new_incident(client, alice, mitre_technique="").status_code == 422
    assert new_incident(client, alice, title="   ").status_code == 422
    assert new_incident(client, alice, title="x" * 500).status_code == 422
    # Mass assignment: the client cannot choose the owner.
    assert new_incident(client, alice, owner_id=1).status_code == 422


def test_unstorable_text_is_a_validation_error_not_a_crash(client, analysts):
    # Postgres rejects NUL and a lone surrogate cannot be encoded as UTF-8: both must be 422.
    alice, _ = analysts
    assert new_incident(client, alice, description="before\x00after").status_code == 422
    raw = b'{"title": "abc", "description": "\\ud800", "severity": "low"}'
    r = client.post("/incidents", content=raw, headers={**alice, "content-type": "application/json"})
    assert r.status_code == 422


def test_validation_errors_do_not_echo_the_submitted_value(client):
    r = client.post("/auth/register", json={"username": "admin", "password": "hunter2"})
    assert r.status_code == 422
    assert "hunter2" not in r.text
    assert r.json()["detail"][0]["loc"] == ["body", "password"]


def test_out_of_range_ids_and_paging_are_rejected(client, analysts):
    alice, _ = analysts
    assert client.get(f"/incidents/{2**63}", headers=alice).status_code == 422
    assert client.get("/incidents/0", headers=alice).status_code == 422
    assert client.get("/incidents", params={"offset": 2**63}, headers=alice).status_code == 422
    assert client.get("/incidents/12345", headers=alice).status_code == 404


def test_analyst_cannot_change_someone_elses_incident(client, analysts):
    alice, bob = analysts
    inc = new_incident(client, alice).json()
    r = client.patch(f"/incidents/{inc['id']}", json={"status": "closed"}, headers=bob)
    assert r.status_code == 403
    r = client.patch(f"/incidents/{inc['id']}", json={}, headers=bob)  # an empty patch is still authorised
    assert r.status_code == 403
    r = client.patch(f"/incidents/{inc['id']}", json={"status": "triage"}, headers=alice)
    assert r.status_code == 200 and r.json()["status"] == "triage"
    r = client.patch(f"/incidents/{inc['id']}", json={}, headers=alice)
    assert r.status_code == 200 and r.json()["status"] == "triage"


def test_admin_can_change_and_delete_any_incident_and_it_is_audited(client, admin, analysts):
    alice, bob = analysts
    inc = new_incident(client, alice).json()
    assert client.patch(f"/incidents/{inc['id']}", json={"status": "contained"}, headers=admin).status_code == 200
    assert client.delete(f"/incidents/{inc['id']}", headers=bob).status_code == 403
    assert client.delete(f"/incidents/{inc['id']}", headers=admin).status_code == 204
    assert client.get(f"/incidents/{inc['id']}", headers=admin).status_code == 404
    assert client.delete(f"/incidents/{inc['id']}", headers=admin).status_code == 404
    actions = [e["action"] for e in client.get("/audit", headers=admin).json()]
    assert {"incident.create", "incident.update", "incident.delete", "login.ok"} <= set(actions)
    assert client.get("/audit", headers=alice).status_code == 403


def test_sql_injection_is_harmless(client, analysts):
    alice, _ = analysts
    payload = "x'); DROP TABLE incidents; --"
    created = new_incident(client, alice, title=payload).json()
    assert client.get(f"/incidents/{created['id']}", headers=alice).json()["title"] == payload
    # The filter is an enum, so an injection attempt never reaches SQL at all...
    r = client.get("/incidents", params={"status_filter": "open' OR '1'='1"}, headers=alice)
    assert r.status_code == 422
    # ...and a login name is bound as a parameter.
    r = client.post("/auth/token", data={"username": "admin' --", "password": "whatever-password"})
    assert r.status_code == 401
    assert len(client.get("/incidents", params={"status_filter": "open"}, headers=alice).json()) == 1


def test_pagination_is_bounded(client, analysts):
    alice, _ = analysts
    for i in range(3):
        new_incident(client, alice, title=f"incident {i}")
    assert len(client.get("/incidents", params={"limit": 2}, headers=alice).json()) == 2
    assert len(client.get("/incidents", params={"limit": 2, "offset": 2}, headers=alice).json()) == 1
    assert client.get("/incidents", params={"limit": 10_000}, headers=alice).status_code == 422


def test_method_not_allowed_lists_every_method_of_the_path(client):
    r = client.put("/incidents/1")
    assert r.status_code == 405 and r.headers["Allow"] == "DELETE, GET, PATCH"
    assert client.request("OPTIONS", "/incidents").headers["Allow"] == "GET, POST"


def test_malformed_body_is_a_documented_400(client, analysts):
    alice, _ = analysts
    r = client.post("/incidents", content=b"\xff", headers={**alice, "content-type": "application/json"})
    assert r.status_code in (400, 422)
