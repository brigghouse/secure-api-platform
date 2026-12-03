# Incident Tracker API

[![ci](https://github.com/brigghouse/secure-api-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/secure-api-platform/actions/workflows/ci.yml)

A small REST API a SOC team could use to log and work security incidents, built the way I would want a production service to be built: authentication and object-level authorisation, strict input validation, an audit trail, a hardened container, and a CI pipeline where security checks fail the build.

**Stack:** Python 3.12 · FastAPI · SQLite · Argon2 · JWT · pytest · Docker · GitHub Actions · bandit · pip-audit · Trivy · CycloneDX SBOM

## What it does

| Endpoint | Who | What |
|---|---|---|
| `POST /auth/register` | first user, then admins only | Create a user. The first account becomes `admin`; registration then closes. |
| `POST /auth/token` | anyone | OAuth2 password login, returns a 30-minute JWT |
| `POST /incidents` | analyst, admin | Open an incident (title, description, severity, optional MITRE ATT&CK technique) |
| `GET /incidents` | analyst, admin | Shared queue, filter by status, capped pagination |
| `PATCH /incidents/{id}` | owner or admin | Change status, severity or description |
| `DELETE /incidents/{id}` | admin | Delete |
| `GET /audit` | admin | Who did what, when |

```bash
$ curl -X POST localhost:8000/incidents -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
    -d '{"title":"Kerberoasting on DC01","description":"RC4 TGS request for svc_sql from WS01","severity":"high","mitre_technique":"T1558.003"}'
{"id":1,"title":"Kerberoasting on DC01","description":"RC4 TGS request for svc_sql from WS01","severity":"high",
 "status":"open","mitre_technique":"T1558.003","owner":"admin","created_at":"2026-12-03T18:59:23+00:00",...}
```

Interactive docs at `/docs` when running.

## Security controls, and the test that proves each one

Mapped to the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

| Risk | Control | Test |
|---|---|---|
| API1 Broken object-level authorisation | Analysts can only change incidents they own | `test_analyst_cannot_change_someone_elses_incident` |
| API2 Broken authentication | Argon2 hashing; JWT with pinned `HS256`, required `exp`; `alg: none`, forged and expired tokens rejected | `test_requests_without_or_with_bad_tokens_are_rejected` |
| API2 Credential stuffing | Failed-login throttle per username and per IP | `test_login_is_throttled_after_repeated_failures` |
| API2 User enumeration | Same error for unknown user and wrong password; dummy hash keeps timing equal | `test_login_error_does_not_reveal_which_part_was_wrong` |
| API3 Mass assignment | Schemas reject unknown fields, so a client cannot set `owner_id` or `role` | `test_input_validation` |
| API4 Unrestricted resource use | Length limits on every field, pagination capped at 100 | `test_pagination_is_capped` |
| API5 Broken function-level authorisation | Only admins create users, delete, or read the audit log | `test_admin_can_change_and_delete_any_incident_and_it_is_audited`, `test_analyst_cannot_create_users` |
| Injection | Every query uses bound parameters, including the update | `test_sql_injection_in_filter_is_harmless` |
| API8 Security misconfiguration | Security headers on every response, no stack traces, refuses to start without a strong `SECRET_KEY` | `test_health_and_security_headers`, `test_missing_secret_key_refuses_to_start` |
| Repudiation | Audit log of logins, user creation and every incident write | `test_admin_can_change_and_delete_any_incident_and_it_is_audited` |

## The pipeline

`.github/workflows/ci.yml` runs on every push:

1. **Lint and format** with ruff (includes the flake8-bandit `S` rules)
2. **Tests** with pytest, failing below 90% coverage (currently 96%)
3. **SAST** with bandit
4. **Dependency audit** with pip-audit against known CVEs
5. **Container build** (multi-stage, non-root UID 10001) and a **smoke test** of the running image
6. **Image scan** with Trivy, failing on fixable HIGH or CRITICAL vulnerabilities
7. **SBOM** in CycloneDX format, kept as a build artifact

Every third-party action is pinned to a full commit SHA, not a tag, because a tag can be moved to point at malicious code. Dependabot proposes updates to the pins, Python packages and base image weekly.

## Run it

```bash
# locally
pip install -r requirements-dev.txt
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
uvicorn app.asgi:app --reload
pytest -q

# in Docker
docker build -t incident-tracker-api .
docker run -p 8000:8000 -e SECRET_KEY=$SECRET_KEY -v incidents:/data incident-tracker-api
```

## Limits, stated plainly

- SQLite and an in-memory login throttle suit one instance. Several replicas would need Postgres and a shared store such as Redis for the throttle.
- Tokens are not revocable before they expire (30 minutes); a deny-list or short tokens plus refresh tokens would fix that.
- TLS is expected to be terminated by a reverse proxy in front of the container.

## Related

The incidents this API stores are the kind my [SOC home lab](https://github.com/brigghouse/soc-homelab) produces: its [Sigma detections](https://github.com/brigghouse/soc-homelab/tree/main/detections) catch Kerberoasting, DCSync and LSASS access.

## License

[MIT](LICENSE)
