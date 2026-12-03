# Incident Tracker API

[![ci](https://github.com/brigghouse/secure-api-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/secure-api-platform/actions/workflows/ci.yml)
[![codeql](https://github.com/brigghouse/secure-api-platform/actions/workflows/codeql.yml/badge.svg)](https://github.com/brigghouse/secure-api-platform/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/brigghouse/secure-api-platform/badge)](https://scorecard.dev/viewer/?uri=github.com/brigghouse/secure-api-platform)

A small REST API a SOC team could use to log and work security incidents, built the way I would want a production service to be built: revocable short-lived tokens with rotating refresh tokens, object-level authorisation, strict input validation, an audit trail, structured logs and Prometheus metrics, SQLite or Postgres, a hardened container, and a pipeline that fuzzes the running API, scans it with OWASP ZAP, and ships only a signed image with provenance.

**Stack:** Python 3.12 · FastAPI · SQLite / Postgres (psycopg 3) · Argon2 · JWT · Prometheus · pytest · Schemathesis · OWASP ZAP · Docker · GitHub Actions · CodeQL · bandit · pip-audit · Trivy · cosign · SLSA provenance · CycloneDX SBOM

**Design docs:** [threat model (STRIDE)](docs/threat-model.md) · [ADRs](docs/adr/) · [security policy](SECURITY.md)

## Try it in 60 seconds

```bash
git clone https://github.com/brigghouse/secure-api-platform && cd secure-api-platform
export SECRET_KEY=$(openssl rand -hex 32) POSTGRES_PASSWORD=$(openssl rand -hex 16)
docker compose up --build --wait          # API + Postgres; API on 127.0.0.1:8000, docs at /docs

curl -s localhost:8000/auth/register -H 'content-type: application/json' \
  -d '{"username":"admin","password":"correct-horse-battery"}'
TOKENS=$(curl -s localhost:8000/auth/token -d username=admin -d password=correct-horse-battery)
ACCESS=$(echo "$TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s localhost:8000/incidents -H "Authorization: Bearer $ACCESS" -H 'content-type: application/json' \
  -d '{"title":"Kerberoasting on DC01","description":"RC4 TGS for svc_sql","severity":"high","mitre_technique":"T1558.003"}'
curl -s localhost:8000/metrics | grep '^http_requests_total'
docker compose down -v
```

Neither secret has a default: compose refuses to start without them. The database has no published port.

## What it does

| Endpoint | Who | What |
|---|---|---|
| `POST /auth/register` | first user, then admins only | Create a user. The first account becomes `admin`; registration then closes. |
| `POST /auth/token` | anyone | OAuth2 password login. Returns a 5-minute access JWT and a single-use refresh token |
| `POST /auth/refresh` | holder of a refresh token | Rotate: new access + refresh pair. Replaying a used refresh token revokes the whole session |
| `POST /auth/logout` | any signed-in user | Revoke this access token and every token in its session |
| `POST /incidents` | analyst, admin | Open an incident (title, description, severity, optional MITRE ATT&CK technique) |
| `GET /incidents` | analyst, admin | Shared queue, filter by status, bounded pagination |
| `GET/PATCH /incidents/{id}` | read: any user; change: owner or admin | Read, or change status, severity or description |
| `DELETE /incidents/{id}` | admin | Delete |
| `GET /audit` | admin | Who did what, when, with the request ID |
| `GET /health`, `GET /ready` | anyone | Liveness, and readiness (the database answers) |
| `GET /metrics` | Prometheus | Metrics (see [Observability](#observability)); `METRICS_ENABLED=false` turns it off |

The contract is [`openapi.json`](openapi.json), committed and checked by a test, so any API change shows up as a reviewed diff.

## Security controls, and the test that proves each one

Mapped to the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/). Tests are in [`tests/`](tests/); the full STRIDE analysis is in the [threat model](docs/threat-model.md).

| Risk | Control | Test |
|---|---|---|
| API1 Broken object-level authorisation | Analysts can only change incidents they own, even with an empty patch | `test_analyst_cannot_change_someone_elses_incident` |
| API2 Broken authentication | Argon2 hashing; JWT with pinned `HS256` and required `exp`, `iat`, `iss`, `aud`, `jti`, `sid`; `alg: none`, forged, expired, wrong-audience tokens rejected | `test_requests_without_or_with_bad_tokens_are_rejected` |
| API2 Token theft | 5-minute access tokens; logout denylists the token and its session | `test_logout_revokes_the_token_and_its_session`, `test_revoked_token_cannot_create_incidents` |
| API2 Refresh-token theft | Single-use rotating refresh tokens, stored hashed; reuse revokes the whole family and its live access tokens ([ADR 0002](docs/adr/0002-refresh-token-rotation.md)) | `test_refresh_token_reuse_revokes_the_whole_family`, `test_refresh_rotates_the_pair` |
| API2 Credential stuffing | Failed-login throttle per username and per IP, `Retry-After`, counted in metrics; memory stays bounded | `test_login_is_throttled_after_repeated_failures`, `test_throttle_forgets_old_failures_so_memory_stays_bounded` |
| API2 User enumeration | Same error for unknown user, wrong password and malformed input; dummy hash keeps timing equal | `test_login_error_does_not_reveal_which_part_was_wrong` |
| API3 Mass assignment | Schemas reject unknown fields, so a client cannot set `owner_id` or `role` | `test_input_validation` |
| API4 Unrestricted resource use | Length limits on every field, `limit` 1 to 100, bounded IDs and offsets, 128-character cap before Argon2 | `test_pagination_is_bounded`, `test_out_of_range_ids_and_paging_are_rejected` |
| API5 Broken function-level authorisation | Only admins create users, delete, or read the audit log; role read from the database on every request | `test_admin_can_change_and_delete_any_incident_and_it_is_audited`, `test_analyst_cannot_create_users` |
| API5 Privilege race | Two concurrent "first" registrations cannot both become admin | `test_concurrent_first_registrations_create_one_admin` |
| Injection | Every query uses bound parameters on both engines; the status filter is an enum | `test_sql_injection_is_harmless` |
| API8 Security misconfiguration | Security headers incl. HSTS on every response (500s too), no `server` banner, no stack traces, docs off by default, refuses to start without a strong `SECRET_KEY` | `test_health_ready_and_security_headers`, `test_unhandled_errors_are_generic_but_still_hardened_and_counted`, `test_missing_secret_key_refuses_to_start` |
| API8 Information leaks | Validation errors never echo the submitted value; metrics never carry usernames or raw paths | `test_validation_errors_do_not_echo_the_submitted_value`, `test_metrics_use_route_templates_and_never_usernames` |
| API8 Contract drift | Every rule lives in the schema (no hidden validators), correct `Allow` on 405, all error codes documented; Schemathesis checks the running API against it | `test_committed_openapi_spec_matches_the_code`, `test_method_not_allowed_lists_every_method_of_the_path`, CI `dast` job |
| Repudiation | Audit log of logins, logouts, token reuse, user creation and every incident write, with request ID, committed in the same transaction as the change | `test_admin_can_change_and_delete_any_incident_and_it_is_audited`, `test_request_id_reaches_the_audit_log` |

## The pipeline

[`ci.yml`](.github/workflows/ci.yml) runs on every push and pull request:

1. **Lint and format** with ruff (includes the flake8-bandit `S` rules)
2. **Tests against SQLite and against Postgres** (a service container), failing below 90% coverage; includes the OpenAPI drift test
3. **SAST** with bandit; **dependency audit** with pip-audit against hash-locked requirements
4. **Container build** (multi-stage, base image pinned by digest, `pip install --require-hashes`, non-root UID 10001) and a **smoke test** with a read-only root filesystem, all capabilities dropped and `no-new-privileges`
5. **Image scan** with Trivy, failing on fixable HIGH or CRITICAL; **SBOM** in CycloneDX
6. **API fuzzing** with Schemathesis (coverage, fuzzing and stateful phases, every check, authenticated) and an **OWASP ZAP API scan**, both against the scanned image running with Postgres via `docker compose`. ZAP fails the build on any alert not justified in [`dast/zap-rules.tsv`](dast/zap-rules.tsv), and the job fails if any request caused a 5xx. Reports are kept as artifacts
7. **Publish** (main only, and only the exact image that passed 4 to 6): push to `ghcr.io/brigghouse/secure-api-platform`, **sign** with cosign keyless, **attest SLSA build provenance and the SBOM**. `id-token: write` and `packages: write` exist only in this job ([verify an image](SECURITY.md#verifying-an-image))

Also: [CodeQL](.github/workflows/codeql.yml) (`security-extended` queries) and the [OpenSSF Scorecard](.github/workflows/scorecard.yml). Every action is pinned to a full commit SHA with its version in a comment, because a tag can be moved. Dependabot updates the pins, the hash-locked Python dependencies, the base image and the compose images weekly.

Fuzzing found real bugs before this was green, now fixed and covered by tests: `Allow` on a 405 listed only the first route's method; schema-valid input was refused by validators the schema did not describe (whitespace stripping, the MITRE regex); malformed bodies returned an undocumented 400; NUL bytes would have been a 500 on Postgres; out-of-range IDs overflowed the database integer.

## Observability

- **Logs:** one JSON object per line on stdout (uvicorn's own logs included), with `request_id`, method, route template, status and duration. Probes and scrapes log at DEBUG.
- **Request IDs:** `X-Request-ID` is accepted if it is plain and short (`[A-Za-z0-9._-]{1,64}`), otherwise generated; it is returned on every response and stored in the audit log.
- **Metrics** on `GET /metrics` (port 8000, unauthenticated, keep it off the public ingress):

| Metric | Labels |
|---|---|
| `http_requests_total` | `handler` (route template, `unmatched` for 404s), `method`, `status` |
| `http_request_duration_seconds` (histogram) | `handler`, `method` |
| `incident_api_login_failures_total` | none |
| `incident_api_login_throttled_total` | none |
| `incident_api_refresh_token_reuse_total` | none |
| `process_*`, `python_*` | standard collectors |

No label ever carries a username or a raw path (tested).

## Configuration

| Variable | Default | |
|---|---|---|
| `SECRET_KEY` | none, required (32+ chars) | JWT signing key |
| `DATABASE_URL` | `sqlite:///incidents.db` | or `postgresql://user:pass@host/db` (add `?sslmode=require` across a network). `DATABASE_PATH` (a SQLite file) is still accepted |
| `ACCESS_TOKEN_MINUTES` | `5` | `TOKEN_MINUTES` is still accepted |
| `REFRESH_TOKEN_HOURS` | `12` | absolute session lifetime |
| `LOGIN_ATTEMPTS` / `LOGIN_WINDOW_SECONDS` | `5` / `300` | throttle |
| `METRICS_ENABLED` / `DOCS_ENABLED` | `true` / `false` | |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | proxies trusted to set `X-Forwarded-For` (set to the ingress range, or the IP throttle sees one client) |

## Development

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
pip install pre-commit && pre-commit install     # ruff, bandit, gitleaks and hygiene hooks on every commit

pytest -q --cov=app --cov-fail-under=90           # SQLite
docker run -d --name pg -e POSTGRES_PASSWORD=pg -p 127.0.0.1:5432:5432 postgres:16-alpine
TEST_DATABASE_URL=postgresql://postgres:pg@127.0.0.1:5432/postgres pytest -q   # Postgres (drops the public schema)

export SECRET_KEY=$(openssl rand -hex 32) DOCS_ENABLED=true
python -m app                                     # JSON logs on :8000
```

Conventions:

- **Dependencies:** edit `requirements.in` / `requirements-dev.in`, then `pip-compile --generate-hashes --allow-unsafe --strip-extras <file>.in`. Never hand-edit the `.txt` lock files.
- **API changes:** run `python -m app.openapi` and commit `openapi.json`; the test suite fails until you do.
- **Schema changes:** add a numbered SQL file to both `app/migrations/sqlite/` and `app/migrations/postgres/`; never edit an applied one ([ADR 0003](docs/adr/0003-sqlite-and-postgres.md)).
- **Validation:** put every rule in the Pydantic field (length, pattern, enum) so it appears in the schema; Schemathesis fails on hidden rules.
- **DAST locally:** `docker compose up --build --wait`, then `dast/bootstrap.sh` prints a token for Schemathesis or ZAP, as in the `dast` CI job.
- **Security issues:** see [SECURITY.md](SECURITY.md).

## Limits, stated plainly

- The login throttle is in-process memory: several replicas each allow the full budget. A shared store such as Redis would fix it. (Postgres support, token revocation and the denylist are shared across replicas; the throttle is not.)
- The first account to register becomes admin, so register it as part of deploying; an instance exposed before that can be claimed.
- Reusing a refresh token, even by a client retrying after a network error, ends the session. There is no grace window by design.
- HS256 means anything that can verify tokens can mint them; fine while this API is the only verifier ([ADR 0001](docs/adr/0001-hs256-not-rs256.md)).
- TLS and request-body size limits are expected from a reverse proxy in front of the container. `/metrics` is unauthenticated and must stay off the public ingress.

## Related

The incidents this API stores are the kind my [SOC home lab](https://github.com/brigghouse/soc-homelab) produces: its [Sigma detections](https://github.com/brigghouse/soc-homelab/tree/main/detections) catch Kerberoasting, DCSync and LSASS access.

## License

[MIT](LICENSE)
