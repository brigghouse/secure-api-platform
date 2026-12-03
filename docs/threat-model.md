# Threat model

Scope: the Incident Tracker API as deployed from this repository (one container behind a
TLS-terminating proxy or ingress, with SQLite or Postgres), its CI/CD pipeline, and the
published image. Method: data-flow diagram, trust boundaries, then STRIDE per element.
Every mitigation points at the test, file or pipeline step that proves it is there.

## Data flow

```mermaid
flowchart LR
    subgraph Internet["Untrusted: internet / client network"]
        C[API client<br/>analyst or admin]
        A[Attacker]
    end
    subgraph Edge["Boundary 1: TLS proxy / ingress"]
        P[Reverse proxy<br/>TLS, body-size limit]
    end
    subgraph Pod["Boundary 2: API container (uid 10001, read-only rootfs, no capabilities)"]
        API[FastAPI app<br/>authN, authZ, validation]
        TH[(In-memory<br/>login throttle)]
    end
    subgraph Data["Boundary 3: data store"]
        DB[(SQLite file or Postgres<br/>users, incidents, audit_log,<br/>token_families, refresh_tokens,<br/>revoked_tokens)]
    end
    subgraph Ops["Boundary 4: cluster-internal ops"]
        PR[Prometheus]
        LOG[Log collector]
    end
    subgraph Supply["Boundary 5: build and supply chain"]
        GH[GitHub Actions]
        REG[ghcr.io image<br/>cosign signature,<br/>SLSA provenance, SBOM]
    end

    C -- "HTTPS: credentials, bearer JWT,<br/>refresh token, incident data" --> P
    A -. "same paths" .-> P
    P -- "HTTP + X-Forwarded-For" --> API
    API <--> TH
    API -- "parameterised SQL" --> DB
    PR -- "GET /metrics (no auth)" --> API
    API -- "JSON logs on stdout" --> LOG
    GH -- "build, scan, sign, attest" --> REG
    REG -- "pull by digest" --> Pod
```

## Trust boundaries

| # | Boundary | What crosses it | What we assume |
|---|---|---|---|
| 1 | Client to proxy | Passwords, tokens, incident text | Anyone can send anything; TLS ends at the proxy |
| 2 | Proxy to container | Plain HTTP, `X-Forwarded-For` | Only addresses in `FORWARDED_ALLOW_IPS` may set the client IP |
| 3 | App to database | SQL with bound parameters | The database is reachable only from the app (compose publishes no DB port) |
| 4 | Ops to app | `/metrics` scrapes, stdout logs | `/metrics` stays on the cluster network; it is not routed by the public ingress |
| 5 | CI to registry to runtime | Source, dependencies, image | Actions, base images and Python packages are pinned; the runtime pulls by digest |

## Assets

Credentials (password hashes, `SECRET_KEY`, refresh tokens), incident data (confidential
detail about security events), the integrity of the audit log, availability of the queue
during an incident, and the integrity of the published image.

## STRIDE

| # | Threat | Element | Mitigation | Proof |
|---|---|---|---|---|
| S1 | Password guessing / credential stuffing | `POST /auth/token` | Argon2id hashes; sliding-window throttle per username and per IP; `Retry-After`; one success clears only the username counter, not the IP's | `test_login_is_throttled_after_repeated_failures`, metric `incident_api_login_throttled_total` |
| S2 | Username enumeration | `POST /auth/token` | Same 401 body for unknown user, wrong password and malformed input; dummy Argon2 verify keeps timing equal | `test_login_error_does_not_reveal_which_part_was_wrong` |
| S3 | Forged or altered JWT (`alg: none`, wrong key, algorithm confusion) | Bearer auth | Algorithm pinned to HS256; signature, `exp`, `iat`, `iss`, `aud`, `jti`, `sid` all required | `test_requests_without_or_with_bad_tokens_are_rejected`, [ADR 0001](adr/0001-hs256-not-rs256.md) |
| S4 | Stolen access token reused | Bearer auth | 5-minute lifetime; logout puts its `jti` on the denylist checked on every request | `test_logout_revokes_the_token_and_its_session`, `test_revoked_token_cannot_create_incidents` |
| S5 | Stolen refresh token reused | `POST /auth/refresh` | Single-use rotation; replaying a used token revokes the whole family and denylists its live access tokens; audited and counted | `test_refresh_token_reuse_revokes_the_whole_family`, [ADR 0002](adr/0002-refresh-token-rotation.md) |
| S6 | Refresh token read from a database dump | `refresh_tokens` table | Only SHA-256 hashes of 256-bit random tokens are stored | `app/security.py` `hash_refresh_token`, `app/tokens.py` |
| S7 | First-user land grab on a fresh deployment | `POST /auth/register` | The first account becomes admin, so register it as part of deployment. Concurrent "first" registrations cannot both win (`bootstrap` table) | `test_concurrent_first_registrations_create_one_admin`. **Residual risk:** an instance exposed before its admin is created can be claimed. |
| T1 | SQL injection | All queries | Bound parameters only, including the dynamic filter; enum-typed filter; no string-built SQL with user input | `test_sql_injection_is_harmless`, CodeQL `security-extended`, bandit |
| T2 | Mass assignment (`owner_id`, `role`) | Request bodies | `extra="forbid"` on every input model; owner comes from the token | `test_input_validation` |
| T3 | Analyst edits someone else's incident (BOLA) | `PATCH /incidents/{id}` | Ownership check before any change, even for an empty patch | `test_analyst_cannot_change_someone_elses_incident` |
| T4 | Tampered image or dependency | Supply chain | Actions pinned by SHA; base image by digest; `pip install --require-hashes`; image signed (cosign keyless) with SLSA provenance and SBOM attestations; only the scanned image is pushed | `.github/workflows/ci.yml` (`publish`), `requirements*.txt`, `Dockerfile` |
| T5 | Log injection / forged request IDs | Logs | JSON-encoded log lines; a client `X-Request-ID` is reused only if it matches `[A-Za-z0-9._-]{1,64}`; malformed login names never reach the audit log | `test_request_id_is_echoed_or_generated`, `test_failed_login_audit_never_stores_raw_input` |
| R1 | User denies an action | Audit log | Every write, login, logout and token reuse is recorded with actor and request ID, **in the same transaction as the change** | `test_admin_can_change_and_delete_any_incident_and_it_is_audited`, `test_request_id_reaches_the_audit_log` |
| I1 | Stack traces or secrets in errors | All endpoints | Generic 500 body; validation errors list location and reason but never echo the submitted value (so a rejected password is not repeated back) | `test_unhandled_errors_are_generic_but_still_hardened_and_counted`, `test_validation_errors_do_not_echo_the_submitted_value` |
| I2 | Usernames or paths leaking via metrics | `/metrics` | Labels are route templates; unmatched paths collapse to `unmatched`; no user labels; endpoint can be disabled | `test_metrics_use_route_templates_and_never_usernames`, `test_metrics_can_be_disabled` |
| I3 | Browser-side leaks (framing, sniffing, referrer, caching) | Responses | CSP `default-src 'none'`, `X-Frame-Options`, `nosniff`, `no-referrer`, `no-store`, HSTS, CORP/COOP; no `server` banner; docs off by default with their own CSP | `test_health_ready_and_security_headers`, `test_docs_are_off_by_default_and_get_their_own_csp_when_on`, ZAP scan |
| D1 | Memory exhaustion via throttle keys | Login throttle | Expired keys are dropped and swept above 10,000 keys | `test_throttle_forgets_old_failures_so_memory_stays_bounded` |
| D2 | CPU exhaustion via huge passwords | Argon2 | Passwords over 128 characters are refused before hashing | `test_login_error_does_not_reveal_which_part_was_wrong` (5,000-character input) |
| D3 | Expensive or crashing queries | List and get endpoints | `limit` 1 to 100, bounded `offset` and IDs (422, not a database overflow); NUL bytes refused by the schema | `test_pagination_is_bounded`, `test_out_of_range_ids_and_paging_are_rejected`, `test_unstorable_text_is_a_validation_error_not_a_crash`, Schemathesis |
| D4 | Denylist grows without bound | `revoked_tokens` | Rows expire with the token they block and are purged | `test_expired_denylist_entries_and_sessions_are_purged` |
| E1 | Analyst performs admin actions (BFLA) | Register, delete, audit | `require_admin`; role read from the database on every request, not from the token | `test_analyst_cannot_create_users`, `test_admin_can_change_and_delete_any_incident_and_it_is_audited` |
| E2 | Container escape / privilege escalation | Runtime | Non-root UID 10001, read-only root filesystem, all capabilities dropped, `no-new-privileges` | CI smoke test (`container` job), `compose.yaml` |

## Accepted risks and what would change them

- **Login throttle is per process.** Several replicas each allow the full budget. A shared
  store (Redis) fixes it; until then, run one replica or rely on the ingress rate limit.
- **Request body size** is not limited by the app; the proxy must cap it (for example
  `client_max_body_size 64k`).
- **First-user bootstrap** (S7) assumes the deployer registers the admin before exposing
  the service.
- **HS256 shared secret**: any service that can verify tokens can also mint them. Fine while
  this API is the only verifier (see ADR 0001).
- **`/metrics` is unauthenticated** by design; network policy keeps it internal.
