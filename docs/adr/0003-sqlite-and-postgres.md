# ADR 0003: Support SQLite and Postgres through one small data-access layer

Status: accepted

## Context

Version 1 used SQLite only. That is ideal for a laptop and a single container, but it
pins the service to one replica and one disk. Production-like deployments (compose, the
Kubernetes lab) want Postgres.

## Decision

- One module, `app/db.py`, with `Database.transaction()` yielding a `Connection` that has
  three methods: `execute`, `one`, `all`. SQL is written once with `?` placeholders; for
  Postgres the layer rewrites them to `%s`. Values are always bound, never formatted.
- **psycopg 3** (with `psycopg_pool`) for Postgres and the standard library `sqlite3` for
  SQLite. No ORM: SQLAlchemy Core would also work, but it is a much larger dependency and
  this app has a dozen queries, all of which read better as SQL.
- The only dialect-specific SQL is DDL. Migrations are plain files in
  `app/migrations/sqlite/` and `app/migrations/postgres/`, applied in name order and
  recorded in `schema_migrations`, all in one transaction. On Postgres an advisory lock
  stops two replicas from migrating at once. No Alembic: two files and a 20-line runner
  are smaller than its configuration.
- Unique and foreign-key violations surface as one `IntegrityError`.
- Timestamps are ISO-8601 UTC strings in both engines, so the same SQL compares them the
  same way and the API returns identical values.
- CI runs the whole test suite against both engines.

## Consequences

- Portable SQL only: `RETURNING` and `ON CONFLICT DO NOTHING` (both engines support them),
  no engine-specific functions in application queries.
- A literal `?` or `%` in SQL text would be misread on Postgres; the layer documents this
  and no query needs one.
- SQLite transactions use `BEGIN IMMEDIATE`, which serialises writers. Correct and simple
  for the single instance SQLite is meant for.
- Text timestamps cannot use Postgres date functions directly. If reporting needs them,
  a migration can switch the Postgres columns to `timestamptz`.
