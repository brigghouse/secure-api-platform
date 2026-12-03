-- Refresh-token families, rotating refresh tokens (stored as SHA-256 hashes) and the
-- access-token denylist. See docs/adr/0002-refresh-token-rotation.md.
CREATE TABLE token_families (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX token_families_expires_at ON token_families (expires_at);

CREATE TABLE refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    family_id TEXT NOT NULL REFERENCES token_families(id) ON DELETE CASCADE,
    access_jti TEXT NOT NULL,
    access_expires_at TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX refresh_tokens_family_id ON refresh_tokens (family_id);

CREATE TABLE revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);
CREATE INDEX revoked_tokens_expires_at ON revoked_tokens (expires_at);

ALTER TABLE audit_log ADD COLUMN request_id TEXT;

-- At most one row: the first registration inserts it in the same transaction as the
-- admin user, so two concurrent "first" registrations cannot both become admin.
CREATE TABLE bootstrap (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    admin TEXT NOT NULL
);
