-- SQLite schema for local verification and automated tests.

CREATE TABLE IF NOT EXISTS meta_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    meta_asid_hash TEXT NOT NULL UNIQUE,
    meta_asid_enc TEXT NOT NULL,
    display_name_enc TEXT NULL,
    email_enc TEXT NULL,
    avatar_url_enc TEXT NULL,
    scopes_json TEXT NOT NULL,
    auth_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    last_login_at TEXT NOT NULL,
    expires_at TEXT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_meta_users_status_updated ON meta_users(status, updated_at);

CREATE TABLE IF NOT EXISTS meta_deletion_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    confirmation_code TEXT NOT NULL UNIQUE,
    meta_asid_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at TEXT NOT NULL,
    completed_at TEXT NULL
);

CREATE INDEX IF NOT EXISTS idx_deletion_asid_hash ON meta_deletion_requests(meta_asid_hash);

CREATE TABLE IF NOT EXISTS compliance_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    actor_hash TEXT NOT NULL,
    request_ip_hash TEXT NOT NULL,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_type_time ON compliance_audit_logs(event_type, created_at);

CREATE TABLE IF NOT EXISTS meta_friend_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_asid_hash TEXT NOT NULL,
    friend_asid_hash TEXT NOT NULL,
    friend_asid_enc TEXT NOT NULL,
    friend_name_enc TEXT NULL,
    friend_avatar_enc TEXT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(owner_asid_hash, friend_asid_hash)
);

CREATE INDEX IF NOT EXISTS idx_friend_asid_hash ON meta_friend_edges(friend_asid_hash);
CREATE INDEX IF NOT EXISTS idx_friend_expires_at ON meta_friend_edges(expires_at);

CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_session_cutoffs (
    asid_prefix TEXT PRIMARY KEY,
    revoked_before INTEGER NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cutoff_exp ON user_session_cutoffs(expires_at);
