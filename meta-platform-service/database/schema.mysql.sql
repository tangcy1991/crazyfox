-- Production MySQL 8.0+ schema for Meta Platform Data compliance service.
-- All PII / Meta user identifiers are stored AES-256-GCM encrypted at rest.
-- Meta access tokens are NEVER persisted in database tables.

CREATE TABLE IF NOT EXISTS meta_users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    meta_asid_hash CHAR(64) NOT NULL,
    meta_asid_enc TEXT NOT NULL,
    display_name_enc TEXT NULL,
    email_enc TEXT NULL,
    avatar_url_enc TEXT NULL,
    scopes_json TEXT NOT NULL,
    auth_type VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    last_login_at DATETIME NOT NULL,
    expires_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    deleted_at DATETIME NULL,
    UNIQUE KEY uq_meta_asid_hash (meta_asid_hash),
    KEY idx_status_updated (status, updated_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS meta_deletion_requests (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    confirmation_code VARCHAR(64) NOT NULL,
    meta_asid_hash CHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    requested_at DATETIME NOT NULL,
    completed_at DATETIME NULL,
    UNIQUE KEY uq_confirmation_code (confirmation_code),
    KEY idx_deletion_asid_hash (meta_asid_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS compliance_audit_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    actor_hash CHAR(64) NOT NULL,
    request_ip_hash CHAR(64) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_event_id (event_id),
    KEY idx_audit_type_time (event_type, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS meta_friend_edges (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    owner_asid_hash CHAR(64) NOT NULL,
    friend_asid_hash CHAR(64) NOT NULL,
    friend_asid_enc TEXT NOT NULL,
    friend_name_enc TEXT NULL,
    friend_avatar_enc TEXT NULL,
    expires_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uq_owner_friend (owner_asid_hash, friend_asid_hash),
    KEY idx_friend_asid_hash (friend_asid_hash),
    KEY idx_friend_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti_hash CHAR(64) PRIMARY KEY,
    expires_at DATETIME NOT NULL,
    KEY idx_revoked_sessions_exp (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_session_cutoffs (
    asid_prefix VARCHAR(32) PRIMARY KEY,
    revoked_before BIGINT NOT NULL,
    expires_at DATETIME NOT NULL,
    KEY idx_cutoff_exp (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
