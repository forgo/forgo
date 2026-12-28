-- 001_initial.sql
-- Complete schema for forgo OAuth 2.0 authorization server (PostgreSQL).
--
-- This is a squashed migration combining the initial schema with all
-- subsequent additions during early development. All tables, indexes,
-- and constraints are defined here as a single foundation.
--
-- Type conventions:
--   Timestamps -> BIGINT (Unix epoch seconds)
--   Booleans   -> INTEGER (C code uses atoi())
--   Crypto     -> TEXT (hex-encoded via to_hex()/from_hex())

-- ============================================================
-- OAuth Core
-- ============================================================

-- OAuth 2.0 client registrations
CREATE TABLE IF NOT EXISTS clients (
  client_id      TEXT PRIMARY KEY,
  secret_hash    TEXT,
  has_secret     INTEGER NOT NULL DEFAULT 0,
  redirect_uri   TEXT NOT NULL DEFAULT '',
  confidential   INTEGER NOT NULL DEFAULT 0,
  grant_types    INTEGER NOT NULL DEFAULT 0,
  allowed_scopes TEXT NOT NULL DEFAULT '',
  default_role   TEXT NOT NULL DEFAULT ''
);

-- Authorization code grants (short-lived, PKCE)
CREATE TABLE IF NOT EXISTS auth_codes (
  code           TEXT PRIMARY KEY,
  client_id      TEXT NOT NULL,
  redirect_uri   TEXT NOT NULL DEFAULT '',
  code_challenge TEXT NOT NULL DEFAULT '',
  scope          TEXT NOT NULL DEFAULT '',
  user_id        TEXT NOT NULL DEFAULT '',
  expires_at     BIGINT NOT NULL,
  used           INTEGER NOT NULL DEFAULT 0
);

-- Device authorization grants (RFC 8628)
CREATE TABLE IF NOT EXISTS device_codes (
  device_code TEXT PRIMARY KEY,
  user_code   TEXT NOT NULL UNIQUE,
  client_id   TEXT NOT NULL,
  scope       TEXT NOT NULL DEFAULT '',
  user_id     TEXT NOT NULL DEFAULT '',
  expires_at  BIGINT NOT NULL,
  last_poll   BIGINT NOT NULL DEFAULT 0,
  authorized  INTEGER NOT NULL DEFAULT 0
);

-- Refresh token sessions
CREATE TABLE IF NOT EXISTS sessions (
  session_id    TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  user_id       TEXT NOT NULL DEFAULT '',
  scope         TEXT NOT NULL DEFAULT '',
  refresh_token TEXT PRIMARY KEY,
  created_at    BIGINT NOT NULL,
  expires_at    BIGINT NOT NULL,
  revoked       INTEGER NOT NULL DEFAULT 0
);

-- Revoked JWT token IDs (jti blacklist)
CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti        TEXT PRIMARY KEY,
  expires_at BIGINT NOT NULL
);

-- ============================================================
-- User Identity
-- ============================================================

-- User accounts with encrypted email, TOTP, and recovery codes
CREATE TABLE IF NOT EXISTS users (
  user_id            TEXT PRIMARY KEY,
  username           TEXT NOT NULL UNIQUE,
  display_name       TEXT NOT NULL DEFAULT '',
  has_email          INTEGER NOT NULL DEFAULT 0,
  email_hash         TEXT,
  email_enc          TEXT,
  email_nonce        TEXT,
  email_tag          TEXT,
  email_verified     INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc    TEXT,
  totp_nonce         TEXT,
  totp_tag           TEXT,
  totp_last_step     BIGINT NOT NULL DEFAULT 0,
  recovery_codes_enc TEXT,
  recovery_nonce     TEXT,
  recovery_tag       TEXT,
  recovery_used_mask INTEGER NOT NULL DEFAULT 0,
  status             INTEGER NOT NULL DEFAULT 0,
  created_at         BIGINT NOT NULL DEFAULT 0,
  expires_at         BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT chk_users_username CHECK (username ~ '^[a-z][a-z0-9_]{0,31}$')
);

-- Authenticated browser sessions (distinct from OAuth sessions)
CREATE TABLE IF NOT EXISTS user_sessions (
  session_id  TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(user_id),
  auth_method TEXT NOT NULL DEFAULT '',
  ip          TEXT NOT NULL DEFAULT '',
  user_agent  TEXT NOT NULL DEFAULT '',
  created_at  BIGINT NOT NULL DEFAULT 0,
  expires_at  BIGINT NOT NULL DEFAULT 0
);

-- Invite codes with optional email + username reservation
CREATE TABLE IF NOT EXISTS invites (
  code              TEXT PRIMARY KEY,
  email_enc         TEXT,
  email_nonce       TEXT,
  email_tag         TEXT,
  has_email         INTEGER NOT NULL DEFAULT 0,
  reserved_username TEXT NOT NULL DEFAULT '',
  created_by        TEXT NOT NULL DEFAULT '',
  expires_at        BIGINT NOT NULL DEFAULT 0,
  used              INTEGER NOT NULL DEFAULT 0,
  CONSTRAINT chk_invite_reserved_username
    CHECK (reserved_username = '' OR reserved_username ~ '^[a-z][a-z0-9_]{0,31}$')
);

-- Admin-reserved usernames
CREATE TABLE IF NOT EXISTS reserved_usernames (
  username    TEXT PRIMARY KEY,
  reason      TEXT NOT NULL DEFAULT '',
  invite_code TEXT NOT NULL DEFAULT '',
  created_at  BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT chk_reserved_username CHECK (username ~ '^[a-z][a-z0-9_]{0,31}$')
);

-- Permanently blocked username patterns
CREATE TABLE IF NOT EXISTS blocked_usernames (
  username   TEXT PRIMARY KEY,
  reason     TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT chk_blocked_username CHECK (username ~ '^[a-z][a-z0-9_]{0,31}$')
);

-- ============================================================
-- Audit
-- ============================================================

-- Append-only audit log
CREATE TABLE IF NOT EXISTS audit_events (
  seq        BIGSERIAL PRIMARY KEY,
  timestamp  BIGINT NOT NULL,
  event      TEXT NOT NULL DEFAULT '',
  actor_id   TEXT NOT NULL DEFAULT '',
  actor_type TEXT NOT NULL DEFAULT '',
  target_id  TEXT NOT NULL DEFAULT '',
  ip         TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT '',
  severity   INTEGER NOT NULL DEFAULT 0
);

-- ============================================================
-- Domains & Authorization
-- ============================================================

-- Domain registrations (audience boundaries for scopes/roles)
CREATE TABLE IF NOT EXISTS domains (
  domain_id    TEXT PRIMARY KEY,
  display_name TEXT NOT NULL DEFAULT '',
  audience_url TEXT NOT NULL DEFAULT '',
  icon_url     TEXT NOT NULL DEFAULT '',
  created_at   BIGINT NOT NULL DEFAULT 0
);

-- Many-to-many: which OAuth clients belong to which domain
CREATE TABLE IF NOT EXISTS domain_clients (
  domain_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  PRIMARY KEY (domain_id, client_id)
);

-- Per-user role assignments (e.g. shop:admin)
CREATE TABLE IF NOT EXISTS user_roles (
  user_id     TEXT NOT NULL,
  role_name   TEXT NOT NULL,
  assigned_at BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, role_name)
);

-- ============================================================
-- Indexes
-- ============================================================

-- OAuth expiration cleanup
CREATE INDEX IF NOT EXISTS idx_auth_codes_expires     ON auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires   ON device_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_client        ON sessions(client_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires       ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON revoked_tokens(expires_at);

-- User lookup and admin filtering
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_hash ON users(email_hash) WHERE has_email = 1;
CREATE INDEX IF NOT EXISTS idx_users_created_at        ON users(created_at);
CREATE INDEX IF NOT EXISTS idx_users_status            ON users(status);

-- User sessions
CREATE INDEX IF NOT EXISTS idx_user_sessions_user    ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);

-- Audit log
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_event     ON audit_events(event);

-- Admin list operations
CREATE INDEX IF NOT EXISTS idx_invites_expires        ON invites(expires_at);
CREATE INDEX IF NOT EXISTS idx_domains_created_at     ON domains(created_at);
CREATE INDEX IF NOT EXISTS idx_domain_clients_client  ON domain_clients(client_id);
