-- 001_initial.sql
-- Complete schema for forgo OAuth 2.0 authorization server (SQLite).
--
-- This is a squashed migration combining the initial schema with all
-- subsequent additions during early development. All tables, indexes,
-- and constraints are defined here as a single foundation.

-- ============================================================
-- OAuth Core
-- ============================================================

-- OAuth 2.0 client registrations
CREATE TABLE IF NOT EXISTS clients (
  client_id      TEXT PRIMARY KEY,
  secret_hash    BLOB,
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
  expires_at     INTEGER NOT NULL,
  used           INTEGER NOT NULL DEFAULT 0
);

-- Device authorization grants (RFC 8628)
CREATE TABLE IF NOT EXISTS device_codes (
  device_code TEXT PRIMARY KEY,
  user_code   TEXT NOT NULL UNIQUE,
  client_id   TEXT NOT NULL,
  scope       TEXT NOT NULL DEFAULT '',
  user_id     TEXT NOT NULL DEFAULT '',
  expires_at  INTEGER NOT NULL,
  last_poll   INTEGER NOT NULL DEFAULT 0,
  authorized  INTEGER NOT NULL DEFAULT 0
);

-- Refresh token sessions
CREATE TABLE IF NOT EXISTS sessions (
  session_id    TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  user_id       TEXT NOT NULL DEFAULT '',
  scope         TEXT NOT NULL DEFAULT '',
  refresh_token TEXT PRIMARY KEY,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  revoked       INTEGER NOT NULL DEFAULT 0
);

-- Revoked JWT token IDs (jti blacklist)
CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti        TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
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
  email_hash         BLOB,
  email_enc          BLOB,
  email_nonce        BLOB,
  email_tag          BLOB,
  email_verified     INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc    BLOB,
  totp_nonce         BLOB,
  totp_tag           BLOB,
  totp_last_step     INTEGER NOT NULL DEFAULT 0,
  recovery_codes_enc BLOB,
  recovery_nonce     BLOB,
  recovery_tag       BLOB,
  recovery_used_mask INTEGER NOT NULL DEFAULT 0,
  status             INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL DEFAULT 0,
  expires_at         INTEGER NOT NULL DEFAULT 0
);

-- Authenticated browser sessions (distinct from OAuth sessions)
CREATE TABLE IF NOT EXISTS user_sessions (
  session_id  TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL REFERENCES users(user_id),
  auth_method TEXT NOT NULL DEFAULT '',
  ip          TEXT NOT NULL DEFAULT '',
  user_agent  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL DEFAULT 0,
  expires_at  INTEGER NOT NULL DEFAULT 0
);

-- Invite codes with optional email + username reservation
CREATE TABLE IF NOT EXISTS invites (
  code              TEXT PRIMARY KEY,
  email_enc         BLOB,
  email_nonce       BLOB,
  email_tag         BLOB,
  has_email         INTEGER NOT NULL DEFAULT 0,
  reserved_username TEXT NOT NULL DEFAULT '',
  created_by        TEXT NOT NULL DEFAULT '',
  expires_at        INTEGER NOT NULL DEFAULT 0,
  used              INTEGER NOT NULL DEFAULT 0
);

-- Admin-reserved usernames
CREATE TABLE IF NOT EXISTS reserved_usernames (
  username    TEXT PRIMARY KEY,
  reason      TEXT NOT NULL DEFAULT '',
  invite_code TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL DEFAULT 0
);

-- Permanently blocked username patterns
CREATE TABLE IF NOT EXISTS blocked_usernames (
  username   TEXT PRIMARY KEY,
  reason     TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
);

-- ============================================================
-- Audit
-- ============================================================

-- Append-only audit log
CREATE TABLE IF NOT EXISTS audit_events (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp  INTEGER NOT NULL,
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
  created_at   INTEGER NOT NULL DEFAULT 0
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
  assigned_at INTEGER NOT NULL DEFAULT 0,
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

-- ============================================================
-- Username Validation Triggers
-- ============================================================
-- Usernames: 1-32 chars, lowercase letters + digits + underscores,
-- starts with a letter. SQLite lacks ALTER TABLE ADD CONSTRAINT,
-- so we use BEFORE INSERT/UPDATE triggers.

CREATE TRIGGER IF NOT EXISTS chk_users_username_insert
BEFORE INSERT ON users
BEGIN
  SELECT RAISE(ABORT, 'invalid username: must be 1-32 lowercase letters, digits, or underscores, starting with a letter')
  WHERE LENGTH(NEW.username) < 1
     OR LENGTH(NEW.username) > 32
     OR NEW.username != LOWER(NEW.username)
     OR SUBSTR(NEW.username, 1, 1) NOT GLOB '[a-z]'
     OR NEW.username GLOB '*[^a-z0-9_]*';
END;

CREATE TRIGGER IF NOT EXISTS chk_users_username_update
BEFORE UPDATE OF username ON users
BEGIN
  SELECT RAISE(ABORT, 'invalid username: must be 1-32 lowercase letters, digits, or underscores, starting with a letter')
  WHERE LENGTH(NEW.username) < 1
     OR LENGTH(NEW.username) > 32
     OR NEW.username != LOWER(NEW.username)
     OR SUBSTR(NEW.username, 1, 1) NOT GLOB '[a-z]'
     OR NEW.username GLOB '*[^a-z0-9_]*';
END;

CREATE TRIGGER IF NOT EXISTS chk_reserved_username_insert
BEFORE INSERT ON reserved_usernames
BEGIN
  SELECT RAISE(ABORT, 'invalid username: must be 1-32 lowercase letters, digits, or underscores, starting with a letter')
  WHERE LENGTH(NEW.username) < 1
     OR LENGTH(NEW.username) > 32
     OR NEW.username != LOWER(NEW.username)
     OR SUBSTR(NEW.username, 1, 1) NOT GLOB '[a-z]'
     OR NEW.username GLOB '*[^a-z0-9_]*';
END;

CREATE TRIGGER IF NOT EXISTS chk_blocked_username_insert
BEFORE INSERT ON blocked_usernames
BEGIN
  SELECT RAISE(ABORT, 'invalid username: must be 1-32 lowercase letters, digits, or underscores, starting with a letter')
  WHERE LENGTH(NEW.username) < 1
     OR LENGTH(NEW.username) > 32
     OR NEW.username != LOWER(NEW.username)
     OR SUBSTR(NEW.username, 1, 1) NOT GLOB '[a-z]'
     OR NEW.username GLOB '*[^a-z0-9_]*';
END;

CREATE TRIGGER IF NOT EXISTS chk_invite_reserved_username_insert
BEFORE INSERT ON invites
WHEN NEW.reserved_username != ''
BEGIN
  SELECT RAISE(ABORT, 'invalid reserved_username: must be 1-32 lowercase letters, digits, or underscores, starting with a letter')
  WHERE LENGTH(NEW.reserved_username) < 1
     OR LENGTH(NEW.reserved_username) > 32
     OR NEW.reserved_username != LOWER(NEW.reserved_username)
     OR SUBSTR(NEW.reserved_username, 1, 1) NOT GLOB '[a-z]'
     OR NEW.reserved_username GLOB '*[^a-z0-9_]*';
END;
