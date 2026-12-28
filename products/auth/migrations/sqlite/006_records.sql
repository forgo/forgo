-- Clients, domains and users' roles as the server has them from this version on.
-- It makes these changes itself at startup, and then this file must not be run
-- any more. All of it is one transaction: run it with sqlite3 -bail, which
-- stops at the first error.

BEGIN IMMEDIATE;

-- A client says itself which domain it belongs to. Every change of a client or
-- domain gives it the next version.
ALTER TABLE clients ADD COLUMN domain_id   TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN version     INTEGER NOT NULL DEFAULT 1;
UPDATE clients SET domain_id = COALESCE((
  SELECT MIN(dc.domain_id) FROM domain_clients dc
  WHERE dc.client_id = clients.client_id), '');
DROP TABLE domain_clients;

-- Missing in the files until now
ALTER TABLE domains ADD COLUMN description  TEXT NOT NULL DEFAULT '';
ALTER TABLE domains ADD COLUMN default_role TEXT NOT NULL DEFAULT '';
ALTER TABLE domains ADD COLUMN discoverable INTEGER NOT NULL DEFAULT 0;

-- Scopes, roles and links of a domain, as JSON. They were in the configuration
-- file only.
ALTER TABLE domains ADD COLUMN rules   TEXT NOT NULL DEFAULT '';
ALTER TABLE domains ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- A role belongs to a domain. The server finds out which one, for old ones.
ALTER TABLE user_roles RENAME TO user_roles_old;
CREATE TABLE user_roles (
  user_id     TEXT NOT NULL,
  domain_id   TEXT NOT NULL DEFAULT '',
  role_name   TEXT NOT NULL,
  assigned_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, domain_id, role_name)
);
INSERT INTO user_roles (user_id, role_name, assigned_at)
  SELECT user_id, role_name, assigned_at FROM user_roles_old;
-- user_roles_old stays, in case something went wrong. Drop it when you have
-- seen that all is well.

-- An address has one owner: the user who verified it. This fails if several
-- have. Then settle it first: the server starts without the index.
DROP INDEX IF EXISTS idx_users_email_hash;
CREATE UNIQUE INDEX idx_users_verified_email ON users(email_hash)
  WHERE has_email = 1 AND email_verified = 1;

CREATE INDEX IF NOT EXISTS idx_auth_codes_client      ON auth_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes(user_code);
CREATE INDEX IF NOT EXISTS idx_device_codes_client    ON device_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_sessions_family        ON sessions(session_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user          ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_email_codes_expires    ON email_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_clients_domain         ON clients(domain_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_domain      ON user_roles(domain_id, role_name);

-- Refresh tokens, login sessions and codes are saved as hashes. Those of older
-- versions don't count any more: everybody logs in again.
DELETE FROM sessions;
DELETE FROM user_sessions;
DELETE FROM auth_codes;
DELETE FROM device_codes;

COMMIT;
