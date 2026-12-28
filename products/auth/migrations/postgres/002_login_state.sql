-- What brute-force lockout counts, and the TOTP secret being enrolled
-- (encrypted). The server adds these itself at startup.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS login_attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS lockout_until BIGINT NOT NULL DEFAULT 0;
ALTER TABLE user_sessions
  ADD COLUMN IF NOT EXISTS pending_totp_hex TEXT NOT NULL DEFAULT '';
