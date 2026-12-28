-- What brute-force lockout counts, and the TOTP secret being enrolled
-- (encrypted). The server adds these itself at startup.

ALTER TABLE users ADD COLUMN login_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN lockout_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE user_sessions ADD COLUMN pending_totp_hex TEXT NOT NULL DEFAULT '';
