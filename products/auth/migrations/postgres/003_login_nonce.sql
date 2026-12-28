-- The nonce of an OpenID Connect login, kept until its code is exchanged. The
-- server adds this itself at startup.

ALTER TABLE auth_codes
  ADD COLUMN IF NOT EXISTS nonce TEXT NOT NULL DEFAULT '';
