-- Failed logins, counted for each place they come from. The columns
-- login_attempts and lockout_until of users aren't used any more.
-- The server makes this table itself at startup.
CREATE TABLE IF NOT EXISTS login_failures (
  user_id      TEXT NOT NULL,
  place        TEXT NOT NULL,
  attempts     INTEGER NOT NULL,
  locks        INTEGER NOT NULL,
  locked_until INTEGER NOT NULL,
  last_at      INTEGER NOT NULL,
  PRIMARY KEY (user_id, place)
);
CREATE INDEX IF NOT EXISTS idx_login_failures_last ON login_failures(last_at);
CREATE INDEX IF NOT EXISTS idx_auth_codes_user ON auth_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_device_codes_user ON device_codes(user_id);
