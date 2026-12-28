-- Codes sent by email, each used once and guessed at a few times at most. The
-- code itself isn't kept. The server adds this table itself at startup.

CREATE TABLE IF NOT EXISTS email_codes (
  user_id    TEXT NOT NULL,
  purpose    TEXT NOT NULL,
  nonce      TEXT NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  used       INTEGER NOT NULL DEFAULT 0,
  sent_at    INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, purpose)
);
