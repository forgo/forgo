-- Settings of the store itself: which encryption key its records belong to.
-- The server adds this table itself at startup. It then encrypts records of an
-- older version anew: stop servers of that version first, and make a backup.

CREATE TABLE IF NOT EXISTS settings (
  name  TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
