CREATE TABLE IF NOT EXISTS waitlist (
  email TEXT PRIMARY KEY,
  country TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- one row per accepted request, for the per-IP limit; only a salted hash of the IP is kept, for a day
CREATE TABLE IF NOT EXISTS attempts (
  ip_hash TEXT NOT NULL,
  at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS attempts_ip_at ON attempts (ip_hash, at);
