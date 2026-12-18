-- AUTOINCREMENT: a deleted domain's id is never reused, so panel DB rows keyed
-- by domain_id (no cross-DB foreign key) can never attach to a new domain.
CREATE TABLE domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  max_mailboxes INTEGER NOT NULL DEFAULT 0,
  max_total_quota INTEGER NOT NULL DEFAULT 0,
  max_mailbox_quota INTEGER NOT NULL DEFAULT 0,
  default_quota INTEGER NOT NULL DEFAULT 1073741824,
  send_limit_per_hour INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE mailboxes (
  id INTEGER PRIMARY KEY,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE RESTRICT,
  local_part TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  quota INTEGER NOT NULL,
  display_name TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  UNIQUE(domain_id, local_part)
);

CREATE TABLE aliases (
  id INTEGER PRIMARY KEY,
  domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  source TEXT UNIQUE NOT NULL,
  goto TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE domain_aliases (
  id INTEGER PRIMARY KEY,
  alias_name TEXT UNIQUE NOT NULL,
  target_domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  active INTEGER NOT NULL DEFAULT 1
);
