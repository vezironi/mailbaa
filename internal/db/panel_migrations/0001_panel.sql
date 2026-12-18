-- Panel-only database (/data/panel/panel.db). Postfix, Dovecot and Rspamd
-- never mount it: admin credentials, sessions, DKIM private keys and
-- Cloudflare tokens live here. domain_id columns refer to domains in the
-- shared mail DB, so they carry no foreign key; the store keeps them in step.

CREATE TABLE admins (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('super','domain')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE admin_domains (
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  domain_id INTEGER NOT NULL,
  PRIMARY KEY(admin_id, domain_id)
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE dkim_keys (
  id INTEGER PRIMARY KEY,
  domain_id INTEGER NOT NULL,
  selector TEXT NOT NULL,
  private_pem TEXT NOT NULL,
  public_b64 TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','active','retired')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  activated_at TEXT,
  retired_at TEXT,
  cleaned_at TEXT, -- retired key whose DNS records the cleanup removed
  UNIQUE(domain_id, selector)
);

CREATE TABLE cf_tokens (
  id INTEGER PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  token_enc TEXT NOT NULL,
  last4 TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE dns_checks (
  domain_id INTEGER PRIMARY KEY,
  checked_at TEXT NOT NULL,
  result_json TEXT NOT NULL
);
