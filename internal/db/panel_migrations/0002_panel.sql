-- Plan 3: TOTP two-factor login and API keys.
--
-- totp_secret_enc is the secret.Seal'ed base32 TOTP secret. It is written
-- when setup starts; 2FA is on only once totp_enabled is set by a confirmed
-- code. totp_last_step is the last accepted RFC 6238 time step (replay
-- protection).
ALTER TABLE admins ADD COLUMN totp_secret_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE admins ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

-- Single-use recovery codes (bcrypt hashes).
CREATE TABLE recovery_codes (
  id INTEGER PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at TEXT
);
CREATE INDEX recovery_codes_admin ON recovery_codes(admin_id);

-- Half sessions between the password and the second factor (cookie mb_2fa,
-- stored as sha256 of the token).
CREATE TABLE pending_2fa (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL
);

-- API keys: only the sha256 of "mb_<32 hex>" is stored.
CREATE TABLE api_keys (
  id INTEGER PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  prefix TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  last_used_at TEXT
);
CREATE INDEX api_keys_admin ON api_keys(admin_id);
