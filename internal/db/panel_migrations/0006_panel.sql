-- Plan 3, Task 7: mailbox users log in to the self-service page (/me).
-- A session is either an admin's (cookie mb_session) or a mailbox user's
-- (cookie mb_me); each middleware loads only its own kind, so a mailbox
-- session can never open an admin route and the other way round.
-- mailbox_id refers to the shared mail DB (no foreign key, like domain_id
-- elsewhere); mailbox_addr is checked on every request too, because
-- mailbox ids can be reused after a delete.
-- SQLite cannot drop NOT NULL from admin_id in place: rebuild the table.
CREATE TABLE sessions_new (
  token_hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'admin' CHECK(kind IN ('admin','mailbox')),
  admin_id INTEGER REFERENCES admins(id) ON DELETE CASCADE,
  mailbox_id INTEGER,
  mailbox_addr TEXT,
  csrf TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  CHECK((kind = 'admin' AND admin_id IS NOT NULL AND mailbox_id IS NULL AND mailbox_addr IS NULL)
     OR (kind = 'mailbox' AND admin_id IS NULL AND mailbox_id IS NOT NULL AND mailbox_addr IS NOT NULL))
);
INSERT INTO sessions_new(token_hash, kind, admin_id, csrf, expires_at)
  SELECT token_hash, 'admin', admin_id, csrf, expires_at FROM sessions;
DROP TABLE sessions;
ALTER TABLE sessions_new RENAME TO sessions;
CREATE INDEX sessions_mailbox ON sessions(mailbox_id) WHERE kind = 'mailbox';
