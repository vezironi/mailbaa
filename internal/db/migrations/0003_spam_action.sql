-- Per-domain spam action (Plan 3, Task 6): 'reject' refuses mail at or above
-- rspamd's reject score (554); 'junk' turns that reject into add_header so
-- the message is delivered into the recipient's Junk folder.
ALTER TABLE domains ADD COLUMN spam_action TEXT NOT NULL DEFAULT 'reject'
  CHECK (spam_action IN ('reject', 'junk'));
