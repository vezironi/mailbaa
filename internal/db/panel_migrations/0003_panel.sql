-- Second-factor failures on the logged-in 2FA pages (setup confirmation,
-- recovery code regeneration, disable): after 5 failures those actions
-- are locked until 15 minutes after the last failure.
ALTER TABLE admins ADD COLUMN totp_fails INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN totp_fail_last TEXT NOT NULL DEFAULT '';
