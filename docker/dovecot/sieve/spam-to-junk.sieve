# Global sieve_before script (LMTP only): mail that rspamd marked as spam
# ("X-Spam: Yes", added by the rspamd milter at the add_header action) goes
# into Junk. stop: the user's own script (vacation, redirect) never acts on
# spam.
require ["fileinto", "mailbox"];
if header :is "X-Spam" "Yes" {
  fileinto :create "Junk";
  stop;
}
