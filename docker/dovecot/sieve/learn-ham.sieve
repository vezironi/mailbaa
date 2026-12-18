# IMAPSieve: a message copied or moved OUT of Junk is learned as ham, except
# when it goes to Trash (deleting spam is not a "not spam" verdict).
require ["vnd.dovecot.pipe", "copy", "imapsieve", "environment", "variables"];
if environment :matches "imap.mailbox" "*" {
  set "mailbox" "${1}";
}
if string "${mailbox}" "Trash" {
  stop;
}
# :try: a failed learn never fails the IMAP command.
pipe :try :copy "rspamd-learn" ["ham"];
