# IMAPSieve: a message copied or moved INTO Junk is learned as spam.
require ["vnd.dovecot.pipe", "copy", "imapsieve"];
pipe :copy "rspamd-learn" ["spam"];
