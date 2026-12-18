# IMAPSieve: a message copied or moved INTO Junk is learned as spam.
require ["vnd.dovecot.pipe", "copy", "imapsieve"];
# :try: a failed learn never fails the IMAP command.
pipe :try :copy "rspamd-learn" ["spam"];
