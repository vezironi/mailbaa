#!/bin/sh
# Runs the panel binary as mailbaa (5002:5001) with umask 007 so every file it
# creates in the shared volumes (DB, -wal, -shm, DKIM keys, certs) stays
# readable/writable by the mailbaa group (Postfix, Dovecot, Rspamd).
# `docker compose exec panel mailbaa ...` runs as root and goes through here
# too, so CLI use never leaves root-owned files behind.
umask 007
if [ "$(id -u)" = 0 ]; then
	exec setpriv --reuid=5002 --regid=5001 --clear-groups --inh-caps=-all --no-new-privs \
		/usr/local/lib/mailbaa/mailbaa "$@"
fi
exec /usr/local/lib/mailbaa/mailbaa "$@"
