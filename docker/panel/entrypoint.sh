#!/bin/sh
# Panel entrypoint: fixes ownership/modes of the shared volumes (named volumes
# start root-owned), then runs `mailbaa serve` as UID 5002 / GID 5001.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
MAILBAA_ACME="${MAILBAA_ACME:-true}"
MAILBAA_ACME_EMAIL="${MAILBAA_ACME_EMAIL:-}"

DB=/data/db/mailbaa.db

mkdir -p /data/db /data/dkim /data/certs
chown -R 5002:5001 /data/db /data/dkim /data/certs
chmod 2770 /data/db /data/dkim
chmod 2750 /data/certs
# Pre-create the DB with group rw: SQLite gives -wal/-shm the mode and owner of
# the main DB file, and WAL readers (Postfix, Dovecot) must write -shm.
[ -e "$DB" ] || install -m 0660 -o 5002 -g 5001 /dev/null "$DB"
for f in "$DB" "$DB-wal" "$DB-shm"; do
	[ -e "$f" ] && chmod 0660 "$f"
done
find /data/dkim -type f -exec chmod 0640 {} +

if [ "$#" -gt 0 ]; then
	exec /usr/local/bin/mailbaa "$@"
fi

set -- serve -db "$DB" -dkim-dir /data/dkim -certs-dir /data/certs \
	-http :80 -https :443 -hostname "$MAILBAA_HOSTNAME" -acme="$MAILBAA_ACME"
[ -n "$MAILBAA_ACME_EMAIL" ] && set -- "$@" -acme-email "$MAILBAA_ACME_EMAIL"
exec /usr/local/bin/mailbaa "$@"
