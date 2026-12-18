#!/bin/sh
# Panel entrypoint: fixes ownership/modes of the shared volumes (named volumes
# start root-owned) and of the panel-only volume, then runs `mailbaa serve` as
# UID 5002 / GID 5001.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
MAILBAA_ACME="${MAILBAA_ACME:-true}"
MAILBAA_ACME_EMAIL="${MAILBAA_ACME_EMAIL:-}"
MAILBAA_PROXY="${MAILBAA_PROXY:-false}"
MAILBAA_TRUSTED_PROXY="${MAILBAA_TRUSTED_PROXY:-}"

DB=/data/db/mailbaa.db
PANEL_DB=/data/panel/panel.db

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

# Panel-only DB (admins, sessions, DKIM private keys, API tokens): owner
# 5002, group 5002 (not the shared mailbaa group), mode 0700. No other
# service mounts this volume. The DB is pre-created 0600 so SQLite gives
# -wal/-shm the same owner-only mode.
mkdir -p /data/panel
chown -R 5002:5002 /data/panel
chmod 0700 /data/panel
[ -e "$PANEL_DB" ] || install -m 0600 -o 5002 -g 5002 /dev/null "$PANEL_DB"
find /data/panel -type f -exec chmod 0600 {} +

# mailbaa-agent token (written by the panel on first start). Only the panel
# user and root may read it: the agents run as root in the Postfix/Dovecot
# containers (volume mounted read-only); no daemon user (postfix, dovecot,
# both in GID 5001) can. Anything under /data/agent a daemon needs later is
# read by a root step and turned into daemon-owned config. The setgid bit
# makes the panel's new files group 5002 instead of its GID 5001.
mkdir -p /data/agent
chown 5002:5002 /data/agent
chmod 2700 /data/agent
find /data/agent -type f -exec chown 5002:5002 {} + -exec chmod 0600 {} +

# Backups (mb-backup, mounted by no other service): DB snapshots staged for
# the host backup (scripts/mailbaa backup) and the scheduled archives. They
# hold secret.key and both DBs: panel user only.
mkdir -p /data/backups
chown -R 5002:5002 /data/backups
chmod 0700 /data/backups

if [ "$#" -gt 0 ]; then
	exec /usr/local/bin/mailbaa "$@"
fi

set -- serve -db "$DB" -panel-db "$PANEL_DB" -dkim-dir /data/dkim -certs-dir /data/certs -agent-token /data/agent/token \
	-backup-dir /data/backups -hostname "$MAILBAA_HOSTNAME" -acme="$MAILBAA_ACME"
# Proxy mode (docker-compose.proxy.yml): plain HTTP on :8080, published on
# the host's 127.0.0.1:8080 only, behind the host's reverse proxy; the
# certificate comes from Cloudflare DNS-01 or is placed in /data/certs.
if [ "$MAILBAA_PROXY" = true ]; then
	set -- "$@" -proxy -listen :8080
	[ -n "$MAILBAA_TRUSTED_PROXY" ] && set -- "$@" -trusted-proxy "$MAILBAA_TRUSTED_PROXY"
else
	set -- "$@" -http :80 -https :443
fi
[ -n "$MAILBAA_ACME_EMAIL" ] && set -- "$@" -acme-email "$MAILBAA_ACME_EMAIL"
exec /usr/local/bin/mailbaa "$@"
