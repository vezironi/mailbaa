#!/bin/sh
# Postfix entrypoint: sets myhostname, waits for the panel's certificate,
# runs Postfix in the foreground and reloads it when /data/certs changes.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
postconf -e "myhostname=${MAILBAA_HOSTNAME}"

# Docker's embedded resolver for outbound MX lookups (no chroot copy needed).
until [ -s /data/certs/fullchain.pem ] && [ -s /data/certs/privkey.pem ]; do
	echo "postfix: waiting for /data/certs/{fullchain,privkey}.pem"
	sleep 2
done

postfix set-permissions >/dev/null 2>&1 || true
postfix check

watch_certs() {
	inotifywait -m -q -e close_write,moved_to --format '%f' /data/certs |
	while read -r f; do
		case "$f" in fullchain.pem | privkey.pem) ;; *) continue ;; esac
		# The panel writes privkey then fullchain; let both land.
		sleep 2
		echo "postfix: certificate changed ($f), reloading"
		postfix reload || true
	done
}
watch_certs &

trap 'postfix stop; exit 0' TERM INT
postfix start-fg &
wait $!
