#!/bin/bash
# Postfix entrypoint: sets myhostname, waits for the panel's certificate,
# runs Postfix in the foreground and reloads it when /data/certs changes.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
postconf -e "myhostname=${MAILBAA_HOSTNAME}"

until [ -s /data/certs/fullchain.pem ] && [ -s /data/certs/privkey.pem ]; do
	echo "postfix: waiting for /data/certs/{fullchain,privkey}.pem"
	sleep 2
done

# No "postfix set-permissions": it aborts on the man pages debian-slim omits.
# The queue volume is populated from the image with correct ownership and
# "postfix check" below reports any drift.
postfix check

watch_certs() {
	while true; do
		inotifywait -m -q -e close_write,moved_to --format '%f' /data/certs |
		while read -r f; do
			case "$f" in fullchain.pem | privkey.pem) ;; *) continue ;; esac
			# Debounce: the panel writes privkey then fullchain; drain events
			# until 2s pass without one, then reload once.
			while read -r -t 2 _; do :; done
			echo "postfix: certificate changed, reloading"
			postfix reload || echo "postfix: reload failed" >&2
		done || true
		echo "postfix: inotifywait on /data/certs exited; restarting in 5s" >&2
		sleep 5
	done
}
watch_certs &

trap 'postfix stop; exit 0' TERM INT
postfix start-fg &
wait $!
