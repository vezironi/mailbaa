#!/bin/bash
# Dovecot entrypoint: prepares /var/vmail, waits for the panel's certificate,
# runs Dovecot in the foreground and reloads it when /data/certs changes.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
# Used in LMTP replies, Received: headers and the IMAP greeting.
printf 'hostname = %s\n' "$MAILBAA_HOSTNAME" >/etc/dovecot/hostname.conf

mkdir -p /var/vmail
chown 5000:5000 /var/vmail
chmod 0770 /var/vmail

until [ -s /data/certs/fullchain.pem ] && [ -s /data/certs/privkey.pem ]; do
	echo "dovecot: waiting for /data/certs/{fullchain,privkey}.pem"
	sleep 2
done

watch_certs() {
	while true; do
		inotifywait -m -q -e close_write,moved_to --format '%f' /data/certs |
		while read -r f; do
			case "$f" in fullchain.pem | privkey.pem) ;; *) continue ;; esac
			# Debounce: the panel writes privkey then fullchain; drain events
			# until 2s pass without one, then reload once.
			while read -r -t 2 _; do :; done
			echo "dovecot: certificate changed, reloading"
			doveadm reload || echo "dovecot: reload failed" >&2
		done || true
		echo "dovecot: inotifywait on /data/certs exited; restarting in 5s" >&2
		sleep 5
	done
}
watch_certs &

exec dovecot -F
