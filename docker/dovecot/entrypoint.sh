#!/bin/sh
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
	inotifywait -m -q -e close_write,moved_to --format '%f' /data/certs |
	while read -r f; do
		case "$f" in fullchain.pem | privkey.pem) ;; *) continue ;; esac
		# The panel writes privkey then fullchain; let both land.
		sleep 2
		echo "dovecot: certificate changed ($f), reloading"
		doveadm reload || true
	done
}
watch_certs &

exec dovecot -F
