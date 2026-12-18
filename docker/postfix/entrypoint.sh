#!/bin/bash
# Postfix entrypoint: sets myhostname, waits for the panel's certificate,
# runs Postfix in the foreground and reloads it when /data/certs changes;
# also starts mailbaa-agent and copies the mail log to stdout.
set -eu

: "${MAILBAA_HOSTNAME:?MAILBAA_HOSTNAME is required}"
postconf -e "myhostname=${MAILBAA_HOSTNAME}"

# Internal port 10025 (master.cf) takes Sieve's outgoing mail (vacation
# replies) from Dovecot's fixed address only.
prefix="${MAILBAA_IP_PREFIX:-172.31.250}"
printf '%s' "$prefix" | grep -qxE '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' || {
	echo "postfix: MAILBAA_IP_PREFIX '$prefix' is not three octets" >&2
	exit 1
}
postconf -e "mailbaa_dovecot_net=${prefix}.10/32"

until [ -s /data/certs/fullchain.pem ] && [ -s /data/certs/privkey.pem ]; do
	echo "postfix: waiting for /data/certs/{fullchain,privkey}.pem"
	sleep 2
done

# TEST ONLY: MAILBAA_TEST_EXTRA_CA names a PEM CA certificate that is added
# to the trust store of outbound TLS (smtp_tls_CAfile), so the e2e test's
# relay sink can be verified like a real relay. Never set it in production.
if [ -n "${MAILBAA_TEST_EXTRA_CA:-}" ]; then
	echo "postfix: WARNING: MAILBAA_TEST_EXTRA_CA is set; trusting $MAILBAA_TEST_EXTRA_CA for outbound TLS (tests only)" >&2
	i=0
	until [ -s "$MAILBAA_TEST_EXTRA_CA" ]; do
		i=$((i + 1))
		[ "$i" -ge 30 ] && { echo "postfix: $MAILBAA_TEST_EXTRA_CA missing" >&2; exit 1; }
		sleep 1
	done
	cat /etc/ssl/certs/ca-certificates.crt "$MAILBAA_TEST_EXTRA_CA" >/etc/postfix/test-ca-bundle.pem
	postconf -e smtp_tls_CAfile=/etc/postfix/test-ca-bundle.pem
fi

# Smarthost relay set in the panel: the panel writes relay.json (0600, panel
# user) to the agent volume; this root step turns it into Postfix settings
# and a root-only password map (/etc/postfix/relay). Later changes arrive
# through the agent (POST /relay/apply).
if [ -e /data/agent/relay/relay.json ]; then
	/usr/local/bin/mailbaa-agent -role postfix -apply-relay -token-file /data/agent/token ||
		echo "postfix: relay settings from the panel could not be applied" >&2
fi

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

# mailbaa-agent: the panel's window into this container (internal/agent).
# Restarted if it exits; the token comes from the panel (/data/agent/token).
run_agent() {
	while true; do
		rc=0
		/usr/local/bin/mailbaa-agent -role postfix -listen :8700 -token-file /data/agent/token || rc=$?
		echo "postfix: mailbaa-agent exited (status $rc); restarting in 5s" >&2
		sleep 5
	done
}
run_agent &

# The daemon logs to a file (served and rotated by the agent); copy it to
# stdout too so `docker compose logs` keeps working. -F follows rotation.
mkdir -p /var/log/postfix
touch /var/log/postfix/postfix.log
tail -n 0 -F /var/log/postfix/postfix.log 2>/dev/null &

trap 'postfix stop; exit 0' TERM INT
postfix start-fg &
wait $!
