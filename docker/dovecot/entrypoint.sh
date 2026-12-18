#!/bin/bash
# Dovecot entrypoint: prepares /var/vmail, waits for the panel's certificate,
# runs Dovecot in the foreground and reloads it when /data/certs changes;
# also starts mailbaa-agent and copies the log to stdout.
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

# Auth policy secrets (R26): the panel writes them 0600 into /data/agent,
# which only root reads here; doveconf is parsed by the root master
# process, so the include is root-only too.
until [ -s /data/agent/policy_nonce ] && [ -s /data/agent/policy_token ]; do
	echo "dovecot: waiting for /data/agent/policy_{nonce,token}"
	sleep 2
done
nonce="$(tr -d '[:space:]' </data/agent/policy_nonce)"
ptok="$(tr -d '[:space:]' </data/agent/policy_token)"
for v in "$nonce" "$ptok"; do
	printf '%s' "$v" | grep -qxE '[0-9a-f]{64}' || {
		echo "dovecot: /data/agent/policy_nonce or policy_token is not a 64-digit hex token" >&2
		exit 1
	}
done
umask 077
printf 'auth_policy_hash_nonce = %s\nauth_policy_server_api_header = "Authorization: Bearer %s"\n' "$nonce" "$ptok" >/etc/dovecot/policy.conf.tmp
chown root:root /etc/dovecot/policy.conf.tmp
chmod 0600 /etc/dovecot/policy.conf.tmp
mv /etc/dovecot/policy.conf.tmp /etc/dovecot/policy.conf
umask 022
unset nonce ptok

# Global sieve scripts (spam into Junk, IMAPSieve learning): compiled here,
# as root, next to the root-owned sources, so the vmail processes never
# need to (and cannot) write the binaries. Needs policy.conf (doveconf).
for f in /etc/dovecot/sieve/*.sieve; do
	sievec "$f" || {
		echo "dovecot: cannot compile $f" >&2
		exit 1
	}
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

# mailbaa-agent: the panel's window into this container (internal/agent).
# Restarted if it exits; the token comes from the panel (/data/agent/token).
run_agent() {
	while true; do
		rc=0
		/usr/local/bin/mailbaa-agent -role dovecot -listen :8700 -token-file /data/agent/token || rc=$?
		echo "dovecot: mailbaa-agent exited (status $rc); restarting in 5s" >&2
		sleep 5
	done
}
run_agent &

# The daemon logs to a file (served and rotated by the agent); copy it to
# stdout too so `docker compose logs` keeps working. -F follows rotation.
mkdir -p /var/log/dovecot
touch /var/log/dovecot/dovecot.log
tail -n 0 -F /var/log/dovecot/dovecot.log 2>/dev/null &

exec dovecot -F
