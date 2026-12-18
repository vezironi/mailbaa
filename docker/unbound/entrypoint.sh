#!/bin/sh
# Bootstraps/refreshes the DNSSEC root trust anchor, then runs unbound.
set -u
# unbound-anchor exits 1 when it (re)wrote the anchor; that is not an error.
su -s /bin/sh unbound -c 'unbound-anchor -a /var/lib/unbound/root.key' || true
exec unbound -d -c /etc/unbound/unbound.conf
