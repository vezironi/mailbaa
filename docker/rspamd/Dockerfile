# syntax=docker/dockerfile:1
# Build context: docker/rspamd. Official image runs as _rspamd (11333);
# compose adds group 5001 so it can read the panel's DKIM keys.
FROM rspamd/rspamd:4.3
COPY local.d/ /etc/rspamd/local.d/
COPY override.d/ /etc/rspamd/override.d/
