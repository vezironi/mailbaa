# syntax=docker/dockerfile:1
# Build context: docker/rspamd. Official image runs as _rspamd (11333);
# compose adds group 5001 so it can read the panel's DKIM keys.
FROM rspamd/rspamd:4.3
COPY local.d/ /etc/rspamd/local.d/
COPY override.d/ /etc/rspamd/override.d/
COPY rspamd.conf.override /etc/rspamd/rspamd.conf.override
# Controller passwords: hashes of random values thrown away right here, so
# only secure_ip (override.d/worker-controller.inc) can use the controller.
USER root
RUN set -eu; \
    for k in password enable_password; do \
      h="$(rspamadm pw -q -p "$(head -c 32 /dev/urandom | base64)")"; \
      case "$h" in '$2$'*) ;; *) echo "rspamadm pw: unexpected output" >&2; exit 1 ;; esac; \
      printf '%s = "%s";\n' "$k" "$h" >>/etc/rspamd/override.d/worker-controller.inc; \
    done
USER 11333:11333
