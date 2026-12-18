# syntax=docker/dockerfile:1
# Build context: docker/dovecot.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      dovecot-core dovecot-sqlite dovecot-lmtpd dovecot-imapd \
      dovecot-managesieved dovecot-sieve inotify-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/* /etc/dovecot/conf.d /etc/dovecot/private \
 && groupadd -g 5000 vmail \
 && useradd -u 5000 -g 5000 -M -d /var/vmail -s /usr/sbin/nologin vmail \
 && groupadd -g 5001 mailbaa \
 && usermod -aG mailbaa dovecot
COPY dovecot.conf sql_queries.conf /etc/dovecot/
COPY --chmod=0755 entrypoint.sh /entrypoint.sh
RUN chmod 0644 /etc/dovecot/dovecot.conf /etc/dovecot/sql_queries.conf
EXPOSE 143 993 4190
ENTRYPOINT ["/entrypoint.sh"]
