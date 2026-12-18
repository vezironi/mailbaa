# syntax=docker/dockerfile:1
# Build context: docker/postfix.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      postfix postfix-sqlite postfix-lmdb inotify-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 5001 mailbaa \
 # Postfix daemons drop supplementary groups (setgroups(1, &gid)), so the
 # SQLite readers (smtpd, cleanup, trivial-rewrite) only get GID 5001 if it
 # is the postfix user's primary group.
 && usermod -g mailbaa -aG postfix postfix
COPY main.cf master.cf /etc/postfix/
COPY sql/ /etc/postfix/sql/
COPY --chmod=0755 entrypoint.sh /entrypoint.sh
RUN chmod 0644 /etc/postfix/main.cf /etc/postfix/master.cf \
 && chmod 0640 /etc/postfix/sql/*.cf && chown root:mailbaa /etc/postfix/sql/*.cf
EXPOSE 25 465 587
ENTRYPOINT ["/entrypoint.sh"]
