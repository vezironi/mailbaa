# syntax=docker/dockerfile:1
# Build context: repository root (the agent stage needs the Go module).
# mailbaa-agent (static Go binary, internal/agent) runs next to Dovecot.
FROM golang:1.27-trixie AS agent
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/mailbaa-agent ./cmd/mailbaa-agent
COPY internal/agent ./internal/agent
COPY internal/addr ./internal/addr
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mailbaa-agent ./cmd/mailbaa-agent

FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      dovecot-core dovecot-sqlite dovecot-lmtpd dovecot-imapd \
      dovecot-managesieved dovecot-sieve inotify-tools ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* /etc/dovecot/conf.d /etc/dovecot/private \
 && groupadd -g 5000 vmail \
 && useradd -u 5000 -g 5000 -M -d /var/vmail -s /usr/sbin/nologin vmail \
 && groupadd -g 5001 mailbaa \
 && usermod -aG mailbaa dovecot \
 && install -d -m 0750 /var/log/dovecot \
 && install -d -m 0755 /etc/dovecot/sieve /usr/local/lib/dovecot/sieve-pipe
COPY docker/dovecot/dovecot.conf docker/dovecot/sql_queries.conf /etc/dovecot/
# Spam: global sieve scripts (Junk delivery, IMAPSieve learning), root-owned;
# entrypoint.sh compiles them. curl is the learning pipe's HTTP client.
COPY --chmod=0644 docker/dovecot/sieve/*.sieve /etc/dovecot/sieve/
COPY --chmod=0755 docker/dovecot/sieve/rspamd-learn /usr/local/lib/dovecot/sieve-pipe/rspamd-learn
COPY --chmod=0755 docker/dovecot/entrypoint.sh /entrypoint.sh
COPY --from=agent /out/mailbaa-agent /usr/local/bin/mailbaa-agent
RUN chmod 0644 /etc/dovecot/dovecot.conf /etc/dovecot/sql_queries.conf
EXPOSE 143 993 4190
ENTRYPOINT ["/entrypoint.sh"]
