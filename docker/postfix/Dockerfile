# syntax=docker/dockerfile:1
# Build context: repository root (the agent stage needs the Go module).
# mailbaa-agent (static Go binary, internal/agent) runs next to Postfix.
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
      postfix postfix-sqlite postfix-lmdb inotify-tools ca-certificates \
      # SASL PLAIN/LOGIN for authenticating to a smarthost relay.
      libsasl2-modules \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 5001 mailbaa \
 # Postfix daemons drop supplementary groups (setgroups(1, &gid)), so the
 # SQLite readers (smtpd, cleanup, trivial-rewrite) only get GID 5001 if it
 # is the postfix user's primary group.
 && usermod -g mailbaa -aG postfix postfix \
 && install -d -m 0750 /var/log/postfix
COPY docker/postfix/main.cf docker/postfix/master.cf /etc/postfix/
COPY docker/postfix/sql/ /etc/postfix/sql/
COPY --chmod=0755 docker/postfix/entrypoint.sh /entrypoint.sh
COPY --from=agent /out/mailbaa-agent /usr/local/bin/mailbaa-agent
RUN chmod 0644 /etc/postfix/main.cf /etc/postfix/master.cf \
 && chmod 0755 /etc/postfix/sql \
 && chmod 0640 /etc/postfix/sql/*.cf && chown root:mailbaa /etc/postfix/sql/*.cf
EXPOSE 25 465 587
ENTRYPOINT ["/entrypoint.sh"]
