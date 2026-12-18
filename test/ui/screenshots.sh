#!/usr/bin/env bash
# Screenshots of the admin panel at 1440x900 and 390x844 (some pages also
# at 1024x768 and 900x1000).
#
#   bash test/ui/screenshots.sh [output-dir]
#
# Builds linux binaries of the panel, of test/ui/shots and of the e2e
# fake Cloudflare API (test/e2e/cfmock), then runs them with Chromium in
# one throwaway container: fresh temporary databases (migrate + admin
# create), the panel in proxy mode on 127.0.0.1:8080 (plain HTTP, no
# ACME) with a backup directory, cfmock on 127.0.0.1:8090 (the DNS wizard
# pages), a fake mailbaa-agent from shots on 127.0.0.1:8700 (the postfix
# and dovecot hostnames point there), seed data entered through the
# panel's own forms, PNGs written to the output directory.
# Needs Go and Docker.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-${TMPDIR:-/tmp}/mailbaa-ui}"
IMAGE="mailbaa/ui-shots:dev"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== build"
(cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WORK/mailbaa" ./cmd/mailbaa)
(cd "$ROOT/test/ui/shots" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WORK/shots" .)
(cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WORK/cfmock" ./test/e2e/cfmock)
docker build -q -t "$IMAGE" "$ROOT/test/ui" >/dev/null

cat >"$WORK/run.sh" <<'RUN'
#!/bin/sh
set -eu
B=/opt/ui D=/tmp/mb
mkdir -p $D/agent
$B/mailbaa migrate -db $D/mail.db -panel-db $D/panel.db >/dev/null
echo password123 | $B/mailbaa admin create -db $D/mail.db -panel-db $D/panel.db -username admin -password-stdin -role super >/dev/null
$B/cfmock -listen 127.0.0.1:8090 >$D/cfmock.log 2>&1 &
MAILBAA_CF_API_BASE=http://127.0.0.1:8090/client/v4 MAILBAA_PUBLIC_IP=203.0.113.10 $B/mailbaa serve -proxy -acme=false -hostname mail.ornek.com.tr \
	-db $D/mail.db -panel-db $D/panel.db -secret-key $D/secret.key -agent-token $D/agent/token \
	-dkim-dir $D/dkim -certs-dir $D/certs -backup-dir $D/backups -internal "" -policy "" \
	-listen 127.0.0.1:8080 -trusted-proxy 127.0.0.2/32 >$D/serve.log 2>&1 &
i=0
until wget -q -O /dev/null http://127.0.0.1:8080/login; do
	i=$((i + 1))
	if [ $i -gt 50 ]; then cat $D/serve.log; exit 1; fi
	sleep 0.2
done
$B/shots -agent 127.0.0.1:8700 -base http://localhost:8080 -out /out -chrome "$(command -v chromium || command -v chromium-browser)" || { cat $D/serve.log; exit 1; }
RUN
chmod +x "$WORK/run.sh" "$WORK/mailbaa" "$WORK/shots" "$WORK/cfmock"

# Git Bash on Windows: hand Docker native paths and keep it from mangling
# the in-container ones.
win() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
echo "== screenshots"
MSYS_NO_PATHCONV=1 docker run --rm --shm-size=512m \
	--add-host postfix:127.0.0.1 --add-host dovecot:127.0.0.1 \
	-v "$(win "$WORK"):/opt/ui:ro" -v "$(win "$OUT"):/out" \
	"$IMAGE" /opt/ui/run.sh
echo "== saved in $OUT"
