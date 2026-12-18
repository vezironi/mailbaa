#!/usr/bin/env bash
# End-to-end test of the mailbaa stack (Plans 1-3).
#
#   bash test/e2e/e2e.sh        (from the repo root)
#
# Brings the stack up under its own compose project with fresh volumes and no
# published host ports, drives it from a "tester" container (swaks, curl,
# openssl, jq) on the compose network, and always tears it down with `down -v`.
# Test helpers in the overlay (test/e2e/docker-compose.test.yml): tester,
# cfmock (fake Cloudflare API), smtpsink (smarthost with a throwaway CA).
# Each step prints PASS/FAIL; the first failure exits non-zero with logs.
#
# Steps run in order on one stack; "needs" names state an earlier step left.
# A step that turns a feature on for its own checks turns it off again unless
# the table says it stays on.
#
#   0    preflight: docker compose >= 2.24
#   1    stack up (fresh volumes), super admin, ornek.test (ali, veli),
#        diger.test (ayse)
#   1b   panel DB private to the panel container
#   1c   mailbaa-agent token and internal network, static service IPs
#   2    authenticated submission 587 ali -> veli    (SUBJ2: needed by 3, 20)
#   3    IMAPS delivery, DKIM d=ornek.test           (needs 2)
#   4    no open relay on 25
#   5    587 without AUTH refused
#   6a-c sender spoofing, DKIM per tenant
#   7    GTUBE rejected on 25
#   8    mixed-case recipient
#   9    new mailbox yeni@ornek.test without reload  (yeni: needed by 17)
#   10   idle RAM, core stack only (baseline) < 700 MB
#   11   Cloudflare token (cfmock)                   (CF_TOKEN_ID: 12, 13)
#   12   DNS wizard preview + apply with SPF merge
#   13   second preview: nothing to change
#   14   autoconfig by Host header (creates inactive pasif.test)
#   15   no panel secrets outside the panel container
#   16   agent: queue, quota, logs                   (needs mail from 2-8)
#   17   mailbox delete -> .trash; /queue, /resources (needs 9)
#   18   API key, bearer-only JSON API               (API_KEY: needed by 22)
#   18b  smarthost relay via smtpsink (on, then off)
#   18c  hourly send limit / policy service, panel restart (limit back to 0)
#   18d  spam action per domain, learning on IMAP move (diger back to reject)
#   18e  /me self-service, ManageSieve master user, vacation (on, then off)
#   19   brute-force guard: blocks the tester, then unblocks it (runs after
#        the mail steps for that reason)
#   20   backups: scheduled backup (stays on); host backup during deliveries
#        -> down -v -> restore                       (needs SUBJ2; new session)
#   21   proxy mode: own compose project, test/e2e/e2e-proxy.sh
#   22   everything on (relay, send limit, Junk spam map, 2FA admin, API key,
#        vacation, scheduled backup, agents, guard): idle RAM < 700 MB
#        (needs the restored stack of 20 and API_KEY of 18)
set -Eeuo pipefail

cd "$(dirname "$0")/../.."
# Git Bash would rewrite /data/... arguments into Windows paths.
export MSYS_NO_PATHCONV=1

PROJECT=mailbaa-e2e
# Keep the internal network off the default 172.31.250.0/24 so the test can
# run next to a real stack on the same Docker host.
export MAILBAA_SUBNET=172.31.249.0/24 MAILBAA_IP_PREFIX=172.31.249
DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f test/e2e/docker-compose.test.yml)
RUN_ID="$(date +%s)-$$"

ADMIN_PW='Admin-e2e-Pass1'
ALI_PW='Ali-e2e-Pass1'
VELI_PW='Veli-e2e-Pass1'
AYSE_PW='Ayse-e2e-Pass1'
YENI_PW='Yeni-e2e-Pass1'
RELAY_PW='Relay-e2e-Pass1' # SINK_PASS in the overlay
GTUBE='XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
# The stack containers counted for RAM; everything else in the project is a
# test helper (tester, cfmock, smtpsink).
STACK_SERVICES="panel postfix dovecot rspamd redis unbound"
TOTP_SECRET="" # set by step 22 once the admin has 2FA

STEP="setup"
LOG_SERVICES="panel postfix dovecot rspamd cfmock smtpsink"

cleanup() {
	local rc=$?
	trap - ERR
	echo "--- teardown (down -v)"
	"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	exit "$rc"
}
trap cleanup EXIT

fail() {
	trap - ERR
	echo "FAIL: $STEP: $1" >&2
	if [ -n "${2:-}" ]; then
		echo "---- output ----" >&2
		printf '%s\n' "$2" >&2
	fi
	echo "---- docker compose logs --tail 40 ----" >&2
	# shellcheck disable=SC2086
	"${DC[@]}" logs --no-color --tail 40 $LOG_SERVICES >&2 || true
	exit 1
}
trap 'fail "unexpected command failure at line $LINENO"' ERR

# step prints the elapsed time of the whole run at each step's start.
step() { STEP="$1"; printf '=== %s [%dm%02ds]\n' "$STEP" $((SECONDS / 60)) $((SECONDS % 60)); }
pass() { echo "PASS: $STEP${1:+ ($1)}"; }

# t runs a command in the tester container.
t() { "${DC[@]}" exec -T tester "$@"; }

# sw runs swaks in the tester; sets SW_OUT and SW_RC, never fails.
sw() {
	SW_RC=0
	SW_OUT="$(t swaks --timeout 30 "$@" 2>&1)" || SW_RC=$?
	SW_OUT="$(redact_auth <<<"${SW_OUT//$'\r'/}")"
}

# redact_auth hides SASL exchanges (base64 credentials) in swaks transcripts:
# client lines from "AUTH <mech>" up to the final non-334 reply are masked.
redact_auth() {
	awk '
		!a && /^ *[-~]> AUTH / { print $1 " AUTH " $3 (NF > 3 ? " [redacted]" : ""); a = 1; next }
		a && /^ *[-~]> / { print $1 " [redacted]"; next }
		a && /^<[-~*]* +[0-9][0-9][0-9]/ && $2 != "334" { a = 0 }
		{ print }'
}

# reply_after REGEX: the first server reply line after the last client line
# matching REGEX (e.g. "RCPT TO:" or the end-of-data dot).
reply_after() {
	awk -v re="$1" '
		/^ *[-~]> / { if ($0 ~ "^ *[-~]> " re) { want = 1; got = "" } else if (want && got != "") want = 0; next }
		want && /^<[-~*]* +[0-9][0-9][0-9]/ && got == "" { got = $0 }
		END { sub(/^<[-~*]* +/, "", got); print got }' <<<"$SW_OUT"
}

# --- Panel HTTP helpers (cookie jars live inside the tester container; the
# admin session is /tmp/cj).
csrf_from() { sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n1; }
# jar_get JAR PATH: GET https://panel/PATH with that jar.
jar_get() { t curl -sk --max-time 30 -c "$1" -b "$1" "https://panel$2"; }
panel_get() { jar_get /tmp/cj "$1"; }
# jar_post JAR PATH field=value... ; prints "<status> <redirect_url>"
jar_post() {
	local jar="$1" path="$2"
	shift 2
	local args=() kv
	for kv in "$@"; do args+=(--data-urlencode "$kv"); done
	t curl -sk --max-time 30 -o /dev/null -w '%{http_code} %{redirect_url}' \
		-c "$jar" -b "$jar" "${args[@]}" "https://panel$path"
}
panel_post() { jar_post /tmp/cj "$@"; }
# panel_page PATH field=value... ; POSTs and sets PAGE (body) and PAGE_STATUS.
# Generous timeout: a DNS apply also runs the domain's DNS health check.
panel_page() {
	local path="$1" out
	shift
	local args=() kv
	for kv in "$@"; do args+=(--data-urlencode "$kv"); done
	out="$(t curl -sk --max-time 90 -w '\n%{http_code}' \
		-c /tmp/cj -b /tmp/cj "${args[@]}" "https://panel$path")" || fail "POST $path: curl failed"
	PAGE_STATUS="${out##*$'\n'}"
	PAGE="${out%$'\n'*}"
}
# expect_303 WHAT RESULT [URL-GLOB]: RESULT of a POST is a 303 (to URL-GLOB).
expect_303() {
	# shellcheck disable=SC2254
	case "$2" in
	"303 "${3:-*}) ;;
	*) fail "$1" "$2" ;;
	esac
}
# login_status JAR USER PASS -> HTTP status of POST /login (fresh form CSRF).
login_status() {
	local tok
	tok="$(jar_get "$1" /login | csrf_from)"
	[ -n "$tok" ] || fail "no csrf on GET /login ($1)"
	jar_post "$1" /login "csrf=$tok" "username=$2" "password=$3" | cut -d' ' -f1
}
# admin_login: a fresh admin session in /tmp/cj (password, then the TOTP
# code once step 22 turned 2FA on); sets SESSION_CSRF.
admin_login() {
	local st tok code res
	t rm -f /tmp/cj
	st="$(login_status /tmp/cj admin "$ADMIN_PW")"
	[ "$st" = 303 ] || fail "admin login: POST /login answered $st"
	if [ -n "$TOTP_SECRET" ]; then
		tok="$(jar_get /tmp/cj /login/2fa | csrf_from)"
		[ -n "$tok" ] || fail "no csrf on GET /login/2fa"
		code="$(totp_code "$TOTP_SECRET" 1)"
		res="$(jar_post /tmp/cj /login/2fa "csrf=$tok" "code=${code#* }")"
		[ "$res" = "303 https://panel/" ] || fail "POST /login/2fa" "$res"
	fi
	SESSION_CSRF="$(panel_get /domains/new | csrf_from)"
	[ -n "$SESSION_CSRF" ] || fail "no session csrf on GET /domains/new after login"
}
# me_login JAR ADDRESS PASSWORD -> "<status> <redirect>"; the jar holds mb_me.
me_login() {
	local c
	c="$(jar_get "$1" /me/login | csrf_from)"
	[ -n "$c" ] || fail "no csrf on GET /me/login"
	jar_post "$1" /me/login "csrf=$c" "address=$2" "password=$3"
}
# me_vacation JAR CSRF field=value...: POST /me/vacation, expects the saved page.
me_vacation() {
	local jar="$1" csrf="$2" res
	shift 2
	res="$(jar_post "$jar" /me/vacation "csrf=$csrf" "$@")"
	[ "$res" = "303 https://panel/me?saved=vacation" ] || fail "POST /me/vacation" "$res $("${DC[@]}" logs --no-color --tail 20 panel)"
}
# totp_code BASE32-SECRET OFFSET -> "<step> <code>": the RFC 6238 code for the
# tester's current 30s step + OFFSET (base32, HMAC-SHA1 with openssl).
totp_code() {
	# shellcheck disable=SC2016
	t bash -c '
		s=$1; while [ $(( ${#s} % 8 )) -ne 0 ]; do s="$s="; done
		key=$(printf %s "$s" | base32 -d | od -An -v -tx1 | tr -d " \n")
		step=$(( $(date +%s) / 30 + $2 ))
		ctr=$(printf %016x "$step")
		mac=$(printf "$(sed "s/../\\\\x&/g" <<<"$ctr")" | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$key" -r | cut -d" " -f1)
		off=$(( 0x${mac:39:1} * 2 ))
		printf "%s %06d\n" "$step" $(( (0x${mac:off:8} & 0x7fffffff) % 1000000 ))' _ "$1" "$2"
}
# relay_set on|off: the smarthost relay to smtpsink (settings page).
relay_set() {
	local res
	if [ "$1" = on ]; then
		res="$(panel_post /settings/relay "csrf=$SESSION_CSRF" enabled=0 enabled=1 host=smtpsink port=587 \
			username=relayuser "password=$RELAY_PW" spf_include=relay.test)"
	else
		res="$(panel_post /settings/relay "csrf=$SESSION_CSRF" enabled=0 host=smtpsink port=587 \
			username=relayuser password= spf_include=relay.test)"
	fi
	[ "$res" = "303 https://panel/settings/relay?saved=1" ] || fail "relay $1: POST /settings/relay" "$res"
}
# set_domain ID field=value...: POST the domain form (303 expected).
set_domain() {
	local id="$1"
	shift
	expect_303 "POST /domains/$id $*" "$(panel_post "/domains/$id" "csrf=$SESSION_CSRF" "$@")"
}
# tr_rows KIND: the <tr> blocks of a DNS preview page ($PAGE) of that kind.
tr_rows() { awk -v k="<tr class=\"kind-$1\">" 'index($0, k) { f = 1 } f { print } f && /<\/tr>/ { f = 0 }' <<<"$PAGE"; }
count_rows() { grep -c "<tr class=\"kind-$1\">" <<<"$PAGE" || true; }
cf_dump() { t curl -s --max-time 10 http://cfmock:8080/_dump; }

SESSION_CSRF=""
create_domain() { # name -> echoes id
	local res
	res="$(panel_post /domains "csrf=$SESSION_CSRF" "name=$1")"
	case "$res" in
	"303 "*/domains/[0-9]*) sed 's#.*/domains/\([0-9][0-9]*\).*#\1#' <<<"$res" ;;
	*) fail "create domain $1" "$res" ;;
	esac
}
create_mailbox() { # domain_id local_part password
	expect_303 "create mailbox $2 in domain $1" "$(panel_post "/domains/$1/mailboxes" "csrf=$SESSION_CSRF" \
		"local_part=$2" "password=$3" "display_name=$2" "quota=1024")"
}

# --- Mail helpers.
# submit_ali SUBJECT [TO]: ali@ornek.test submits on 587 (to veli by default).
submit_ali() {
	sw --server postfix:587 --tls --auth-user ali@ornek.test --auth-password "$ALI_PW" \
		--from ali@ornek.test --to "${2:-veli@ornek.test}" --header "Subject: $1" --body "e2e"
}
# IMAP helpers (IMAPS 993, self-signed cert).
imap_uids_in() { # user pass mailbox subject -> UIDs (space separated, maybe empty)
	t curl -sk --max-time 20 -u "$1:$2" "imaps://dovecot/$3" \
		-X "UID SEARCH SUBJECT \"$4\"" | tr -d '\r' | sed -n 's/^\* SEARCH *//p'
}
imap_uids() { imap_uids_in "$1" "$2" INBOX "$3"; }
imap_fetch_in() { # user pass mailbox uid -> full message
	t curl -sk --max-time 20 -u "$1:$2" "imaps://dovecot/$3;UID=$4" | tr -d '\r'
}
imap_fetch() { imap_fetch_in "$1" "$2" INBOX "$3"; }
imap_move() { # user pass from uid to
	t curl -sk --max-time 20 -u "$1:$2" "imaps://dovecot/$3" -X "UID MOVE $4 $5" >/dev/null ||
		fail "IMAP MOVE $3 -> $5 for $1"
}
imap_rc() { # user pass -> curl exit code (0 ok, 67 login denied)
	local rc=0
	t curl -sk --max-time 30 -o /dev/null -u "$1:$2" "imaps://dovecot/" || rc=$?
	echo "$rc"
}
# wait_mail_in user pass mailbox subject seconds -> sets MAIL_UID or fails
wait_mail_in() {
	local deadline=$((SECONDS + $5)) uids
	while :; do
		uids="$(imap_uids_in "$1" "$2" "$3" "$4" || true)"
		if [ -n "${uids// /}" ]; then
			MAIL_UID="${uids%% *}"
			return 0
		fi
		[ "$SECONDS" -ge "$deadline" ] && fail "no message '$4' in $1 $3 after $5s"
		sleep 1
	done
}
wait_mail() { wait_mail_in "$1" "$2" INBOX "$3" "$4"; }
# sink_wait SECONDS WHAT JQ-ARGS...: waits until the relay sink's message list
# matches the jq filter (the last argument; --arg pairs before it).
sink_wait() {
	local deadline=$((SECONDS + $1)) what="$2"
	shift 2
	until t curl -s --max-time 5 http://smtpsink:8025/messages | t jq -e "$@" >/dev/null; do
		[ "$SECONDS" -ge "$deadline" ] && fail "sink: $what" "$(t curl -s http://smtpsink:8025/messages; "${DC[@]}" logs --no-color --tail 30 postfix dovecot)"
		sleep 1
	done
}
# jq filters for sink_wait: ali's mail relayed with AUTH over TLS (--arg s
# SUBJECT); a vacation reply, null sender (--arg to ADDRESS).
# shellcheck disable=SC2016
RELAYED_JQ='any(.[]; .auth_user == "relayuser" and .tls and .from == "ali@ornek.test" and (.rcpt | index("dis@uzak.test")) and (.data | contains($s)))'
# shellcheck disable=SC2016
VAC_JQ='any(.[]; .from == "" and (.rcpt | index($to)))'
rspamd_log_wait() { # fixed-string seconds -> waits for it in the rspamd log
	local deadline=$((SECONDS + $2))
	until grep -qF "$1" <<<"$("${DC[@]}" logs --no-color rspamd 2>&1)"; do
		[ "$SECONDS" -ge "$deadline" ] && fail "rspamd log has no '$1' after $2s" "$("${DC[@]}" logs --no-color --tail 30 dovecot 2>&1)"
		sleep 1
	done
}
spam_to() { # to subject [extra swaks args] (port 25, forced score 20)
	local to="$1" subj="$2"
	shift 2
	sw --server postfix:25 --from x@disari.test --to "$to" --header "Subject: $subj" \
		--add-header "X-Mailbaa-E2E: spam" --body "spam action test" "$@"
}
# headers_unfolded: message on stdin -> header lines with continuations joined
headers_unfolded() {
	awk 'BEGIN{h=1} h && /^$/ {h=0} h {
		if (/^[ \t]/) { sub(/^[ \t]+/, " "); cur = cur $0 }
		else { if (cur != "") print cur; cur = $0 }
	} END { if (cur != "") print cur }'
}
dkim_d_re() { printf '^DKIM-Signature:.*[;[:space:]]d=%s([;[:space:]]|$)' "${1//./\\.}"; }

# --- Container helpers.
svc_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$("${DC[@]}" ps -q "$1")"; }
agent_ping_ok() { # role -> fails unless the agent answers 200 with the token
	local out
	out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role "$1" 2>&1)" || fail "agent-ping $1" "$out"
	[ "$out" = 200 ] || fail "$1 agent with token: $out, want 200"
}
wait_port() { # host port seconds
	local deadline=$((SECONDS + $3))
	until t bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; do
		[ "$SECONDS" -ge "$deadline" ] && fail "$1:$2 not reachable after $3s"
		sleep 1
	done
}
# mem_measure: docker stats of every running container in the project that is
# not a test helper; they must be exactly STACK_SERVICES. Sets MEM_STATS
# (one "service usage" line each) and MEM_TOTAL (MB, 10^6 bytes).
mem_measure() {
	local ps ids svcs
	ps="$(docker ps --filter "label=com.docker.compose.project=$PROJECT" \
		--format '{{.ID}} {{.Label "com.docker.compose.service"}}' | awk '$2 !~ /^(tester|cfmock|smtpsink)$/')"
	svcs="$(awk '{ print $2 }' <<<"$ps" | sort | tr '\n' ' ')"
	[ "$svcs" = "$(tr ' ' '\n' <<<"$STACK_SERVICES" | grep . | sort | tr '\n' ' ')" ] ||
		fail "project containers to measure are '$svcs', want '$STACK_SERVICES'" "$("${DC[@]}" ps 2>&1 || true)"
	ids="$(awk '{ print $1 }' <<<"$ps")"
	# shellcheck disable=SC2086
	MEM_STATS="$(docker stats --no-stream --format '{{.ID}} {{.MemUsage}}' $ids | awk '
		NR == FNR { svc[$1] = $2; next }
		{ print svc[$1], $2 }' <(printf '%s\n' "$ps") - | sort)"
	MEM_TOTAL="$(awk '{
		v = $2; num = v; sub(/[A-Za-z]+$/, "", num); unit = v; sub(/^[0-9.]+/, "", unit)
		m = 1
		if (unit == "KiB") m = 1024; else if (unit == "MiB") m = 1048576; else if (unit == "GiB") m = 1073741824
		else if (unit == "kB") m = 1e3; else if (unit == "MB") m = 1e6; else if (unit == "GB") m = 1e9
		tot += num * m
	} END { printf "%.1f", tot / 1e6 }' <<<"$MEM_STATS")"
	[ "$(wc -l <<<"$MEM_STATS")" -eq "$(wc -w <<<"$STACK_SERVICES")" ] || fail "docker stats rows" "$MEM_STATS"
	printf '%s\n' "$MEM_STATS"
	echo "total ${MEM_TOTAL} MB"
}
# mem_assert_idle LABEL: idles 60s, measures, asserts the total < 700 MB.
mem_assert_idle() {
	echo "idling 60s..."
	sleep 60
	mem_measure
	awk -v t="$MEM_TOTAL" 'BEGIN { exit !(t > 0 && t < 700) }' ||
		fail "$1: idle memory ${MEM_TOTAL} MB is not < 700 MB" "$MEM_STATS"
}

# ---------------------------------------------------------------------------
step "0. preflight"
# The overlay uses the !reset YAML tag (Compose 2.24+).
cv="$(docker compose version --short 2>/dev/null || true)"
cv="${cv#v}"
IFS=. read -r cv_major cv_minor _ <<<"$cv"
[[ "$cv_major" =~ ^[0-9]+$ && "${cv_minor:-}" =~ ^[0-9]+$ ]] ||
	fail "cannot parse docker compose version '$cv'"
if [ "$cv_major" -lt 2 ] || { [ "$cv_major" -eq 2 ] && [ "$cv_minor" -lt 24 ]; }; then
	fail "docker compose $cv is too old; 2.24 or later is required"
fi
pass "docker compose $cv"

# ---------------------------------------------------------------------------
step "1. stack up, admin, domains and mailboxes"
"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
# Builds need registry access (base images, dockerfile frontend); retry so a
# transient DNS/network blip on the host does not count as a stack failure.
for attempt in 1 2 3; do
	build_out="$("${DC[@]}" build 2>&1)" && break
	[ "$attempt" -eq 3 ] && fail "docker compose build failed" "$(tail -n 30 <<<"$build_out")"
	echo "build attempt $attempt failed, retrying in 10s"
	sleep 10
done
up_out="$("${DC[@]}" up -d --wait 2>&1)" || fail "docker compose up failed" "$(tail -n 30 <<<"$up_out")"
wait_port panel 443 60
wait_port postfix 25 60
wait_port postfix 587 60
wait_port dovecot 993 60
wait_port dovecot 24 60

out="$(printf '%s\n' "$ADMIN_PW" | "${DC[@]}" exec -T panel mailbaa admin create \
	-db /data/db/mailbaa.db -username admin -password-stdin -role super 2>&1)" ||
	fail "mailbaa admin create" "$out"

admin_login

ORNEK_ID="$(create_domain ornek.test)"
create_mailbox "$ORNEK_ID" ali "$ALI_PW"
create_mailbox "$ORNEK_ID" veli "$VELI_PW"
DIGER_ID="$(create_domain diger.test)"
create_mailbox "$DIGER_ID" ayse "$AYSE_PW"
pass "ornek.test=$ORNEK_ID (ali, veli), diger.test=$DIGER_ID (ayse)"

# ---------------------------------------------------------------------------
step "1b. panel DB is private to the panel container"
for svc in postfix dovecot rspamd; do
	if out="$("${DC[@]}" exec -T "$svc" ls /data/panel 2>&1)"; then
		fail "$svc can list /data/panel" "$out"
	fi
	grep -q "No such file or directory" <<<"$out" || fail "$svc: unexpected ls output" "$out"
done
perm="$("${DC[@]}" exec -T panel stat -c '%a %u:%g' /data/panel 2>&1)" || fail "stat /data/panel" "$perm"
[ "$perm" = "700 5002:5002" ] || fail "/data/panel is $perm, want 700 5002:5002"
out="$("${DC[@]}" exec -T panel ls /data/panel 2>&1)" || fail "ls /data/panel in panel" "$out"
grep -qx "panel.db" <<<"$out" || fail "panel.db missing in /data/panel" "$out"
# The shared DB's schema text (sqlite_master) must name the mail tables but
# none of the panel tables. No sqlite3 CLI in the images: scan the raw bytes
# of the DB and its WAL from the Dovecot side.
schema="$("${DC[@]}" exec -T dovecot sh -c \
	'cat /data/db/mailbaa.db /data/db/mailbaa.db-wal 2>/dev/null | grep -ao "CREATE TABLE [a-z_]*" | sort -u' 2>&1)" ||
	fail "reading shared DB schema" "$schema"
grep -qx "CREATE TABLE domains" <<<"$schema" || fail "shared DB schema not found" "$schema"
if grep -qE '^CREATE TABLE (admins|admin_domains|sessions|settings|dkim_keys|cf_tokens|dns_checks)$' <<<"$schema"; then
	fail "shared mail DB still holds panel tables" "$schema"
fi
pass "postfix/dovecot/rspamd: no /data/panel; panel: $perm"

# ---------------------------------------------------------------------------
step "1c. mailbaa-agent: token required, internal network only"
perm="$("${DC[@]}" exec -T panel stat -c '%a %u:%g' /data/agent /data/agent/token 2>&1)" || fail "stat /data/agent" "$perm"
[ "$perm" = $'2700 5002:5002\n600 5002:5002' ] || fail "/data/agent and token: want 2700/600 5002:5002" "$perm"
# The daemon users (postfix, dovecot; both in GID 5001) must not read it.
for pair in postfix:postfix dovecot:dovecot dovecot:dovenull; do
	svc="${pair%%:*}" user="${pair##*:}"
	if out="$("${DC[@]}" exec -T "$svc" su -s /bin/sh "$user" -c 'cat /data/agent/token' 2>&1)"; then
		fail "user $user in $svc can read the agent token"
	fi
	grep -q "Permission denied" <<<"$out" || fail "$svc/$user: unexpected output reading the token" "$out"
done
for role in postfix dovecot; do
	agent_ping_ok "$role"
	out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role "$role" -no-token 2>&1)" || fail "agent-ping $role -no-token" "$out"
	[ "$out" = 401 ] || fail "$role agent without token: $out, want 401"
	"${DC[@]}" exec -T "$role" sh -c 'touch /data/agent/x' >/dev/null 2>&1 && fail "$role can write /data/agent"
done
"${DC[@]}" exec -T rspamd sh -c 'test ! -e /data/agent' || fail "rspamd sees /data/agent"
if grep -q 8700 <<<"$(docker compose -f docker-compose.yml config 2>/dev/null)"; then
	fail "port 8700 appears in the base compose config (must never be published)"
fi
for pair in panel:20 dovecot:10 postfix:30 rspamd:40; do
	svc="${pair%%:*}"
	ip="$(svc_ip "$svc")"
	[ "$ip" = "172.31.249.${pair##*:}" ] || fail "$svc has IP $ip, want 172.31.249.${pair##*:}"
done
pass "token 600 5002:5002, unreadable by postfix/dovecot/dovenull; agents: 200 with token, 401 without; static IPs"

# ---------------------------------------------------------------------------
step "2. authenticated submission on 587 (ali -> veli)"
SUBJ2="e2e-step2-$RUN_ID"
submit_ali "$SUBJ2"
[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 .*queued' <<<"$SW_OUT" ||
	fail "expected 250 queued" "$SW_OUT"
pass "250 queued"

# ---------------------------------------------------------------------------
step "3. IMAPS delivery to veli with DKIM-Signature d=ornek.test"
wait_mail veli@ornek.test "$VELI_PW" "$SUBJ2" 30
msg="$(imap_fetch veli@ornek.test "$VELI_PW" "$MAIL_UID")"
hdrs="$(headers_unfolded <<<"$msg")"
grep -q '^DKIM-Signature:' <<<"$hdrs" || fail "no DKIM-Signature header" "$hdrs"
grep -qE "$(dkim_d_re ornek.test)" <<<"$hdrs" || fail "DKIM-Signature without d=ornek.test" "$hdrs"
pass "uid $MAIL_UID signed d=ornek.test"

# ---------------------------------------------------------------------------
step "4. no open relay on 25"
sw --server postfix:25 --from x@disari.test --to y@baskadisari.test --header "Subject: relay-$RUN_ID"
[ "$SW_RC" -ne 0 ] && grep -qE '^<(\*\*|~\*) +(554|454) .*Relay access denied' <<<"$SW_OUT" ||
	fail "expected 554/454 Relay access denied" "$SW_OUT"
pass "$(grep -oE '(554|454) [0-9.]+ [^ ]+ Relay access denied' <<<"$SW_OUT" | head -n1)"

# ---------------------------------------------------------------------------
step "5. submission on 587 without AUTH is refused"
# The sender is not in smtpd_sender_login_maps, so reject_sender_login_mismatch
# cannot be what rejects it: only the AUTH requirement can.
sw --server postfix:587 --tls --from x@disari.test --to veli@ornek.test --header "Subject: noauth-$RUN_ID"
r5="$(reply_after "RCPT TO:")"
[ "$SW_RC" -ne 0 ] && ! grep -qE '^<[-~] +250 .*queued' <<<"$SW_OUT" &&
	grep -qE '^(554 5\.7\.1 .*Client host rejected: Access denied|530 )' <<<"$r5" ||
	fail "expected RCPT reply 554 Client host rejected: Access denied (or 530)" "$SW_OUT"
pass "RCPT -> $r5"

# ---------------------------------------------------------------------------
step "6a. fake envelope sender (ali as veli@ornek.test) rejected"
sw --server postfix:587 --tls --auth-user ali@ornek.test --auth-password "$ALI_PW" \
	--from veli@ornek.test --to veli@ornek.test \
	--header "From: veli@ornek.test" --header "Subject: spoof-$RUN_ID"
[ "$SW_RC" -ne 0 ] && grep -qE '^<(\*\*|~\*) +553 .*not owned by user' <<<"$SW_OUT" ||
	fail "expected 553 sender login mismatch" "$SW_OUT"
pass "$(grep -oE '553 .*' <<<"$SW_OUT" | head -n1)"

step "6b. positive control: ayse@diger.test mail is signed d=diger.test"
SUBJ6B="e2e-step6b-$RUN_ID"
sw --server postfix:587 --tls --auth-user ayse@diger.test --auth-password "$AYSE_PW" \
	--from ayse@diger.test --to veli@ornek.test --header "Subject: $SUBJ6B" --body "6b"
[ "$SW_RC" -eq 0 ] || fail "ayse submission failed" "$SW_OUT"
wait_mail veli@ornek.test "$VELI_PW" "$SUBJ6B" 30
hdrs="$(imap_fetch veli@ornek.test "$VELI_PW" "$MAIL_UID" | headers_unfolded)"
grep -qE "$(dkim_d_re diger.test)" <<<"$hdrs" || fail "ayse's mail not signed d=diger.test" "$hdrs"
pass "signed d=diger.test"

step "6c. cross-tenant header From (ali as ceo@diger.test) not signed for diger.test"
# Control in the same step: ali's own From is signed d=ornek.test, so his
# session can sign. (Rspamd signs with the header-From domain only; with a
# foreign From it signs nothing, so the spoof itself carries no d=ornek.test.)
SUBJ6C0="e2e-step6c-ctl-$RUN_ID"
submit_ali "$SUBJ6C0" ayse@diger.test
[ "$SW_RC" -eq 0 ] || fail "ali control submission failed" "$SW_OUT"
wait_mail ayse@diger.test "$AYSE_PW" "$SUBJ6C0" 30
hdrs="$(imap_fetch ayse@diger.test "$AYSE_PW" "$MAIL_UID" | headers_unfolded)"
grep -qE "$(dkim_d_re ornek.test)" <<<"$hdrs" || fail "ali's own mail not signed d=ornek.test" "$hdrs"
SUBJ6C="e2e-step6c-$RUN_ID"
sw --server postfix:587 --tls --auth-user ali@ornek.test --auth-password "$ALI_PW" \
	--from ali@ornek.test --to ayse@diger.test \
	--header "From: ceo@diger.test" --header "Subject: $SUBJ6C" --body "6c"
[ "$SW_RC" -eq 0 ] || fail "submission with foreign header From was not accepted" "$SW_OUT"
wait_mail ayse@diger.test "$AYSE_PW" "$SUBJ6C" 30
hdrs="$(imap_fetch ayse@diger.test "$AYSE_PW" "$MAIL_UID" | headers_unfolded)"
grep -q '^From: ceo@diger.test' <<<"$hdrs" || fail "delivered message lost its header From" "$hdrs"
# rspamd adds this header to authenticated mail (milter_headers.conf).
grep -qE '^Authentication-Results: ORIGINATING;.*smtp\.auth=ali@ornek\.test' <<<"$hdrs" ||
	fail "spoofed message was not scanned by rspamd" "$hdrs"
if grep -qE "$(dkim_d_re diger.test)" <<<"$hdrs"; then
	fail "cross-tenant mail was DKIM-signed d=diger.test" "$hdrs"
fi
if grep -qE '^ARC-(Seal|Message-Signature):.*[;[:space:]]d=diger\.test([;[:space:]]|$)' <<<"$hdrs"; then
	fail "cross-tenant mail was ARC-sealed d=diger.test" "$hdrs"
fi
pass "control signed d=ornek.test; spoof scanned, delivered, no DKIM/ARC d=diger.test"

# ---------------------------------------------------------------------------
step "7. GTUBE on 25 is rejected"
sw --server postfix:25 --from x@disari.test --to veli@ornek.test \
	--header "Subject: gtube-$RUN_ID" --body "$GTUBE"
r7="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^554 5\.7\.1 Gtube pattern' <<<"$r7" ||
	fail "expected '554 5.7.1 Gtube pattern' in reply to end of DATA" "$SW_OUT"
pass "end of DATA -> $r7"

# ---------------------------------------------------------------------------
step "8. mixed-case recipient VELI@Ornek.TEST lands in veli's INBOX"
SUBJ8="e2e-step8-$RUN_ID"
sw --server postfix:25 --from x@disari.test --to VELI@Ornek.TEST --header "Subject: $SUBJ8" --body "8"
[ "$SW_RC" -eq 0 ] || fail "inbound mail to VELI@Ornek.TEST not accepted" "$SW_OUT"
wait_mail veli@ornek.test "$VELI_PW" "$SUBJ8" 30
pass "uid $MAIL_UID"

# ---------------------------------------------------------------------------
step "9. new mailbox works without any reload"
# No service is reloaded: Postfix and Dovecot read the panel's SQLite live.
# Postfix (RCPT accepted) and Dovecot (IMAPS login) must see the new mailbox
# within 10s (brief: 2s; elapsed time is printed). Full delivery is checked
# separately because the rspamd scan time depends on the host's DNS.
SUBJ9="e2e-step9-$RUN_ID"
ms() { date +%s%3N; }
t0=$(ms)
create_mailbox "$ORNEK_ID" yeni "$YENI_PW"
deadline=$((t0 + 10000))
while :; do
	sw --server postfix:25 --from x@disari.test --to yeni@ornek.test --quit-after RCPT
	[ "$SW_RC" -eq 0 ] && break
	[ "$(ms)" -ge "$deadline" ] && fail "RCPT yeni@ornek.test not accepted within 10s" "$SW_OUT"
	sleep 0.2
done
t_rcpt=$(($(ms) - t0))
until t curl -sk --max-time 5 -o /dev/null -u "yeni@ornek.test:$YENI_PW" "imaps://dovecot/"; do
	[ "$(ms)" -ge "$deadline" ] && fail "IMAPS login as yeni@ornek.test failed for 10s"
	sleep 0.2
done
t_login=$(($(ms) - t0))
sw --server postfix:25 --from x@disari.test --to yeni@ornek.test --header "Subject: $SUBJ9" --body "9"
[ "$SW_RC" -eq 0 ] || fail "mail to yeni@ornek.test not accepted" "$SW_OUT"
wait_mail yeni@ornek.test "$YENI_PW" "$SUBJ9" 30
t_mail=$(($(ms) - t0))
pass "RCPT accepted after ${t_rcpt}ms, IMAPS login after ${t_login}ms, message in INBOX after ${t_mail}ms"

# ---------------------------------------------------------------------------
step "10. core baseline: idle RAM of the 6 stack containers < 700 MB"
# Before any Plan 3 feature is configured; step 22 measures everything on.
mem_assert_idle "core stack"
CORE_STATS="$MEM_STATS" CORE_TOTAL="$MEM_TOTAL"
pass "total ${MEM_TOTAL} MB"

# ---------------------------------------------------------------------------
# Steps 11-13 drive the DNS wizard against the fake Cloudflare API (cfmock,
# reached via MAILBAA_CF_API_BASE). Its zone ornek.test starts with one
# foreign SPF: TXT ornek.test "v=spf1 include:_spf.example.net ~all".
# cfmock stores and returns TXT content quoted (and split into 255-byte
# strings), like Cloudflare; the jq checks unquote it with txt.
CF_TOKEN='test-token'
CF_BAD_TOKEN='wrong-token'

step "11. add Cloudflare token; only its last 4 characters are shown"
panel_page /cloudflare/tokens "csrf=$SESSION_CSRF" "label=e2e-bad" "token=$CF_BAD_TOKEN"
[ "$PAGE_STATUS" = 422 ] || fail "a token Cloudflare refuses was not rejected (HTTP $PAGE_STATUS)" "$PAGE"
res="$(panel_post /cloudflare/tokens "csrf=$SESSION_CSRF" "label=e2e-cf" "token=$CF_TOKEN")"
case "$res" in
"303 "*/cloudflare/tokens) ;;
*) fail "POST /cloudflare/tokens" "$res" ;;
esac
toks="$(panel_get /cloudflare/tokens)" || fail "GET /cloudflare/tokens"
dnspage="$(panel_get "/domains/$ORNEK_ID/dns")" || fail "GET /domains/$ORNEK_ID/dns"
ids="$(grep -o '/cloudflare/tokens/[0-9]*/delete' <<<"$toks" | sed 's#[^0-9]##g' || true)"
[ "$(wc -w <<<"$ids")" -eq 1 ] || fail "expected exactly one stored token" "$toks"
CF_TOKEN_ID="$ids"
grep -qF '<td>e2e-cf</td>' <<<"$toks" || fail "token label not listed" "$toks"
grep -qF '<td><code>…oken</code></td>' <<<"$toks" || fail "last 4 characters not shown as …oken" "$toks"
grep -qF 'e2e-cf' <<<"$dnspage" || fail "token not offered on the domain DNS page" "$dnspage"
for tok in "$CF_TOKEN" "$CF_BAD_TOKEN"; do
	if grep -qF "$tok" <<<"$toks$dnspage"; then fail "plain token appears in the panel's HTML" "$toks"; fi
done
pass "token id $CF_TOKEN_ID listed as …oken; wrong token -> 422"

# ---------------------------------------------------------------------------
step "12. wizard preview (SPF conflict) and apply with merge"
panel_page "/domains/$ORNEK_ID/dns/preview" "csrf=$SESSION_CSRF" "token_id=$CF_TOKEN_ID"
[ "$PAGE_STATUS" = 200 ] || fail "preview: HTTP $PAGE_STATUS" "$PAGE"
plan_hash="$(sed -n 's/.*name="plan_hash" value="\([0-9a-f]*\)".*/\1/p' <<<"$PAGE" | head -n1)"
[ -n "$plan_hash" ] || fail "preview has no plan_hash" "$PAGE"
n_create="$(count_rows create)"
n_conflict="$(count_rows conflict)"
[ "$n_create" -eq 8 ] && [ "$n_conflict" -eq 1 ] && [ "$(count_rows keep)" -eq 0 ] ||
	fail "expected 8 create + 1 conflict rows, got create=$n_create conflict=$n_conflict" "$PAGE"
spf_row="$(tr_rows conflict)"
grep -qF '<td>TXT</td>' <<<"$spf_row" &&
	grep -qF 'v=spf1 include:_spf.example.net ~all' <<<"$spf_row" &&
	grep -qF ': <code class="wrap">v=spf1 mx include:_spf.example.net ~all</code>' <<<"$spf_row" ||
	fail "conflict row is not the SPF merge" "$spf_row"
spf_idx="$(sed -n 's/.*name="choice_\([0-9]*\)" value="merge".*/\1/p' <<<"$spf_row")"
[ -n "$spf_idx" ] || fail "merge is not offered for the SPF conflict" "$spf_row"
# Submit like a browser: default-checked update boxes go with the form.
apply=("csrf=$SESSION_CSRF" "token_id=$CF_TOKEN_ID" "plan_hash=$plan_hash" "choice_$spf_idx=merge")
for i in $(grep -o 'name="update_[0-9]*" value="1" checked' <<<"$PAGE" | sed 's/[^0-9]*\([0-9]*\).*/\1/' || true); do
	apply+=("update_$i=1")
done
panel_page "/domains/$ORNEK_ID/dns/apply" "${apply[@]}"
[ "$PAGE_STATUS" = 200 ] || fail "apply: HTTP $PAGE_STATUS" "$PAGE"
summary="$(grep -o 'Yapılan değişiklik: [0-9]*\. Başarısız: [0-9]*\. Dokunulmayan: [0-9]*\.' <<<"$PAGE" || true)"
[ "$summary" = "Yapılan değişiklik: 9. Başarısız: 0. Dokunulmayan: 0." ] ||
	fail "unexpected apply summary '$summary'" "$PAGE"
# What the panel sent: every write carries ttl, every proxiable record
# proxied:false, every create ttl 1 (auto); 8 creates, 1 update (the SPF).
REQS="$(t curl -s --max-time 10 http://cfmock:8080/_requests)" || fail "GET cfmock /_requests"
t jq -e '
	length == 9 and ([.[] | select(.method=="POST")] | length) == 8 and ([.[] | select(.method=="PUT")] | length) == 1 and
	all(.[]; .body | has("ttl")) and
	all(.[] | select(.method=="POST"); .body.ttl == 1) and
	all(.[] | select(.body.type=="A" or .body.type=="AAAA" or .body.type=="CNAME"); .body | has("proxied") and .proxied == false) and
	(.[] | select(.method=="PUT") | .path == "/client/v4/zones/z1/dns_records/rec0001" and .body.content == "v=spf1 mx include:_spf.example.net ~all")
' <<<"$REQS" >/dev/null || fail "Cloudflare write requests lack ttl/proxied or are not as planned" "$REQS"
DUMP="$(cf_dump)" || fail "GET cfmock /_dump"
JQ_TXT='def txt: .content | if startswith("\"") then gsub("\" \""; "") | ltrimstr("\"") | rtrimstr("\"") else . end;'
jq_ok() { t jq -e "$JQ_TXT $2" <<<"$DUMP" >/dev/null || fail "$1" "$DUMP"; }
jq_ok "MX 10 mail.ornek.test" \
	'[.[] | select(.type=="MX" and .name=="ornek.test")] | length==1 and .[0].content=="mail.ornek.test" and .[0].priority==10'
jq_ok "DKIM TXT" \
	'[.[] | select(.type=="TXT" and (.name|test("^[a-z0-9-]+\\._domainkey\\.ornek\\.test$")) and (txt|startswith("v=DKIM1; k=rsa; p=")))] | length==1'
jq_ok "DMARC TXT" \
	'[.[] | select(.type=="TXT" and .name=="_dmarc.ornek.test" and txt=="v=DMARC1; p=quarantine; rua=mailto:postmaster@ornek.test")] | length==1'
jq_ok "autoconfig/autodiscover CNAMEs" \
	'([.[] | select(.type=="CNAME")] | map(.name + ">" + .content) | sort) == ["autoconfig.ornek.test>mail.ornek.test","autodiscover.ornek.test>mail.ornek.test"]'
jq_ok "3 SRV records" \
	'([.[] | select(.type=="SRV")] | map("\(.name) \(.data.priority) \(.data.weight) \(.data.port) \(.data.target)") | sort) ==
	["_autodiscover._tcp.ornek.test 0 1 443 mail.ornek.test","_imaps._tcp.ornek.test 0 1 993 mail.ornek.test","_submissions._tcp.ornek.test 0 1 465 mail.ornek.test"]'
jq_ok "every A/AAAA/CNAME is proxied:false" \
	'all(.[] | select(.type=="A" or .type=="AAAA" or .type=="CNAME"); .proxied==false)'
jq_ok "exactly one SPF, merged in place" \
	'[.[] | select(.type=="TXT" and .name=="ornek.test" and (txt|ascii_downcase|startswith("v=spf1")))] |
	length==1 and (.[0]|txt)=="v=spf1 mx include:_spf.example.net ~all" and .[0].id=="rec0001"'
jq_ok "9 records, all TTL auto" 'length==9 and all(.[]; .ttl==1)'
pass "$summary SPF merged: v=spf1 mx include:_spf.example.net ~all; writes carry ttl/proxied"

# ---------------------------------------------------------------------------
step "13. second preview: nothing to change (idempotent)"
panel_page "/domains/$ORNEK_ID/dns/preview" "csrf=$SESSION_CSRF" "token_id=$CF_TOKEN_ID"
[ "$PAGE_STATUS" = 200 ] || fail "preview: HTTP $PAGE_STATUS" "$PAGE"
n_keep="$(count_rows keep)"
[ "$n_keep" -eq 9 ] && [ "$(count_rows create)" -eq 0 ] && [ "$(count_rows update)" -eq 0 ] &&
	[ "$(count_rows conflict)" -eq 0 ] || fail "expected 9 keep rows only (got keep=$n_keep)" "$PAGE"
grep -qF 'Her şey zaten doğru; yapılacak değişiklik yok.' <<<"$PAGE" || fail "no 'no changes' notice" "$PAGE"
if grep -qE 'name="(choice|update)_[0-9]+"|<button type="submit">Uygula</button>' <<<"$PAGE"; then
	fail "second preview still offers changes" "$PAGE"
fi
n_after="$(cf_dump | t jq length)"
n_writes="$(t curl -s --max-time 10 http://cfmock:8080/_requests | t jq length)"
[ "$n_after" -eq 9 ] && [ "$n_writes" -eq 9 ] ||
	fail "zone changed by the second preview: $n_after records, $n_writes writes"
pass "9 rows 'Zaten doğru', no apply button, no writes"

# ---------------------------------------------------------------------------
step "14. autoconfig over HTTP by Host header"
# ac HOST -> sets AC_STATUS and AC (body)
ac() {
	AC_STATUS="$(t curl -s --max-time 10 -o /tmp/ac.xml -w '%{http_code}' \
		-H "Host: $1" http://panel/mail/config-v1.1.xml)" || fail "autoconfig request for $1 failed"
	AC="$(t cat /tmp/ac.xml)" || fail "reading autoconfig body"
}
ac autoconfig.ornek.test
[ "$AC_STATUS" = 200 ] || fail "autoconfig.ornek.test: HTTP $AC_STATUS" "$AC"
grep -q '<port>993</port>' <<<"$AC" && grep -q '<hostname>mail.ornek.test</hostname>' <<<"$AC" ||
	fail "autoconfig lacks 993 / hostname" "$AC"
# An inactive domain: served while active (control), 404 once deactivated.
PASIF_ID="$(create_domain pasif.test)"
ac autoconfig.pasif.test
[ "$AC_STATUS" = 200 ] || fail "autoconfig.pasif.test while active: HTTP $AC_STATUS" "$AC"
set_domain "$PASIF_ID" active=0
for host in autoconfig.yok.test autoconfig.pasif.test; do
	ac "$host"
	[ "$AC_STATUS" = 404 ] || fail "$host: HTTP $AC_STATUS, want 404" "$AC"
	for name in ornek.test diger.test pasif.test mail.ornek.test; do
		if grep -qF "$name" <<<"$AC"; then fail "$host: 404 body leaks $name" "$AC"; fi
	done
done
pass "ornek.test -> 200 (993, mail.ornek.test); yok.test and inactive pasif.test -> 404, nothing leaked"

# ---------------------------------------------------------------------------
step "15. no panel secrets outside the panel container"
# Control: the panel itself does have its DB and key.
"${DC[@]}" exec -T panel sh -c 'test -f /data/panel/panel.db && test -f /data/panel/secret.key' ||
	fail "panel container lacks /data/panel/panel.db or secret.key"
for svc in postfix dovecot rspamd; do
	"${DC[@]}" exec -T "$svc" sh -c 'test ! -e /data/panel' || fail "$svc sees /data/panel"
done
logs="$("${DC[@]}" logs --no-color panel cfmock 2>&1)" || fail "docker compose logs panel cfmock" "$logs"
# Control: these are the right logs (the panel's apply line, cfmock's writes).
grep -qF 'dns apply admin=admin domain=ornek.test type=TXT name=ornek.test action=update result=ok' <<<"$logs" ||
	fail "panel log has no 'dns apply' line for the SPF update" "$logs"
grep -qE '^cfmock-1 +\|.*update rec0001 TXT ornek\.test' <<<"$logs" ||
	fail "cfmock log has no update line" "$logs"
for tok in "$CF_TOKEN" "$CF_BAD_TOKEN"; do
	if grep -qF "$tok" <<<"$logs"; then fail "a Cloudflare token appears in the panel/cfmock log"; fi
done
pass "panel has panel.db + secret.key; postfix/dovecot/rspamd: no /data/panel; no token in panel/cfmock logs"

# ---------------------------------------------------------------------------
step "16. agent: real postqueue/doveadm/log output"
out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role postfix -path /queue -body 2>&1)" || fail "agent /queue" "$out"
[ "$(head -n 1 <<<"$out")" = 200 ] || fail "/queue" "$out"
tail -n +2 <<<"$out" | t jq -e 'type == "array"' >/dev/null || fail "/queue is not a JSON array" "$out"
out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role dovecot -path /quota -body 2>&1)" || fail "agent /quota" "$out"
[ "$(head -n 1 <<<"$out")" = 200 ] || fail "/quota" "$out"
tail -n +2 <<<"$out" | t jq -e 'any(.[]; .address == "veli@ornek.test" and .bytes > 0)' >/dev/null ||
	fail "/quota has no veli@ornek.test with bytes > 0" "$out"
echo "quota: $(tail -n +2 <<<"$out")"
out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role postfix -path '/logs?lines=50&grep=STATUS%3DSENT' -body 2>&1)" ||
	fail "agent postfix /logs" "$out"
tail -n +2 <<<"$out" | t jq -e 'length > 0 and all(.[]; ascii_downcase | contains("status=sent"))' >/dev/null ||
	fail "postfix /logs grep status=sent" "$out"
out="$("${DC[@]}" exec -T panel mailbaa agent-ping -role dovecot -path '/logs?lines=20' -body 2>&1)" || fail "agent dovecot /logs" "$out"
tail -n +2 <<<"$out" | t jq -e 'length > 0' >/dev/null || fail "dovecot /logs is empty" "$out"
logs="$("${DC[@]}" logs --no-color postfix dovecot 2>&1)"
grep -q 'postfix/smtpd' <<<"$logs" || fail "postfix log no longer reaches docker logs" "$(tail -n 20 <<<"$logs")"
grep -q 'dovecot-1 .*imap-login: ' <<<"$logs" || fail "dovecot log no longer reaches docker logs" "$(tail -n 20 <<<"$logs")"
pass "queue array; quota veli > 0 bytes; postfix status=sent lines; dovecot log; docker logs still fed"

# ---------------------------------------------------------------------------
step "17. mailbox delete: Maildir moved to .trash by the Dovecot agent; ops pages"
dpage="$(panel_get "/domains/$ORNEK_ID")" || fail "GET /domains/$ORNEK_ID"
YENI_ID="$(sed -n 's#.*href="/mailboxes/\([0-9]*\)">yeni@ornek.test<.*#\1#p' <<<"$dpage" | head -n1)"
[ -n "$YENI_ID" ] || fail "yeni@ornek.test not on the domain page" "$dpage"
"${DC[@]}" exec -T dovecot test -d /var/vmail/ornek.test/yeni || fail "control: /var/vmail/ornek.test/yeni does not exist before the delete"
res="$(panel_post "/mailboxes/$YENI_ID/delete" "csrf=$SESSION_CSRF")"
case "$res" in
"303 "*"/domains/$ORNEK_ID") ;;
*) fail "mailbox delete (no warning expected)" "$res" ;;
esac
if "${DC[@]}" exec -T dovecot test -e /var/vmail/ornek.test/yeni; then fail "/var/vmail/ornek.test/yeni still exists after the delete"; fi
trash="$("${DC[@]}" exec -T dovecot sh -c 'ls /var/vmail/.trash' 2>&1)" || fail "no /var/vmail/.trash" "$trash"
grep -qE '^[0-9]+-ornek\.test-yeni$' <<<"$trash" || fail "Maildir not in .trash" "$trash"
panel_page /queue
[ "$PAGE_STATUS" = 200 ] || fail "GET /queue: HTTP $PAGE_STATUS" "$PAGE"
panel_page /resources
[ "$PAGE_STATUS" = 200 ] && grep -q 'ornek.test' <<<"$PAGE" || fail "GET /resources" "$PAGE"
pass "yeni@ornek.test removed from /var/vmail, present in .trash ($(grep -E 'ornek\.test-yeni$' <<<"$trash" | head -n1)); /queue and /resources open"

# ---------------------------------------------------------------------------
step "18. API key from the panel; bearer-only JSON API"
panel_page /account/apikeys "csrf=$SESSION_CSRF" "label=e2e"
[ "$PAGE_STATUS" = 200 ] || fail "create API key: HTTP $PAGE_STATUS" "$PAGE"
API_KEY="$(sed -n 's/.*id="new-api-key">\(mb_[0-9a-f]\{32\}\)<.*/\1/p' <<<"$PAGE" | head -n1)"
[ -n "$API_KEY" ] || fail "new API key not shown" "$PAGE"
api_out="$(t curl -sk --max-time 20 -w '\n%{http_code}' -H "Authorization: Bearer $API_KEY" https://panel/api/v1/domains)" ||
	fail "GET /api/v1/domains: curl failed"
[ "${api_out##*$'\n'}" = 200 ] || fail "GET /api/v1/domains with key: HTTP ${api_out##*$'\n'}" "$api_out"
t jq -e 'type == "array" and any(.[]; .name == "ornek.test")' <<<"${api_out%$'\n'*}" >/dev/null ||
	fail "/api/v1/domains JSON lacks ornek.test" "$api_out"
code="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code}' https://panel/api/v1/domains)"
[ "$code" = 401 ] || fail "GET /api/v1/domains without key: HTTP $code"
# The panel session cookie alone does not open the API.
code="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -b /tmp/cj https://panel/api/v1/domains)"
[ "$code" = 401 ] || fail "GET /api/v1/domains with session cookie only: HTTP $code"
panel_page /account
if grep -q "$API_KEY" <<<"$PAGE"; then fail "API key shown again on /account"; fi
pass "key ${API_KEY:0:7}…: 200 JSON with ornek.test; no key 401; cookie only 401; not shown again"

# ---------------------------------------------------------------------------
step "18b. smarthost relay: settings page, Postfix config, mail leaves through the CA-verified sink with AUTH"
panel_page /settings/relay
[ "$PAGE_STATUS" = 200 ] || fail "GET /settings/relay: HTTP $PAGE_STATUS" "$PAGE"
relay_set on
rh="$("${DC[@]}" exec -T postfix postconf -h relayhost smtp_tls_security_level smtp_sasl_auth_enable 2>&1)" || fail "postconf" "$rh"
[ "$rh" = $'[smtpsink]:587\nsecure\nyes' ] || fail "postfix relay settings" "$rh"
perm="$("${DC[@]}" exec -T postfix stat -c '%a %U:%G' /etc/postfix/relay /etc/postfix/relay/sasl_passwd /etc/postfix/relay/sasl_passwd.lmdb 2>&1)" ||
	fail "stat relay files" "$perm"
[ "$perm" = $'700 root:root\n600 root:root\n600 root:root' ] || fail "relay files want 700/600/600 root" "$perm"
perm="$("${DC[@]}" exec -T panel stat -c '%a %u:%g' /data/agent/relay/relay.json 2>&1)" || fail "stat relay.json" "$perm"
[ "$perm" = "600 5002:5002" ] || fail "relay.json is $perm, want 600 5002:5002"
panel_page /settings/relay
if grep -qF "$RELAY_PW" <<<"$PAGE"; then fail "relay password shown on the settings page"; fi
grep -q 'value="smtpsink"' <<<"$PAGE" || fail "relay host not shown" "$PAGE"
SUBJR="e2e-relay-$RUN_ID"
submit_ali "$SUBJR" dis@uzak.test
[ "$SW_RC" -eq 0 ] || fail "send to dis@uzak.test" "$SW_OUT"
sink_wait 60 "did not receive '$SUBJR' with AUTH" --arg s "$SUBJR" "$RELAYED_JQ"
dpage="$(panel_get "/domains/$ORNEK_ID/dns")"
grep -q 'v=spf1 mx include:relay.test -all' <<<"$dpage" || fail "DNS wizard SPF lacks include:relay.test" "$dpage"
logs="$("${DC[@]}" logs --no-color 2>&1)"
if grep -qF "$RELAY_PW" <<<"$logs"; then fail "the relay password appears in the container logs"; fi
# Off again: relayhost cleared, password files removed.
relay_set off
rh="$("${DC[@]}" exec -T postfix postconf -h relayhost smtp_tls_security_level 2>&1)" || fail "postconf" "$rh"
[ "$rh" = $'\nmay' ] || fail "relay not cleared" "$rh"
"${DC[@]}" exec -T postfix test ! -e /etc/postfix/relay/sasl_passwd || fail "sasl_passwd left after disabling"
dpage="$(panel_get "/domains/$ORNEK_ID/dns")"
if grep -q 'include:relay.test' <<<"$dpage"; then fail "SPF include kept with the relay off"; fi
# The certificate was verified (TLS level secure), not just encrypted.
grep -qE 'Verified TLS connection established to smtpsink' <<<"$("${DC[@]}" logs --no-color postfix 2>&1)" ||
	fail "postfix log has no verified TLS connection to smtpsink" "$("${DC[@]}" logs --no-color --tail 30 postfix)"
pass "relayhost [smtpsink]:587 secure (verified)+SASL; files 700/600 root, relay.json 600 panel; sink got '$SUBJR' as relayuser over TLS; SPF include in wizard; off clears it"

# ---------------------------------------------------------------------------
step "18c. hourly send limit: 3rd message 451 4.7.1; panel down -> DUNNO; counters survive a restart"
# Only Postfix's address may ask the policy service.
out="$(t bash -c 'exec 3<>/dev/tcp/panel/10031; printf "request=smtpd_access_policy\nprotocol_state=END-OF-MESSAGE\nsasl_username=ali@ornek.test\n\n" >&3; timeout 5 cat <&3' 2>&1 || true)"
if grep -q 'action=' <<<"$out"; then fail "policy service answered the tester" "$out"; fi
set_domain "$ORNEK_ID" send_limit_per_hour=2
# More recipients than the whole limit: permanent reject, nothing counted.
sw --server postfix:587 --tls --auth-user ali@ornek.test --auth-password "$ALI_PW" \
	--from ali@ornek.test --to veli@ornek.test,ayse@diger.test,ali@ornek.test --header "Subject: e2e-limit-big-$RUN_ID" --body "too many"
reply="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^554 5\.7\.1 ' <<<"$reply" && grep -qF 'alıcı sayısı saatlik gönderim limitini aşıyor' <<<"$reply" ||
	fail "3 recipients with limit 2: want 554 5.7.1, got '$reply'" "$SW_OUT"
REJECT_REPLY="$reply"
for i in 1 2; do
	submit_ali "e2e-limit-$i-$RUN_ID"
	[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 .*queued' <<<"$SW_OUT" || fail "send $i under the limit" "$SW_OUT"
done
submit_ali "e2e-limit-3-$RUN_ID"
reply="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^451 4\.7\.1 ' <<<"$reply" && grep -qF 'Saatlik gönderim limiti aşıldı' <<<"$reply" || fail "3rd send: want 451 4.7.1, got '$reply'" "$SW_OUT"
grep -qF "policy: send limit reached login=ali@ornek.test" <<<"$("${DC[@]}" logs --no-color panel 2>&1)" ||
	fail "panel log has no send limit line"
# Panel down: Postfix's default_action lets the mail through.
"${DC[@]}" stop panel >/dev/null 2>&1 || fail "docker compose stop panel"
t0=$SECONDS
submit_ali "e2e-limit-down-$RUN_ID"
took=$((SECONDS - t0))
[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 .*queued' <<<"$SW_OUT" || fail "send with the panel down" "$SW_OUT"
"${DC[@]}" start panel >/dev/null 2>&1 || fail "docker compose start panel"
wait_port panel 443 60
wait_port panel 10031 60
# The counters came back from the panel DB: still over the limit.
submit_ali "e2e-limit-4-$RUN_ID"
reply="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^451 4\.7\.1 ' <<<"$reply" || fail "after the panel restart: want 451 4.7.1, got '$reply'" "$SW_OUT"
set_domain "$ORNEK_ID" send_limit_per_hour=0
submit_ali "e2e-limit-5-$RUN_ID"
[ "$SW_RC" -eq 0 ] || fail "send after removing the limit" "$SW_OUT"
pass "3 rcpts -> '$REJECT_REPLY'; 2 sent, 3rd 451; panel down -> 250 in ${took}s; after restart still 451; limit 0 -> sent; tester refused on :10031"

# ---------------------------------------------------------------------------
step "18d. spam action per domain: reject (554) vs Junk; X-Spam -> Junk; learning on IMAP move"
# The controller and the settings map are internal: tester refused.
code="$(t curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://rspamd:11334/stat)"
[ "$code" = 401 ] || fail "rspamd controller from the tester: HTTP $code, want 401"
code="$(t curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Password: q1' http://rspamd:11334/stat)"
[ "$code" = 401 ] || fail "rspamd controller with the upstream default password: HTTP $code, want 401"
code="$(t curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://panel:8081/rspamd/settings)"
[ "$code" = 403 ] || fail "settings map from the tester: HTTP $code, want 403"
code="$("${DC[@]}" exec -T dovecot curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://rspamd:11334/stat)"
[ "$code" = 200 ] || fail "rspamd controller from dovecot (secure_ip): HTTP $code, want 200"

# Default (reject): a score above 15 is refused at the end of DATA.
spam_to veli@ornek.test "e2e-spam-reject-$RUN_ID"
reply="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^554 ' <<<"$reply" || fail "spam to a reject domain: want 554, got '$reply'" "$SW_OUT"
REJ_REPLY="$reply"

# diger.test -> Junk (from the domain page). Rspamd polls the map.
page="$(panel_get "/domains/$DIGER_ID")"
grep -q 'name="spam_action"' <<<"$page" || fail "no spam action field on the domain page"
set_domain "$DIGER_ID" spam_action=junk
# Every rspamd worker must have the new map: retry the real thing (each
# refused attempt delivers nothing) until the milter accepts it.
SUBJJ="e2e-spam-junk-$RUN_ID"
t0=$SECONDS
while :; do
	spam_to ayse@diger.test "$SUBJJ"
	[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 ' <<<"$SW_OUT" && break
	grep -qE '^554 ' <<<"$(reply_after '[.]$')" || fail "spam to the Junk domain: unexpected reply" "$SW_OUT"
	[ $((SECONDS - t0)) -ge 120 ] && fail "spam to diger.test still rejected 120s after the change" "$SW_OUT"
	sleep 3
done
took=$((SECONDS - t0))

# Junk domain: delivered into Junk with X-Spam: Yes.
wait_mail_in ayse@diger.test "$AYSE_PW" Junk "$SUBJJ" 30
hdrs="$(imap_fetch_in ayse@diger.test "$AYSE_PW" Junk "$MAIL_UID" | headers_unfolded)"
grep -qx 'X-Spam: Yes' <<<"$hdrs" || fail "message in Junk has no 'X-Spam: Yes'" "$hdrs"
[ -z "$(imap_uids ayse@diger.test "$AYSE_PW" "$SUBJJ")" ] || fail "spam also in ayse's INBOX"

# GTUBE stays a hard reject even for a Junk domain (rspamd checks it before
# any settings rule).
sw --server postfix:25 --from x@disari.test --to ayse@diger.test \
	--header "Subject: gtube-junk-$RUN_ID" --body "$GTUBE"
reply="$(reply_after '[.]$')"
[ "$SW_RC" -ne 0 ] && grep -qE '^554 5\.7\.1 Gtube pattern' <<<"$reply" || fail "GTUBE to the Junk domain: want 554 Gtube, got '$reply'" "$SW_OUT"

# Mixed recipients (ruling R34): one Junk-domain recipient -> nobody rejects,
# both get it in Junk.
SUBJM="e2e-spam-mixed-$RUN_ID"
MID_M="mixed-$RUN_ID@e2e.test"
spam_to veli@ornek.test,ayse@diger.test "$SUBJM" --header "Message-Id: <$MID_M>"
[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 ' <<<"$SW_OUT" || fail "mixed-recipient spam not accepted" "$SW_OUT"
wait_mail_in veli@ornek.test "$VELI_PW" Junk "$SUBJM" 30
wait_mail_in ayse@diger.test "$AYSE_PW" Junk "$SUBJM" 30

# Learning: moving a message into Junk teaches spam, out of Junk ham, out
# of Junk into Trash nothing.
SUBJL="e2e-learn-$RUN_ID"
MID="learn-$RUN_ID@e2e.test"
LEARN_BODY="The quarterly report about garden furniture shipments arrived late again because the warehouse in the north was closed for inventory counting during the holiday week and nobody told the logistics team about it before the trucks left the depot on Monday."
sw --server postfix:25 --from x@disari.test --to veli@ornek.test --header "Subject: $SUBJL" \
	--header "Message-Id: <$MID>" --body "$LEARN_BODY"
[ "$SW_RC" -eq 0 ] || fail "learning test message not accepted" "$SW_OUT"
wait_mail_in veli@ornek.test "$VELI_PW" INBOX "$SUBJL" 30
imap_move veli@ornek.test "$VELI_PW" INBOX "$MAIL_UID" Junk
rspamd_log_wait "learned message as spam: $MID" 30
wait_mail_in veli@ornek.test "$VELI_PW" Junk "$SUBJL" 10
imap_move veli@ornek.test "$VELI_PW" Junk "$MAIL_UID" INBOX
rspamd_log_wait "learned message as ham: $MID" 30
learned="$("${DC[@]}" exec -T rspamd rspamc stat | sed -n 's/^Messages learned: //p' | tr -d '\r')"
[ "${learned:-0}" -ge 2 ] || fail "rspamc stat: Messages learned = '$learned', want >= 2"
# Junk -> Trash: no ham learning.
wait_mail_in veli@ornek.test "$VELI_PW" Junk "$SUBJM" 10
imap_move veli@ornek.test "$VELI_PW" Junk "$MAIL_UID" Trash
wait_mail_in veli@ornek.test "$VELI_PW" Trash "$SUBJM" 10
sleep 3
if grep -qF "learned message as ham: $MID_M" <<<"$("${DC[@]}" logs --no-color rspamd 2>&1)"; then
	fail "Junk -> Trash was learned as ham"
fi
if grep -qiE 'sieve.*(error|failed)' <<<"$("${DC[@]}" logs --no-color dovecot 2>&1)"; then
	fail "sieve errors in the dovecot log" "$("${DC[@]}" logs --no-color dovecot 2>&1 | grep -iE 'sieve.*(error|failed)' | tail -5)"
fi
set_domain "$DIGER_ID" spam_action=reject
pass "reject domain -> '$REJ_REPLY'; Junk domain active in rspamd after ${took}s, spam in Junk with X-Spam: Yes, GTUBE still 554; mixed rcpts -> both Junk; MOVE into Junk -> learned spam, out -> ham, to Trash -> nothing; controller 401 and map 403 for the tester"

# ---------------------------------------------------------------------------
step "18e. self-service /me: mailbox-only login, vacation via ManageSieve master user, DKIM-signed reply via :10025"
# Admin credentials never open /me; mailbox credentials never open /login.
res="$(me_login /tmp/mj0 admin "$ADMIN_PW")"
[ "${res%% *}" = 200 ] || fail "/me login with the admin's credentials: $res, want 200 (refused)"
if [ -n "$(t awk '$6 == "mb_me" { print $7 }' /tmp/mj0)" ]; then fail "/me login with admin credentials set mb_me"; fi
code="$(login_status /tmp/cj3 ali@ornek.test "$ALI_PW")"
[ "$code" = 200 ] || fail "admin login with mailbox credentials: HTTP $code, want 200 (refused)"
if [ -n "$(t awk '$6 == "mb_session" { print $7 }' /tmp/cj3)" ]; then fail "admin login with mailbox credentials set mb_session"; fi
res="$(me_login /tmp/mj ali@ornek.test "$ALI_PW")"
[ "$res" = "303 https://panel/me" ] || fail "/me login as ali" "$res"
ME_TOK="$(t awk '$6 == "mb_me" { print $7 }' /tmp/mj)"
[ -n "$ME_TOK" ] || fail "no mb_me cookie after /me login"
# The mailbox session opens no admin route (under either cookie name) and
# not the API.
for path in / "/domains/$ORNEK_ID" /admins /account /queue; do
	for ck in "mb_me=$ME_TOK" "mb_session=$ME_TOK"; do
		out="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -H "Cookie: $ck" "https://panel$path")"
		[ "$out" = "303 https://panel/login" ] || fail "$path with ${ck%%=*}=<mailbox token>: $out, want 303 /login"
	done
done
code="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ME_TOK" -H "Cookie: mb_session=$ME_TOK" https://panel/api/v1/domains)"
[ "$code" = 401 ] || fail "API with the mailbox token: HTTP $code, want 401"
# And the admin's session does not open /me.
out="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -b /tmp/cj https://panel/me)"
[ "$out" = "303 https://panel/me/login" ] || fail "/me with the admin session: $out"

# Master user: hash file root:dovecot 0640; the password file is the
# panel's (0600) and no daemon user reads it.
perm="$("${DC[@]}" exec -T dovecot stat -c '%a %U:%G' /etc/dovecot/master-users 2>&1)" || fail "stat master-users" "$perm"
[ "$perm" = "640 root:dovecot" ] || fail "/etc/dovecot/master-users is $perm, want 640 root:dovecot"
perm="$("${DC[@]}" exec -T panel stat -c '%a %u:%g' /data/agent/dovecot-master 2>&1)" || fail "stat dovecot-master" "$perm"
[ "$perm" = "600 5002:5002" ] || fail "/data/agent/dovecot-master is $perm, want 600 5002:5002"
for user in dovecot dovenull vmail; do
	if "${DC[@]}" exec -T dovecot su -s /bin/sh "$user" -c 'cat /data/agent/dovecot-master' >/dev/null 2>&1; then
		fail "user $user in dovecot can read the master password"
	fi
done
# Only protocol sieve, only from the panel's address, only for an existing
# mailbox (doveadm auth test with the service and remote IP the login
# would have).
MPW="$("${DC[@]}" exec -T panel cat /data/agent/dovecot-master | tr -d '[:space:]')"
[ "${#MPW}" = 64 ] || fail "master password unreadable as root in the panel"
master_auth() { # service rip user -> "ok" or "fail"
	if grep -q 'auth succeeded' <<<"$("${DC[@]}" exec -T dovecot doveadm auth test -x "service=$1" -x "rip=$2" "$3*mailbaa-panel" "$MPW" 2>&1)"; then
		echo ok
	else
		echo fail
	fi
}
[ "$(master_auth sieve 172.31.249.20 ali@ornek.test)" = ok ] || fail "control: master login for sieve from the panel failed"
[ "$(master_auth imap 172.31.249.20 ali@ornek.test)" = fail ] || fail "master login works for imap"
[ "$(master_auth smtp 172.31.249.20 ali@ornek.test)" = fail ] || fail "master login works for smtp (SASL)"
[ "$(master_auth sieve "$(svc_ip tester)" ali@ornek.test)" = fail ] ||
	fail "master login for sieve works from the tester's address"
[ "$(master_auth sieve 172.31.249.20 yok@ornek.test)" = fail ] || fail "master login works for a mailbox that does not exist"
rc=0
t curl -sk --max-time 30 -o /dev/null -u "ali@ornek.test*mailbaa-panel:$MPW" imaps://dovecot/ || rc=$?
[ "$rc" = 67 ] || fail "IMAPS master login from the tester: curl exit $rc, want 67"
logs="$("${DC[@]}" logs --no-color 2>&1)"
if grep -qF "$MPW" <<<"$logs"; then fail "the master password appears in the container logs"; fi
unset MPW

# :10025 takes only Dovecot's address.
sw --server postfix:10025 --from ali@ornek.test --to dis@uzak.test --header "Subject: e2e-10025-$RUN_ID"
r10025="$(reply_after "RCPT TO:")"
[ "$SW_RC" -ne 0 ] && grep -qE '^554 5\.7\.1 .*Client host rejected: Access denied' <<<"$r10025" ||
	fail "tester on postfix:10025: want 554 Client host rejected" "$SW_OUT"

# Vacation on from /me; the reply leaves through the relay sink.
mepage="$(jar_get /tmp/mj /me)" || fail "GET /me"
ME_CSRF="$(csrf_from <<<"$mepage")"
[ -n "$ME_CSRF" ] || fail "no csrf on /me" "$mepage"
grep -q 'ali@ornek.test' <<<"$mepage" || fail "/me does not show the address" "$mepage"
if grep -q 'Otomatik yanıt hizmetine şu anda ulaşılamıyor' <<<"$mepage"; then fail "/me: ManageSieve unavailable" "$("${DC[@]}" logs --no-color --tail 20 panel dovecot)"; fi
VAC_SUBJ="Tatildeyim $RUN_ID"
VAC_BODY="Merhaba \"dostum\",
.
2 Ocak'ta dönüyorum."
me_vacation /tmp/mj "$ME_CSRF" enabled=on "subject=$VAC_SUBJ" "body=$VAC_BODY"
link="$("${DC[@]}" exec -T dovecot readlink /var/vmail/ornek.test/ali/.dovecot.sieve 2>&1)" || fail "no active sieve script for ali" "$link"
[ "$link" = sieve/mailbaa.sieve ] || fail "active script is $link, want sieve/mailbaa.sieve"
relay_set on
VAC_FROM="dis-$RUN_ID@disari.test"
sw --server postfix:25 --from "$VAC_FROM" --to ali@ornek.test --header "Subject: e2e-vacation-$RUN_ID" --body "tatil testi"
[ "$SW_RC" -eq 0 ] || fail "inbound mail to ali not accepted" "$SW_OUT"
sink_wait 60 "no vacation reply to $VAC_FROM" --arg to "$VAC_FROM" "$VAC_JQ"
reply="$(t curl -s --max-time 5 http://smtpsink:8025/messages | t jq -r --arg to "$VAC_FROM" \
	'[.[] | select(.from == "" and (.rcpt | index($to)))][0].data' | tr -d '\r')"
hdrs="$(headers_unfolded <<<"$reply")"
grep -qE "$(dkim_d_re ornek.test)" <<<"$hdrs" || fail "vacation reply not DKIM-signed d=ornek.test" "$hdrs"
grep -qx 'From: ali@ornek.test' <<<"$hdrs" || fail "vacation reply From is not ali@ornek.test" "$hdrs"
grep -q '^Auto-Submitted: auto-replied' <<<"$hdrs" || fail "vacation reply lacks Auto-Submitted" "$hdrs"
grep -qF "Subject: $VAC_SUBJ" <<<"$hdrs" || fail "vacation reply subject" "$hdrs"
grep -qE '^Received: from .*\[172\.31\.249\.10\]' <<<"$hdrs" || fail "vacation reply did not come from dovecot's address" "$hdrs"
grep -q 'postfix/sieve/smtpd.*client=.*\[172\.31\.249\.10\]' <<<"$("${DC[@]}" logs --no-color postfix 2>&1)" ||
	fail "postfix log has no :10025 (postfix/sieve) client line from dovecot"
# Vacation off: the script stays (text kept) but nothing is active.
me_vacation /tmp/mj "$ME_CSRF" "subject=$VAC_SUBJ" "body=x"
"${DC[@]}" exec -T dovecot test ! -e /var/vmail/ornek.test/ali/.dovecot.sieve || fail "a sieve script is still active after turning vacation off"
# Sieve cannot send on its own (defence in depth for the signing :10025):
# scripts requiring enotify, reject or ereject do not compile with the
# server's settings (as ManageSieve PUTSCRIPT compiles them); redirect
# compiles but is refused when it runs and the message is kept.
for ext in enotify reject ereject; do
	case "$ext" in
	enotify) body='notify "mailto:dis@uzak.test";' ;;
	*) body="$ext \"no\";" ;;
	esac
	if out="$(printf 'require ["%s"];\n%s\n' "$ext" "$body" | "${DC[@]}" exec -T dovecot sh -c 'cat >/tmp/x.sieve && sievec /tmp/x.sieve /tmp/x.svbin' 2>&1)"; then
		fail "a script requiring $ext compiled" "$out"
	fi
	grep -qF "unknown Sieve capability '$ext'" <<<"$out" || fail "$ext: unexpected sievec output" "$out"
done
REDIR_TO="redir-$RUN_ID@disari.test"
REDIR_SUBJ="e2e-redirect-$RUN_ID"
printf 'redirect "%s";\n' "$REDIR_TO" | "${DC[@]}" exec -T -u vmail dovecot sh -c \
	'mkdir -p /var/vmail/ornek.test/veli/sieve && cat >/var/vmail/ornek.test/veli/sieve/redir.sieve && ln -sfn sieve/redir.sieve /var/vmail/ornek.test/veli/.dovecot.sieve' ||
	fail "install veli's redirect script"
sw --server postfix:25 --from "dis-$RUN_ID@disari.test" --to veli@ornek.test --header "Subject: $REDIR_SUBJ" --body "redirect testi"
[ "$SW_RC" -eq 0 ] || fail "inbound mail to veli not accepted" "$SW_OUT"
wait_mail veli@ornek.test "$VELI_PW" "$REDIR_SUBJ" 60
# Runtime errors of a personal script go to its log next to it (the main
# log only says the script failed and the message was kept).
redir_log="$("${DC[@]}" exec -T dovecot sh -c 'cat /var/vmail/ornek.test/veli/.dovecot.sieve.log 2>/dev/null' 2>&1; "${DC[@]}" logs --no-color dovecot 2>&1)"
grep -q 'local policy prohibits the use of a redirect action' <<<"$redir_log" ||
	fail "the refused redirect was not logged" "$(tail -n 20 <<<"$redir_log")"
sleep 3
if t curl -s --max-time 5 http://smtpsink:8025/messages | t jq -e --arg to "$REDIR_TO" 'any(.[]; .rcpt | index($to))' >/dev/null; then
	fail "veli's Sieve redirect reached $REDIR_TO"
fi
"${DC[@]}" exec -T -u vmail dovecot sh -c 'rm -f /var/vmail/ornek.test/veli/.dovecot.sieve /var/vmail/ornek.test/veli/.dovecot.sieve.log /var/vmail/ornek.test/veli/sieve/redir.sieve' ||
	fail "remove veli's redirect script"
relay_set off
pass "admin creds refused on /me, mailbox creds on /login; mailbox token: admin routes 303 /login, API 401; master user: sieve+panel IP+existing mailbox only, files 640 root:dovecot / 600 panel; :10025 refuses the tester; vacation reply to $VAC_FROM via :10025 signed d=ornek.test; off deactivates; Sieve enotify/reject/ereject do not compile, redirect refused at run time (kept in INBOX, nothing relayed)"

# ---------------------------------------------------------------------------
step "19. brute force: 11 wrong IMAP logins block the tester (mail and panel); /security unblocks"
# Runs last: it blocks the tester's address. The tester is on the internal
# network but is neither the gateway nor a fixed service address.
TIP="$(svc_ip tester)"
[ -n "$TIP" ] || fail "no tester IP"
# Policy secrets: root-only include in dovecot, unreadable by the daemon.
perm="$("${DC[@]}" exec -T dovecot stat -c '%a %U:%G' /etc/dovecot/policy.conf 2>&1)" || fail "stat policy.conf" "$perm"
[ "$perm" = "600 root:root" ] || fail "/etc/dovecot/policy.conf is $perm, want 600 root:root"
if "${DC[@]}" exec -T dovecot su -s /bin/sh dovecot -c 'cat /etc/dovecot/policy.conf' >/dev/null 2>&1; then
	fail "user dovecot can read policy.conf"
fi
# doveconf -n groups auth_policy_* settings into an "auth_policy {}" block.
conf="$("${DC[@]}" exec -T dovecot doveconf -n 2>&1 | sed -n '/^auth_policy {/,/^}/p')" || fail "doveconf -n" "$conf"
grep -qx '  server_url = http://panel:8081/auth-policy' <<<"$conf" || fail "auth_policy server_url" "$conf"
grep -qx '  reject_on_fail = no' <<<"$conf" || fail "auth_policy reject_on_fail" "$conf"
grep -qx '  hash_nonce = # hidden, use -P to show it' <<<"$conf" || fail "auth_policy hash_nonce not set" "$conf"
# The API header (token) is printed by doveconf -n, which only root can run
# with this config: the daemon user cannot, and the logs never show it.
PTOK="$("${DC[@]}" exec -T panel cat /data/agent/policy_token | tr -d '[:space:]')"
[ "${#PTOK}" = 64 ] || fail "policy token unreadable as root in the panel"
out="$("${DC[@]}" exec -T dovecot su -s /bin/sh dovecot -c 'doveconf -n' 2>&1 || true)"
if grep -qF "$PTOK" <<<"$out"; then fail "doveconf as user dovecot reveals the policy token"; fi
logs="$("${DC[@]}" logs --no-color 2>&1)"
if grep -qF "$PTOK" <<<"$logs"; then fail "the policy token appears in the container logs"; fi
# The policy endpoint answers only Dovecot's address.
code="$(t curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST -d '{"remote":"192.0.2.1"}' 'http://panel:8081/auth-policy?command=allow')"
[ "$code" = 403 ] || fail "auth-policy from the tester: HTTP $code, want 403"
rc="$(imap_rc veli@ornek.test "$VELI_PW")"
[ "$rc" = 0 ] || fail "control: correct IMAP login before the attack: curl exit $rc"
# A client retrying one stale password is not an attack: 20 times the same
# wrong password counts once.
for i in $(seq 1 20); do
	rc="$(imap_rc ayse@diger.test "stale-password")"
	[ "$rc" = 67 ] || fail "stale password attempt $i: curl exit $rc, want 67"
done
rc="$(imap_rc ayse@diger.test "$AYSE_PW")"
[ "$rc" = 0 ] || fail "20x the same wrong password blocked the tester: curl exit $rc"
for i in $(seq 1 11); do
	rc="$(imap_rc veli@ornek.test "wrong-$i")"
	[ "$rc" = 67 ] || fail "wrong IMAP login $i: curl exit $rc, want 67"
done
rc="$(imap_rc veli@ornek.test "$VELI_PW")"
[ "$rc" = 67 ] || fail "12th IMAP login with the correct password: curl exit $rc, want 67 (refused)"
logs="$("${DC[@]}" logs --no-color panel 2>&1)"
grep -qF "guard: blocked bucket=mail ip=$TIP " <<<"$logs" || fail "panel log has no mail block for $TIP" "$(tail -n 20 <<<"$logs")"
# Ruling R27: the mail block also closes panel login from that address.
code="$(login_status /tmp/cj2 admin "$ADMIN_PW")"
[ "$code" = 429 ] || fail "panel login from the blocked address: HTTP $code, want 429"
# The existing super admin session lifts it on /security.
panel_page /security
[ "$PAGE_STATUS" = 200 ] || fail "GET /security: HTTP $PAGE_STATUS" "$PAGE"
grep -qF "<code>$TIP</code>" <<<"$PAGE" || fail "/security does not list $TIP" "$PAGE"
expect_303 "POST /security/unblock" "$(panel_post /security/unblock "csrf=$SESSION_CSRF" bucket=mail "ip=$TIP")" '*/security'
panel_page /security
if grep -qF "<code>$TIP</code>" <<<"$PAGE"; then fail "$TIP still listed after unblock" "$PAGE"; fi
rc="$(imap_rc veli@ornek.test "$VELI_PW")"
[ "$rc" = 0 ] || fail "IMAP login after unblock: curl exit $rc"
# Recovery without the panel: block again, lift it with the CLI.
for i in $(seq 1 10); do imap_rc veli@ornek.test "again-$i" >/dev/null; done
rc="$(imap_rc veli@ornek.test "$VELI_PW")"
[ "$rc" = 67 ] || fail "second block: correct password accepted (curl exit $rc)"
out="$("${DC[@]}" exec -T panel mailbaa guard list 2>&1)" || fail "mailbaa guard list" "$out"
grep -qE "^mail +$TIP " <<<"$out" || fail "guard list lacks $TIP" "$out"
out="$("${DC[@]}" exec -T panel mailbaa guard unblock "$TIP" 2>&1)" || fail "mailbaa guard unblock" "$out"
grep -qF "unblocked $TIP" <<<"$out" || fail "guard unblock output" "$out"
rc="$(imap_rc veli@ornek.test "$VELI_PW")"
[ "$rc" = 0 ] || fail "IMAP login after CLI unblock: curl exit $rc"
code="$(login_status /tmp/cj2 admin "$ADMIN_PW")"
[ "$code" = 303 ] || fail "panel login after unblock: HTTP $code, want 303"
pass "tester $TIP: same wrong password 20x -> not blocked; 11 distinct wrong -> correct password refused, panel login 429; /security unblock -> IMAP and panel login work; blocked again -> 'mailbaa guard unblock' works; policy.conf 600 root, token not in logs or daemon doveconf; :8081 refuses the tester"

# ---------------------------------------------------------------------------
step "20. backups: scheduled archive from the panel; scripts/mailbaa backup -> down -v -> restore"
# The host CLI runs here on the host (Git Bash on Windows, sh on Linux) with
# this test's own project and overlay; it never touches another project.
MB_CLI=(sh scripts/mailbaa -p "$PROJECT" -f docker-compose.yml -f test/e2e/docker-compose.test.yml)
# Scheduled (panel-side) backup: "run now" writes a 0600 archive into
# mb-backup, which only the panel mounts.
SESSION_CSRF="$(panel_get /settings/backup | csrf_from)"
[ -n "$SESSION_CSRF" ] || fail "no csrf on GET /settings/backup"
res="$(panel_post /settings/backup "csrf=$SESSION_CSRF" enabled=0 enabled=1 time=03:00 keep=3)"
[ "$res" = "303 https://panel/settings/backup?saved=1" ] || fail "POST /settings/backup" "$res"
res="$(panel_post /settings/backup/run "csrf=$SESSION_CSRF")"
[ "$res" = "303 https://panel/settings/backup?ran=1" ] || fail "POST /settings/backup/run" "$res $("${DC[@]}" logs --no-color --tail 10 panel)"
out="$("${DC[@]}" exec -T panel sh -c 'stat -c "%a %u:%g %n" /data/backups /data/backups/scheduled/mailbaa-*.tar.gz' 2>&1)" ||
	fail "stat scheduled archive" "$out"
grep -qE '^700 5002:5002 /data/backups$' <<<"$out" || fail "/data/backups permissions" "$out"
grep -qE '^600 5002:[0-9]+ /data/backups/scheduled/mailbaa-[0-9TZ]+\.tar\.gz$' <<<"$out" || fail "scheduled archive permissions" "$out"
out="$("${DC[@]}" exec -T panel sh -c 'tar -tzf /data/backups/scheduled/mailbaa-*.tar.gz' 2>&1)" || fail "list scheduled archive" "$out"
[ "$(tr -d '\r' <<<"$out" | LC_ALL=C sort | tr '\n' ' ')" = "SHA256SUMS db.tar manifest mb-agent.tar mb-dkim.tar mb-panel.tar " ] ||
	fail "scheduled archive members" "$out"
for svc in postfix dovecot rspamd; do
	"${DC[@]}" exec -T "$svc" sh -c 'test ! -e /data/backups' || fail "$svc sees /data/backups"
done

# The earlier message (step 2) is in veli's INBOX before the backup.
before="$(imap_uids veli@ornek.test "$VELI_PW" "$SUBJ2")"
[ -n "${before// /}" ] || fail "step 2 message missing before the backup"
# Back up a busy server: inbound mail keeps arriving in veli's Maildir (new
# files, Dovecot index updates) while tar reads mb-vmail.
CHURN_LOG="$(mktemp)"
churn() {
	trap - ERR
	set +eE
	local i
	for i in $(seq 1 60); do
		t swaks --timeout 30 --server postfix:25 --from "churn@disari.test" --to veli@ornek.test \
			--header "Subject: churn-$RUN_ID-$i" --body "churn $i" >/dev/null 2>&1 && echo "sent $i"
		[ -e "$CHURN_LOG.stop" ] && break
	done
}
# --keep: two stand-in archives older than anything real; keeping every
# real one plus 2 prunes exactly the oldest stand-in (never a developer's
# own archives in ./backups).
mkdir -p backups
n_real="$(find backups -maxdepth 1 -name 'mailbaa-*.tar.gz' | wc -l | tr -d ' ')"
OLD1=backups/mailbaa-19990101T000000Z.tar.gz
OLD2=backups/mailbaa-19990101T000001Z.tar.gz
printf 'old\n' >"$OLD1"
printf 'old\n' >"$OLD2"
churn >"$CHURN_LOG" &
CHURN_PID=$!
sleep 3
bout="$("${MB_CLI[@]}" backup --keep "$((n_real + 2))" 2>&1)" || { touch "$CHURN_LOG.stop"; wait "$CHURN_PID" || true; fail "scripts/mailbaa backup (during deliveries)" "$bout"; }
churn_during="$(grep -c '^sent' "$CHURN_LOG" || true)"
touch "$CHURN_LOG.stop"
wait "$CHURN_PID" || true
[ "$churn_during" -ge 1 ] || fail "no message was delivered while the backup ran"
wait_mail veli@ornek.test "$VELI_PW" "churn-$RUN_ID-1" 60
BACKUP_FILE="$(sed -n 's/^Yedek hazır: \([^ ]*\) .*/\1/p' <<<"$bout" | tr -d '\r')"
[ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ] || fail "no archive reported" "$bout"
[ ! -e "$OLD1" ] && [ -f "$OLD2" ] || fail "--keep $((n_real + 2)): want only the oldest stand-in pruned" "$bout"
grep -qF "Eski yedek silindi: $OLD1" <<<"$bout" || fail "--keep: pruning not reported" "$bout"
rm -f "$OLD1" "$OLD2"
if out="$("${MB_CLI[@]}" backup --keep 0 2>&1)"; then fail "backup --keep 0 accepted" "$out"; fi
# A Plan 2 install (mail DB volume, no mb-backup/mb-agent, older panel) gets
# the first-upgrade path instead of a failed backup.
docker volume create "${PROJECT}-p2_mb-db" >/dev/null
if out="$(sh scripts/mailbaa -p "${PROJECT}-p2" -f docker-compose.yml -f test/e2e/docker-compose.test.yml backup 2>&1)"; then
	docker volume rm "${PROJECT}-p2_mb-db" >/dev/null
	fail "backup of a Plan 2 install succeeded" "$out"
fi
docker volume rm "${PROJECT}-p2_mb-db" >/dev/null
grep -qF 'git pull --ff-only' <<<"$out" && grep -qF 'docker compose up -d --build' <<<"$out" ||
	fail "Plan 2 install: no first-upgrade path" "$out"
members="$(tar -tzf "$BACKUP_FILE" | LC_ALL=C sort | tr '\n' ' ')"
[ "$members" = "SHA256SUMS db.tar manifest mb-agent.tar mb-certs.tar mb-dkim.tar mb-panel.tar mb-vmail.tar " ] ||
	fail "host archive members: $members"
# The live panel.db never goes into the archive, only its snapshot.
panel_members="$(tar -xzOf "$BACKUP_FILE" mb-panel.tar | tar -t)"
if grep -q 'panel\.db' <<<"$panel_members"; then fail "mb-panel.tar holds the live panel.db" "$panel_members"; fi
grep -qx './secret.key' <<<"$panel_members" || fail "mb-panel.tar lacks secret.key" "$panel_members"
manifest="$(tar -xzOf "$BACKUP_FILE" manifest)"
grep -qx 'hostname=mail.ornek.test' <<<"$manifest" || fail "manifest hostname" "$manifest"
if [ "$(uname -s)" = Linux ]; then
	[ "$(stat -c %a "$BACKUP_FILE")" = 600 ] || fail "archive mode $(stat -c %a "$BACKUP_FILE"), want 600"
fi
# A corrupted copy is refused before anything is stopped.
mkdir -p backups/e2e-bad
( cd backups/e2e-bad && tar -xzf "../../$BACKUP_FILE" && printf x >>manifest && tar -czf ../e2e-bad.tar.gz manifest SHA256SUMS db.tar mb-*.tar )
rm -rf backups/e2e-bad
if out="$(printf 'mail.ornek.test\n' | "${MB_CLI[@]}" restore backups/e2e-bad.tar.gz 2>&1)"; then fail "corrupted archive restored" "$out"; fi
rm -f backups/e2e-bad.tar.gz
grep -q 'sağlama toplamları tutmuyor' <<<"$out" || fail "corrupted archive: unexpected output" "$out"
[ -n "$("${DC[@]}" ps --status running -q panel)" ] || fail "panel stopped by a refused restore"
# Wrong confirmation: refused, nothing stopped.
if out="$(printf 'yanlis\n' | "${MB_CLI[@]}" restore "$BACKUP_FILE" 2>&1)"; then fail "restore without the right confirmation" "$out"; fi
[ -n "$("${DC[@]}" ps --status running -q panel)" ] || fail "panel stopped by a cancelled restore"

"${DC[@]}" down -v >/dev/null 2>&1 || fail "down -v"
if docker volume inspect "${PROJECT}_mb-vmail" >/dev/null 2>&1; then fail "mb-vmail survived down -v"; fi
rout="$(printf 'mail.ornek.test\n' | "${MB_CLI[@]}" restore "$BACKUP_FILE" 2>&1)" || fail "scripts/mailbaa restore" "$rout"
rm -f "$BACKUP_FILE"
wait_port panel 443 60
wait_port dovecot 993 60
wait_port postfix 587 60
after="$(imap_uids veli@ornek.test "$VELI_PW" "$SUBJ2")"
[ "$after" = "$before" ] || fail "after restore: step 2 message UIDs '$after', want '$before'"
# Panel DB, secret key (key check) and agent files came back together.
# The tester is a new container: a new admin session (SESSION_CSRF).
admin_login
grep -q 'key check\|key_check' <<<"$("${DC[@]}" logs --no-color panel)" && fail "panel logged a key check problem"
agent_ping_ok postfix
agent_ping_ok dovecot
# Dovecot read the restored master password at start: /me reaches ManageSieve.
res="$(me_login /tmp/mjr ali@ornek.test "$ALI_PW")"
[ "$res" = "303 https://panel/me" ] || fail "/me login after restore" "$res"
mepage="$(jar_get /tmp/mjr /me)" || fail "GET /me after restore"
if grep -q 'Otomatik yanıt hizmetine şu anda ulaşılamıyor' <<<"$mepage"; then fail "/me: ManageSieve unavailable after restore" "$("${DC[@]}" logs --no-color --tail 20 panel dovecot)"; fi
# New mail still flows.
SUBJ20="e2e-step20-$RUN_ID"
submit_ali "$SUBJ20"
[ "$SW_RC" -eq 0 ] || fail "submission after restore" "$SW_OUT"
wait_mail veli@ornek.test "$VELI_PW" "$SUBJ20" 60
rm -f "$CHURN_LOG" "$CHURN_LOG.stop"
pass "scheduled archive 600 in panel-only mb-backup; backup --keep with $churn_during deliveries running (oldest stand-in pruned); Plan 2 install -> first-upgrade path; host archive (db snapshots, no live panel.db) -> down -v -> restore: step 2 message UID $after, admin login, agents, ManageSieve, new mail"

# ---------------------------------------------------------------------------
# Own compose project; the main stack stays up (step 22 uses it).
step "21. proxy mode (test/e2e/e2e-proxy.sh)"
if ! bash test/e2e/e2e-proxy.sh; then
	fail "proxy mode scenario failed (output above)"
fi
pass "panel behind nginx: login, guard keyed on the forwarded client, autoconfig over HTTP"

# ---------------------------------------------------------------------------
step "22. everything on: idle RAM of the 6 stack containers < 700 MB"
# The stack restored in step 20, admin session from there. Every Plan 3
# feature is turned on and shown to work, then the stack idles.
# Spam map first: rspamd polls it, so it is usually live by the time the
# Junk check below runs.
set_domain "$DIGER_ID" spam_action=junk
set_domain "$ORNEK_ID" send_limit_per_hour=100
relay_set on
# Scheduled backup (restored as on; saved again so this step does not
# depend on it).
res="$(panel_post /settings/backup "csrf=$SESSION_CSRF" enabled=0 enabled=1 time=03:00 keep=3)"
[ "$res" = "303 https://panel/settings/backup?saved=1" ] || fail "POST /settings/backup" "$res"
grep -q 'name="enabled" value="1" checked' <<<"$(panel_get /settings/backup)" || fail "scheduled backup not shown as on"
# 2FA for the admin: the setup page's secret, confirmed with the current
# code; recovery codes are shown once.
page="$(panel_get /account/2fa)"
secret="$(sed -n 's#.*<code id="totp-secret">\([A-Z2-7]*\)</code>.*#\1#p' <<<"$page" | head -n1)"
[ -n "$secret" ] || fail "no TOTP secret on /account/2fa" "$page"
code="$(totp_code "$secret" 0)"
panel_page /account/2fa/enable "csrf=$SESSION_CSRF" "code=${code#* }"
[ "$PAGE_STATUS" = 200 ] && grep -q 'class="recovery-codes"' <<<"$PAGE" || fail "enable 2FA: HTTP $PAGE_STATUS" "$PAGE"
TOTP_SECRET="$secret"
# The password alone now opens only the second step, no session.
st="$(login_status /tmp/cj4 admin "$ADMIN_PW")"
[ "$st" = 303 ] || fail "password step with 2FA on: HTTP $st"
grep -q 'name="code"' <<<"$(jar_get /tmp/cj4 /login/2fa)" || fail "no code form on /login/2fa"
out="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -b /tmp/cj4 https://panel/domains/new)"
[ "$out" = "303 https://panel/login" ] || fail "password-only login opened /domains/new: $out"
admin_login # password + TOTP code
# The API key from step 18 survived the restore and still works.
code="$(t curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $API_KEY" https://panel/api/v1/domains)"
[ "$code" = 200 ] || fail "API key after restore: HTTP $code"
# Vacation on for ali; an inbound message gets a reply through the relay.
res="$(me_login /tmp/mj22 ali@ornek.test "$ALI_PW")"
[ "$res" = "303 https://panel/me" ] || fail "/me login as ali" "$res"
ME_CSRF="$(jar_get /tmp/mj22 /me | csrf_from)"
[ -n "$ME_CSRF" ] || fail "no csrf on /me"
me_vacation /tmp/mj22 "$ME_CSRF" enabled=on "subject=Tatil 22 $RUN_ID" "body=Tatildeyim."
"${DC[@]}" exec -T dovecot test -L /var/vmail/ornek.test/ali/.dovecot.sieve || fail "no active sieve script for ali"
VAC_FROM="dis22-$RUN_ID@disari.test"
sw --server postfix:25 --from "$VAC_FROM" --to ali@ornek.test --header "Subject: e2e-22-vacation-$RUN_ID" --body "22"
[ "$SW_RC" -eq 0 ] || fail "inbound mail to ali not accepted" "$SW_OUT"
sink_wait 60 "no vacation reply to $VAC_FROM" --arg to "$VAC_FROM" "$VAC_JQ"
# Submission under the send limit leaves through the relay.
SUBJR="e2e-22-relay-$RUN_ID"
submit_ali "$SUBJR" dis@uzak.test
[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 .*queued' <<<"$SW_OUT" || fail "submission with limit 100 and relay on" "$SW_OUT"
sink_wait 60 "did not receive '$SUBJR' with AUTH" --arg s "$SUBJR" "$RELAYED_JQ"
# Spam to the Junk domain is delivered into Junk (map live in rspamd).
SUBJJ="e2e-22-junk-$RUN_ID"
t0=$SECONDS
while :; do
	spam_to ayse@diger.test "$SUBJJ"
	[ "$SW_RC" -eq 0 ] && grep -qE '^<[-~] +250 ' <<<"$SW_OUT" && break
	grep -qE '^554 ' <<<"$(reply_after '[.]$')" || fail "spam to the Junk domain: unexpected reply" "$SW_OUT"
	[ $((SECONDS - t0)) -ge 120 ] && fail "spam to diger.test still rejected 120s after the change" "$SW_OUT"
	sleep 3
done
wait_mail_in ayse@diger.test "$AYSE_PW" Junk "$SUBJJ" 30
# Agents and the guard answer.
agent_ping_ok postfix
agent_ping_ok dovecot
"${DC[@]}" exec -T panel mailbaa guard list >/dev/null 2>&1 || fail "mailbaa guard list"
mem_assert_idle "all features"
echo "core (step 10): ${CORE_TOTAL} MB"
printf '%s\n' "$CORE_STATS"
pass "total ${MEM_TOTAL} MB (core ${CORE_TOTAL} MB): relay, limit 100, Junk map, 2FA login, API key, vacation reply, scheduled backup, agents, guard"

echo "ALL PASSED in $((SECONDS / 60))m$((SECONDS % 60))s"
