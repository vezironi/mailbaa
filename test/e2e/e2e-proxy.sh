#!/usr/bin/env bash
# e2e proxy mode (Plan 3, Task 9): the panel behind nginx.
#
#   bash test/e2e/e2e-proxy.sh        (from the repo root; e2e.sh runs it last)
#
# Own compose project (docker-compose.yml + docker-compose.proxy.yml +
# test/e2e/docker-compose.proxy-test.yml) with fresh volumes: panel only,
# nginx in front (TLS, X-Forwarded-For), a client container. Checks: the
# panel serves plain HTTP :8080 and nothing on 80/443; login through nginx;
# the brute-force guard blocks the client's own address (not nginx's, not a
# forged X-Forwarded-For entry); XFF from an untrusted peer is ignored; the
# autoconfig HTTP path is forwarded. Always tears down with `down -v`.
set -Eeuo pipefail

cd "$(dirname "$0")/../.."
export MSYS_NO_PATHCONV=1

PROJECT=mailbaa-e2e-proxy
export MAILBAA_SUBNET=172.31.248.0/24 MAILBAA_IP_PREFIX=172.31.248
NGINX_IP=172.31.248.50
DC=(docker compose -p "$PROJECT" -f docker-compose.yml -f docker-compose.proxy.yml -f test/e2e/docker-compose.proxy-test.yml)
ADMIN_PW='Admin-proxy-Pass1'
FORGED=203.0.113.99
STEP="setup"

cleanup() {
	local rc=$?
	trap - ERR
	echo "--- proxy teardown (down -v)"
	"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	exit "$rc"
}
trap cleanup EXIT

fail() {
	trap - ERR
	echo "FAIL: proxy: $STEP: $1" >&2
	[ -n "${2:-}" ] && printf -- '---- output ----\n%s\n' "$2" >&2
	echo "---- docker compose logs --tail 40 ----" >&2
	"${DC[@]}" logs --no-color --tail 40 panel e2e-nginx >&2 || true
	exit 1
}
trap 'fail "unexpected command failure at line $LINENO"' ERR

step() { STEP="$1"; echo "=== proxy: $STEP"; }
pass() { echo "PASS: proxy: $STEP${1:+ ($1)}"; }
c() { "${DC[@]}" exec -T e2e-client "$@"; }
csrf_from() { sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -n1; }
# via_nginx PATH [curl args...]: through nginx (TLS), cookie jar /tmp/pj.
via_nginx() {
	local path="$1"
	shift
	c curl -sk --max-time 20 -c /tmp/pj -b /tmp/pj "$@" "https://e2e-nginx$path"
}
# login_status JAR USER PASS [curl args...] -> HTTP status of POST /login via nginx
login_status() {
	local jar="$1" user="$2" pw="$3" tok
	shift 3
	tok="$(c curl -sk --max-time 20 -c "$jar" -b "$jar" "$@" https://e2e-nginx/login | csrf_from)"
	c curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" "$@" \
		--data-urlencode "csrf=$tok" --data-urlencode "username=$user" --data-urlencode "password=$pw" \
		https://e2e-nginx/login
}

step "stack up (panel in proxy mode)"
"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${DC[@]}" up -d --build panel e2e-client >/dev/null 2>&1 || fail "compose up" "$("${DC[@]}" up -d --build panel e2e-client 2>&1 | tail -30)"
deadline=$((SECONDS + 120))
until "${DC[@]}" exec -T panel mailbaa health >/dev/null 2>&1; do
	[ "$SECONDS" -ge "$deadline" ] && fail "panel not healthy (mailbaa health on :8080) after 120s"
	sleep 2
done
logs="$("${DC[@]}" logs --no-color panel)"
grep -q "proxy mode, plain HTTP; X-Forwarded-For trusted from $NGINX_IP/32" <<<"$logs" || fail "no proxy mode start line" "$logs"
"${DC[@]}" up -d e2e-nginx >/dev/null 2>&1 || fail "nginx up" "$("${DC[@]}" up -d e2e-nginx 2>&1)"
deadline=$((SECONDS + 60))
until c curl -sk --max-time 5 -o /dev/null https://e2e-nginx/login 2>/dev/null; do
	[ "$SECONDS" -ge "$deadline" ] && fail "nginx not answering after 60s"
	sleep 1
done
# Nothing on 80/443 in the panel container.
for p in 80 443; do
	if c bash -c "exec 3<>/dev/tcp/panel/$p" 2>/dev/null; then fail "panel listens on $p in proxy mode"; fi
done
pass "panel :8080 only, nginx in front"

step "login through nginx"
out="$(printf '%s\n' "$ADMIN_PW" | "${DC[@]}" exec -T panel mailbaa admin create -username admin -password-stdin -role super 2>&1)" ||
	fail "admin create" "$out"
st="$(login_status /tmp/pj admin "$ADMIN_PW")"
[ "$st" = 303 ] || fail "admin login via nginx: $st"
page="$(via_nginx /settings)"
grep -q 'action="/settings/proxy-cert"' <<<"$page" || fail "/settings has no proxy certificate section" "$page"
grep -q 'Postfix ve Dovecot şu an kendinden imzalı' <<<"$page" || fail "/settings: no self-signed certificate warning" "$page"
pass "admin session over https://e2e-nginx; proxy certificate section and self-signed warning shown"

step "guard sees the client, not nginx"
client_ip="$(c hostname -i | awk '{print $1}')"
[ -n "$client_ip" ] || fail "client address unknown"
# A forged X-Forwarded-For entry: nginx appends the real client, the panel
# takes the right-most untrusted address.
for _ in $(seq 1 10); do
	st="$(login_status /tmp/bad nobody wrong-password -H "X-Forwarded-For: $FORGED")"
	[ "$st" = 200 ] || [ "$st" = 401 ] || [ "$st" = 429 ] || fail "failed login answered $st"
done
st="$(login_status /tmp/bad nobody wrong-password -H "X-Forwarded-For: $FORGED")"
[ "$st" = 429 ] || fail "11th failed login via nginx: $st, want 429"
list="$("${DC[@]}" exec -T panel mailbaa guard list 2>&1)" || fail "guard list" "$list"
grep -q "^login *$client_ip " <<<"$list" || fail "client $client_ip not blocked in bucket login" "$list"
if grep -q "$NGINX_IP\|$FORGED" <<<"$list"; then fail "nginx or the forged address was blocked" "$list"; fi
sec="$(via_nginx /security)"
grep -q "$client_ip" <<<"$sec" || fail "/security does not show $client_ip" "$sec"
pass "10 failures from $client_ip via nginx -> 429 and a login block on $client_ip; nginx ($NGINX_IP) and forged $FORGED untouched"

step "XFF from an untrusted peer is ignored"
"${DC[@]}" exec -T panel mailbaa guard unblock all >/dev/null
# Plain HTTP straight to the panel: curl keeps no Secure cookie over http,
# so the login form's cookie is passed by hand.
hdrs="$(c curl -s --max-time 20 -D - -o /tmp/direct.html http://panel:8080/login | tr -d '\r')"
cookie="$(sed -n 's/^[Ss]et-[Cc]ookie: *\([^;]*\);.*/\1/p' <<<"$hdrs" | head -n1)"
tok="$(c cat /tmp/direct.html | csrf_from)"
[ -n "$cookie" ] && [ -n "$tok" ] || fail "direct login form: no cookie or CSRF token" "$hdrs"
for _ in $(seq 1 10); do
	st="$(c curl -s --max-time 20 -o /dev/null -w '%{http_code}' -H "Cookie: $cookie" -H "X-Forwarded-For: $FORGED" \
		--data-urlencode "csrf=$tok" --data-urlencode "username=nobody" --data-urlencode "password=wrong-password" \
		http://panel:8080/login)"
	[ "$st" = 200 ] || [ "$st" = 401 ] || [ "$st" = 429 ] || fail "direct failed login answered $st"
done
list="$("${DC[@]}" exec -T panel mailbaa guard list 2>&1)" || fail "guard list" "$list"
grep -q "^login *$client_ip " <<<"$list" || fail "direct failures not counted on $client_ip" "$list"
if grep -q "$FORGED" <<<"$list"; then fail "forged X-Forwarded-For believed from an untrusted peer" "$list"; fi
pass "direct to panel:8080 with a forged X-Forwarded-For: counted on $client_ip"

step "malformed X-Forwarded-For is still blocked"
"${DC[@]}" exec -T panel mailbaa guard unblock all >/dev/null
# Garbage left of the client (nginx appends the client): ignored.
for _ in $(seq 1 10); do
	st="$(login_status /tmp/bad2 nobody wrong-password -H "X-Forwarded-For: x, , not-an-ip")"
	[ "$st" = 200 ] || [ "$st" = 401 ] || [ "$st" = 429 ] || fail "failed login answered $st"
done
list="$("${DC[@]}" exec -T panel mailbaa guard list 2>&1)" || fail "guard list" "$list"
grep -q "^login *$client_ip " <<<"$list" || fail "garbage-left XFF: client $client_ip not blocked" "$list"
"${DC[@]}" exec -T panel mailbaa guard unblock all >/dev/null
# Garbage as the only element (a proxy that passes the header through):
# counted on the invalid-xff address 100::, never on the exempt proxy.
for _ in $(seq 1 10); do
	st="$(login_status /tmp/bad3 nobody wrong-password -H 'Host: passthru.test' -H "X-Forwarded-For: x")"
	[ "$st" = 200 ] || [ "$st" = 401 ] || [ "$st" = 429 ] || fail "failed login (passthru) answered $st"
done
st="$(login_status /tmp/bad3 nobody wrong-password -H 'Host: passthru.test' -H "X-Forwarded-For: also-garbage")"
[ "$st" = 429 ] || fail "11th failed login with a malformed X-Forwarded-For: $st, want 429"
list="$("${DC[@]}" exec -T panel mailbaa guard list 2>&1)" || fail "guard list" "$list"
grep -q "^login *100::/64 " <<<"$list" || fail "malformed XFF not blocked as 100::/64 (invalid-xff)" "$list"
if grep -q "$NGINX_IP" <<<"$list"; then fail "nginx was blocked" "$list"; fi
grep -q "invalid-xff" <<<"$("${DC[@]}" logs --no-color panel)" || fail "no invalid-xff log line"
st="$(login_status /tmp/ok admin "$ADMIN_PW")"
[ "$st" = 303 ] || fail "well-formed client refused while invalid-xff is blocked: $st"
pass "garbage left of the client ignored; a malformed XFF is blocked as 100::/64 after 10 failures; nginx and real clients unaffected"

step "plain HTTP via nginx: autoconfig only"
"${DC[@]}" exec -T panel mailbaa guard unblock all >/dev/null
st="$(c curl -s --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: autoconfig.yok.test' \
	'http://e2e-nginx/mail/config-v1.1.xml?emailaddress=a@yok.test')"
[ "$st" = "404 " ] || fail "autoconfig via nginx:80: '$st', want '404 ' (panel's unknown-domain answer, no redirect)"
st="$(c curl -s --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: autoconfig.yok.test' http://e2e-nginx/login)"
[ "$st" = "301 https://autoconfig.yok.test/login" ] || fail "http /login via nginx:80: '$st', want a 301 to https"
# A port-80 site that forwards everything: the panel redirects itself.
st="$(c curl -s --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: naive.test' http://e2e-nginx/login)"
[ "$st" = "308 https://mail.ornek.test/login" ] || fail "http /login through a forward-all port-80 site: '$st', want the panel's 308"
st="$(c curl -s --max-time 20 -o /dev/null -w '%{http_code}' -H 'Host: naive.test' 'http://e2e-nginx/mail/config-v1.1.xml?emailaddress=a@yok.test')"
[ "$st" = 404 ] || fail "autoconfig through a forward-all port-80 site: $st, want 404"
pass "autoconfig forwarded (404 unknown domain); /login -> https (nginx 301; panel 308 when nginx forwards everything)"

echo "PROXY PASSED"
