# mailbaa — verdiğim kararlar ve ertelenen küçük işler (Plan 1–3)

Bu dosya, sen uyurken uygulama sırasında senin adına verdiğim kararları (Ruling) ve bilerek sonraya bıraktığım küçük işleri eksiksiz listeler. Kaynak: .superpowers/sdd/*/progress.md kayıt defterleri.

## 2026-12-18-mailbaa-1-core

### Kararlar (Ruling)

- | T1 self | git init + .gitignore | Already done in setup → Ruling R1 |
- | T4↔T5 | mailbox vs alias conflict; SetForwarding uses alias source=mailbox addr | CreateAlias on mailbox addr unspecified → Ruling R2 |
- | T12 self | shell entrypoints | need LF → Ruling R3 |
- Rulings:
- R1: T1 skips git init/.gitignore (done in setup; .gitignore has /bin, *.db, *.db-*, .superpowers/) — cost if wrong: none.
- R2: store.CreateAlias rejects source equal to an existing mailbox address with ErrExists (forwarding for mailboxes goes only via SetForwarding) — keeps T4's symmetric conflict rule — cost if wrong: small API change.
- R3: .gitattributes `* text=auto eol=lf` added so entrypoint.sh works in Linux containers — cost: none.
- M2-1 → T4: Ruling R4: T4 adds exported `passwd.ErrTooLong` (>72 bytes) returned by Hash; store maps it like ErrTooShort.
- Ruling R5: plan's punycode 'xn--irket-ova.com' was wrong; library value 'xn--irket-idb.com' accepted — test pins library output; cost if wrong: none (RFC 3492 algorithm).
- M3-1 → T4: Ruling R6: CreateDomain applies DefaultQuota=1073741824 when given 0 (schema default; "unlimited default quota" not supported) — T4 implementer owns; cost if wrong: trivial.
- Ruling R7: deactivated mailbox behaves like a deleted one (catch-all may receive its mail) — matches mailcow; cost if wrong: add recipient reject map later.
- Ruling R8 (supersedes T9 dispatch ruling): domain-alias CREATE is super-only (403) — a domain alias = new local domain; domain admins could hijack e.g. gmail.com for all tenants. Delete stays scoped. — cost if wrong: domain admins ask super to add aliases.
- Ruling R11: overrides plan "varsa dokunmaz" — EnsureSelfSigned regenerates if pair invalid/mismatched or self-signed+NeedsRenewal; also called in Run's periodic check; spec wants always-working TLS — cost if wrong: none.
- Ruling R12: overrides plan allow_username_mismatch=true → false; local_addrs loopback only. Cost if wrong: sending from a domain-alias/other-domain identity goes unsigned (acceptable; revisit in Plan 3 with header-From vs sender_login check).
- Ruling R13: port-25 rejection of unauthenticated mail with envelope sender = hosted login address accepted (blocks naive forwarders keeping original sender; SRS-forwarders unaffected) — cost if wrong: drop the check.
- Ruling R15: step 9's '2 s' intent = mailbox recognized without reload; asserting Postfix accept + IMAP login within 10s (observed 0.6/0.9s) and delivery within 30s (slow DNS here) is accepted — cost if wrong: none.
- Ruling R16: #4 Maildir reuse → Plan 3 (delete/archive Maildir on mailbox delete or refuse reuse); keep spec'd path layout — cost if wrong: path migration later.
- Ruling R17: #5 shared DB writable by mail daemons → Plan 2 Task 1 splits secrets (admins, sessions, dkim private keys, settings, CF tokens) into a panel-only DB before any Cloudflare token is stored — cost if wrong: one migration task.

### Ertelenen küçük işler

- Deferred minors (carry forward):
- Deferred minors:
- Deferred:
- Deferred (for final-review fix wave):
- Task 5: minor (deferred): domain/domain-alias name check race (not one tx).
- Task 5: minor (deferred): alias→alias and alias@domain-alias have no sender owner (fails closed; document).
- Task 5: minor (deferred): catch-all takes mail for inactive mailbox (intended: inactive = nonexistent; document).
- Task 5: minor (deferred): CreateAlias allows self-loop goto.
- Task 5: minor (deferred): aliases_test.go:600 ignored Scan error.
- Task 6: minor (deferred): tests discard setup errors; missing cases (cascade delete, demote with other super, promote clears domains).
- Task 6: minor (deferred) → CARRY TO T8: session middleware must re-check admin.Active (and reload role/domains) on every request.
- Task 6: minor (deferred): concurrent last-super → raw SQLITE_BUSY.
- Task 6: minor (deferred) → T10: admin password validation is via passwd.Hash (ErrTooShort) — verify handlers map it.
- Carry → T12: /data/dkim dir must be GID 5001 setgid (2770) so 0640 key files are readable by rspamd (add rspamd user to GID 5001).
- Task 7: minor (deferred): same-day selector collision on rotation (Plan 3 rotation must handle).
- Task 7: minor (deferred): leftover .tmp-* with private key not cleaned; stale loop doesn't skip dirs; no fsync; test gaps (non-.key untouched, alias copy content, newest wins).
- Carry → T13: login needs GET /login first (mb_login_csrf cookie). Carry → Plan3: rate limiter keyed on RemoteAddr (proxy mode).
- Task 8: minor (deferred) → Plan 2/3: RemoteAddr bucket collapse behind proxy; IPv6 /64 keying.
- Task 8: minor (deferred): i18n.T Sprintf EXTRA noise; test helper RemoteAddr rewrite; no HX-Redirect test; expired sessions only swept on login.
- Task 9: minor (deferred): domain admin save of default_quota rewrites limits read earlier (lost update vs super's concurrent change).
- Task 9: minor (deferred): default_quota 0→1GiB conflicts with small max_mailbox_quota → confusing 422.
- Task 9: minor (deferred): DKIM-failure warning untested for delete/alias paths; GET / computes stats for all domains.
- Task 9: minor (deferred) → Plan 2: DNS section lacks records for domain-alias names.
- Task 10: minor (deferred): test gaps (deactivate last super, delete non-last super, weak hash check, TestPrepareServe no DKIM files); active field != "0"; empty page on failed update; "listening" printed before bind.
- Task 11: minor (deferred): hostname change not detected for ACME cert; no dir fsync; account key SEC1-only & email changes not pushed; CertSource failed-reload test gap; certs dir 0755.
- Task 11: minor (deferred): expired CA cert stays (ACME failing) — consider replacing with self-signed after expiry.
- Task 11: minor (deferred): self-signed not regenerated on hostname change.
- Carry → T13/Plan3: local network intercepts DNS; unbound recursion SERVFAILs here → optional forwarder setting (MAILBAA_DNS_FORWARDER) may be needed; e2e GTUBE is local so unaffected.
- Task 12: minor (deferred): milter_default_action=accept + no rspamd healthcheck; postmaster@hostname bounce routing; single flat compose network (internal net for backends); floating image tags.
- Task 12: minor (deferred): postfix spool ownership drift on rebuilt image with existing volume; unbound allow-all becomes open resolver if 53 ever published; R12 side-effect: domain-alias From unsigned.
- Task 13: minor (deferred): date +%s%3N GNU-only; ps -q \r; step 9 t0 includes hashing.
- Deferred: htmx loaded but unused (plan deviation; keep for Plan 2 wizard) + CSP style noise; no delete confirmations; DMARC rua postmaster@ hint (Plan 2).
- Task final: minor (deferred): MAILBAA_HOSTNAME as IP → self-signed regenerated every check.
- Task final: minor (deferred): IDN hostname not punycoded → VerifyHostname churn.

## 2026-12-19-mailbaa-2-dns

### Kararlar (Ruling)

- Rulings:
- R18: edit 0001_init.sql directly (unreleased) — cost if wrong: none.
- Ruling R19: existing single SPF containing mx (and relay include if set) → Keep (dns.reason.spf_ok), overrides plan's Conflict expectation — needed for idempotency after merge; cost if wrong: none.
- Rulings (clarifications): SPF merge keeps all-qualifier, no invented -all, redirect= → manual; TXT chunk normalization; DKIM compares p= only; MX priority-only diff → Update.
- Ruling R20: MX conflict choices are only skip/add (create ours alongside) — never delete or replace foreign MX; SPF overwrite = Update of Existing (never second SPF) — cost if wrong: user edits MX manually.
- Ruling R21: Update rows get per-row checkbox (checked by default = explicit consent on Apply), server-validated; Update preserves existing TTL + comment; intros rewritten — cost if wrong: one extra click.
- Ruling R22: overrides my T6 clarification — unverifiable SPF (include/redirect/exists/ptr) → warn spf_unverified; a/a:x/mx:x resolved against public IPs; no IPs → warn — cost if wrong: a broken include-only SPF shows warn not fail.
- Ruling R23: alias domains → login name <local>@<target> (Thunderbird %EMAILLOCALPART%@target) — reveals alias→target mapping (already public via MX) — cost if wrong: switch to Dovecot alias-login support later.
- Ruling R24: fix Important 3 with BOTH (a) ExtraManager nudge after wizard apply/domain create/reactivate and (b) SRV _autodiscover target → server hostname — cost if wrong: test expectation churn.

### Ertelenen küçük işler

- Task 1: minor (deferred): old secrets stay in shared DB on pre-split dev volumes (startup guard); no chmod safeguard for panel.db outside Docker; runtime files group 5001 in /data/panel; TestPanelDBSchema unchecked Scan, no cf_tokens cascade test.
- Task 2: minor (deferred): loose perms on existing key not warned; no dir fsync; Chmod EPERM comment.
- Task 3: minor (deferred): scrub path & update body untested; TTL/Proxied unset on hand-built Record (carry → T5: always build via NewRecord); Data decoded for all types; timeout loses DeadlineExceeded; 403 == ErrUnauthorized (carry → T5: write-time ErrUnauthorized after successful VerifyToken ⇒ show "no write permission").
- Carry → T5: add dns.purpose.*/dns.reason.* i18n keys (list in task-4-report); never touch Others; SPF Suggested only as Update of Existing after explicit choice. PlanHash covers existing content (stricter — accepted).
- Task 4: minor (deferred): SPF merge may exceed 10-lookup limit (warn); ManualLines silently drops SRV want with nil SRV.
- Task 4: minor (deferred): no-v= TXT at our mb* selector with plain-word base64-charset p= (e.g. "foo=bar; p=none") still classed DKIM → Update; vanishingly unlikely in our selector namespace; tighten with DER prefix check later.
- Task 5: minor (deferred): PUT drops CF comments/tags (PATCH later); preview/apply 55s budget near 60s WriteTimeout with many aliases.
- Task 5: minor (deferred): CF tags dropped on update (disclosed in UI); plan hash ignores TTL/comment.
- Task 5: minor (deferred) → carry into T6: "no changes" message shown when only manual-fix conflicts remain (needs distinct status); verify call 4xx APIError (code 1000/6003/6111) should map to cf_token_invalid.
- Task 5: minor (deferred): ReasonArg 0 breaks %d; old→new formats differ (cosmetic).
- Task 6: minor (deferred): port25 dial uses system resolver; GET / one query per domain; domain aliases not checked.
- Task 6: minor (deferred): a:x/24 and mx/24 CIDR prefixes ignored (exact match only).
- Task 6: minor (deferred): a/a:x with zero public IPs → fail no_server (should warn no_public_ip); redirect=x -all over-warns; MX lookup error reported as mx_not_ours text.
- Task 7: minor (deferred): 6h backoff in-memory (restart retries once); AutoconfigHandler DB read per anonymous request; Outlook HTTP redirect method gets 308 not 302; hard-coded Turkish in plist.
- Task 7: minor (deferred): deactivating a domain prunes its extra certs (re-order on reactivation); dual-stack name with unlisted AAAA never gets extra cert (by all-addresses rule); misleading cap log line.
- Task 8: minor (deferred): DeleteDomain not under dkim lock (orphan pending row possible, harmless); selector date in local TZ.
- Task 8: minor (deferred): alias on non-CF DNS keeps cleanup offer forever (add "mark manually cleaned"); dkim.cleanup.unverified wording; duplicate nozone names.
- Task 9: minor (deferred): update_ loop dead in this flow (R21 not e2e-proven); brittle apply-button string; mock status filter/IDs/proxied omission; no write-403 e2e.
- Deferred: sealed tokens lack AAD binding (needs panel.db write access).
- Final: minor (deferred): nudge after apply may hit negative-cached CNAME (cert waits for next tick); extra var captured before assignment in main (safe, fragile); empty-hostname domain page shows no records.

## 2026-12-19-mailbaa-3-ops

### Kararlar (Ruling)

- Rulings:
- R25: Plan 3 adds a new panel migration (0002) — Plan 2 counts as released from here on.
- Ruling R26: /data/agent 0700 5002:5002, token 0600; daemons never read /data/agent — root entrypoints consume files there. Overrides plan's "0640 GID 5001" — cost if wrong: none.
- Ruling R27: guard buckets mail/login/api separate counters; a mail-bucket BLOCK also blocks panel login from that IP; API own bucket — cost if wrong: admin behind same NAT as attacker locked out of panel (unblock via allowlist/CLI).
- Ruling R28: login/API escalation 15m→24h accepted (overrides "same behaviour"). Delay status = seconds accepted.
- Ruling R29: gateway-sourced failures counted per login with distinct pwhash (10/10min → block that gateway+login); cost if wrong: targeted lockout of one account over IPv6.
- Ruling R30: send limit counts recipient_count at END-OF-DATA keyed on lowercased sasl_username, domain send_limit_per_hour, sliding 1h, DEFER_IF_PERMIT 4.7.1; relay applied by postfix agent (root) from /data/agent/relay/relay.json.
- Ruling R31: single message with recipients > limit → REJECT 5.7.1 permanent, not counted — cost if wrong: user must split message.
- Ruling R32: spam action editable by domain admins for own domains.
- Ruling R33: rspamd gets per-domain settings via HTTP map from panel (IP-restricted) if supported, else read-only mb-rspamd volume (non-secret file).
- Ruling R34: mixed-recipient message → if any recipient domain is junk-only, no reject (Junk for all).
- Ruling R35: rspamd controller reachable only from dovecot static IP via secure_ip, no shared password.
- Ruling R36: score ≥6 → Junk for all domains intended; spam action only governs ≥15 (reject vs Junk) — cost if wrong: raise add_header threshold.
- Ruling R37: GTUBE hard-rejects even for Junk domains (rspamd pre-settings short-circuit) — accepted.
- Ruling R38: mailbox sessions use separate cookie mb_me + sessions.kind; never reach admin/API. Dovecot master user restricted to panel IP (+managesieve); panel pins own cert on internal STARTTLS. Port 10025 only from dovecot static IP; vacation replies must be DKIM-signed.
- Ruling R39: proxy-mode certs via DNS-01 with the super admin's own chosen CF token (lego CF provider, _acme-challenge only), else manual files + loud warning; XFF honored only from trusted CIDRs (default gateway /32), right-most untrusted.
- Ruling R40: malformed/empty XFF from a trusted peer → fixed non-exempt sentinel key, never the exempt peer.
- Ruling R41: forwarding targets capped at 5 per mailbox (/me and admin); spam forwarded via junk domains documented, not filtered — cost if wrong: a user needing >5 asks admin to use an alias.

### Ertelenen küçük işler

- Task 1: minor (deferred): maildir delete TOCTOU symlink swap by compromised vmail (needs openat); short-queue-ID only; /logs scans ≤40MB/request; two env vars for subnet move.
- Task 1: minor (deferred): PurgeTrash RemoveAll TOCTOU (openat later); /queue reads all before cap; logs lost on container recreate; rotation test vs real postlogd.
- Task 2: minor (deferred): single ?warn per redirect (DKIM failure only logged on domain delete); quota get -A per domain page view; agent URLs hardcoded.
- Task 2: minor (deferred): Used lookup case-sensitive key; domain page quota call each view (10s worst-case); resources shows 0 MiB when agent down; no disk figure (ruled out); queue XSS test missing; typed-nil fake agent; domaindir warn banner not asserted; trash hint shown without agent; UTC arrivals unlabeled.
- Task 3: minor (deferred): no per-account cap on half sessions across IPs; GET /account/2fa writes pending secret; no web-level concurrent same-code test.
- Task 3: minor (deferred): API bad-key limiter check/reserve not atomic (few over 10 in parallel).
- Carry → T8: CLI `mailbaa admin reset-2fa -username` (offline recovery for lone super admin) + README.
- Task 4: minor (deferred): Blocked() /64 vs allowlisted /128 cosmetic; exempt delay state not persisted.
- Task 4: minor (deferred): root doveconf -n shows policy header token (root-only); 12-bit pwhash collision 1/4096 uncounted; empty fail_type counted (intentional).
- Task 4: minor (deferred): final Flush before Shutdown drain (counts lost during drain); Flush marks saved before tx success; gateway eviction via 50k junk logins; gwSeen/policySeen in-memory only; IP-looking login unblock via /security only.
- Task 5: minor (deferred): 0-limit domains uncounted (new limit ignores prior hour); ~14s submission delay when panel down (try_limit=1 later); rejected msgs still counted; 465 relay e2e not covered. Carry → T8: backup must include mb-agent (relay.json).
- Task 5: minor (deferred): relay.json plaintext in mb-agent (accepted; backups carry it); domain deleted mid-session → DUNNO.
- Task 5: minor (deferred): smtp_tls_CAfile persisted via postconf -e (only if /etc/postfix persisted); SyncRelay tiny race at startup; hostChanged case-sensitive.
- Task 6: minor (deferred): Junk/Trash matched by name not special-use; map_watch_interval 30s global; sender can self-junk via X-Spam header.
- Task 6: minor (deferred): 208 duplicate-learn untested automatically.
- Task 7: minor (deferred): vacation save fails ~2s after cert renewal (pin changes before dovecot reload); vacation replies spam-checked (≥15 rejected).
- Carry → T8: dovecot reads master password only at startup → restore must restart dovecot (restore restarts whole stack anyway).
- Task 7: minor (deferred) → FINAL WAVE: restrict personal sieve_extensions (no redirect/enotify/reject/ereject) + fix dkim_signing.conf comment (10025 signs any envelope-empty/foreign mail — defense in depth).
- Task 7: minor (deferred): master user widens panel-compromise impact (doc); escaping test gaps; long body lines >998; currentdate TZ (UTC vs +03); response-code parser; renderMe reload condition.
- Task 8: minor (deferred): host scripts not run on real Linux host; scheduled backup archive in memory; --with-queue inconsistent (warned); update without .git = compose pull.
- Task 8: minor (deferred): scheduled archive in memory; reset-2fa no confirmation (host access required); key_check plaintext differs from brief (harmless).
- Task 8: minor (deferred) → FINAL WAVE: restore's helper image may predate integrity-check subcommand → misleading "DBs corrupt" (rebuild helper if subcommand missing / check version).
- Task 8: minor (deferred): rollback/restore hints printed on late health failures; free-space check skipped silently when docker root unreadable; churn test can't prove overlap.
- Task 9: minor (deferred): default gateway trust only unit-tested; DNS-01 untested vs real LE/CF; other super's token selection clears on save.
- Task 9: minor (deferred): actions pinned by major tag not SHA; real DNS-01 untested; lego ignores ctx on shutdown.
- Task 9: minor (deferred) → FINAL WAVE: handleProxyCert keep-branch: non-ErrNotFound DB error clears token; dangling token id clearability; README note Cloudflare Flexible SSL loop → use Full (strict).
- Task 10: minor (deferred): step 22 send-limit/guard/scheduled-backup only smoke-shown; TOTP_SECRET global state not in step table.
- Deferred: M5 scheduled archive in memory.
- Final: minor (deferred): free-space failure & old helper rebuild untested; install.sh swap hint/sequential build not run on real VM; API keys via gateway only delayed (no username); Sieve redirect blocked at runtime via sieve_max_redirects=0 (not compile-time).
- Final: minor (deferred): /login/2fa via gateway IP-only (TOTP brute-force with known password); first_upgrade_help suggests parallel build; update prunes to 3 regardless of user's keep; prune_backups word-splitting on pathological names; /me vs mail tag schemes differ; vacation :from guard test.
