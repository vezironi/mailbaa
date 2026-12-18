# mailbaa Plan 3 — İşletim (kurulum, güncelleme, yedek, relay, kuyruk/log, 2FA, koruma, self-servis) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** mailbaa'yı gerçek bir VPS'te tek komutla kurulup güncellenebilen, yedeklenebilen, kaba kuvvete karşı korunan, kuyruk/log görülebilen, gönderim limiti ve relay destekli, posta kullanıcılarının kendi şifre/yönlendirme/otomatik yanıtlarını yönettiği bir ürüne çevirmek.

**Architecture:** Panel posta konteynerlerine Docker socket olmadan, iç ağda çalışan küçük bir ajan (`mailbaa-agent`, aynı Go modülünden ikinci binary) üzerinden erişir: Postfix ve Dovecot konteynerlerinde çalışır, paylaşılan bir token ile kimlik doğrular, yalnızca sabit bir komut kümesi sunar (kuyruk, log, reload, Maildir silme, kota). Kaba kuvvet koruması Dovecot'un `auth_policy` HTTP arayüzüyle panelde yapılır (Postfix SASL de Dovecot üzerinden geçtiği için ikisini de kapsar). Gönderim limiti Postfix policy delegation ile panelde uygulanır. Sieve (yönlendirme/otomatik yanıt) panelden ManageSieve ile Dovecot master kullanıcısı üzerinden yazılır.

**Tech Stack:** Go 1.27 (mevcut paketler), Postfix `check_policy_service`, Dovecot 2.4 `auth_policy_server_url`, Dovecot master passdb + Pigeonhole ManageSieve, `pquerna/otp` yerine kendi TOTP (RFC 6238, stdlib `crypto/hmac`), POSIX sh betikleri (host tarafı), GitHub Actions (yalnızca workflow dosyası; push yok).

**Spec:** `docs/superpowers/specs/2026-12-18-mailbaa-design.md` (§8.1 kuyruk/log/kaynak, §8.4 2FA/self-servis/kaba kuvvet/API anahtarı, §8.5 spam, §9 kurulum/güncelleme/yedek, §5 relay, §7.5 proxy modu, §10 CI)
**Önceki planlar:** Plan 1 (`mailbaa-1-core`), Plan 2 (`mailbaa-2-dns`); bu plan `mailbaa-3-ops` dalında, Plan 2'nin üstünde.

## Global Constraints

- Docker socket hiçbir konteynere mount edilmez.
- Ajan yalnızca compose iç ağında dinler (port 8700, publish edilmez); her istek `Authorization: Bearer <agent token>` ister; token `/data/agent/token` (32 bayt hex, panel üretir, `0640`, GID 5001, volume `mb-agent` yalnızca panel/postfix/dovecot'ta). Ajan rastgele komut çalıştırmaz; her uç nokta sabit bir argv ile `exec.Command` kullanır, kullanıcı girdisi yalnızca doğrulanmış argüman olarak geçer.
- İç ağ sabit alt ağ: varsayılan `172.31.250.0/24` (`MAILBAA_SUBNET` ile değiştirilebilir); Dovecot sabit `.10`, panel `.20`. Bu adresler yalnızca iç hizmet izinleri için kullanılır; port 25'te `permit_mynetworks` asla yoktur.
- Yeni iç panel dinleyicisi `:8081` (publish edilmez): `/auth-policy` (Dovecot) ve Postfix policy (`:10031` TCP) yalnızca iç ağdan.
- Gizli değerler (relay şifresi, TOTP sırları, API anahtarları, Dovecot master şifresi) panel DB'de `secret.Seal` ile şifreli; API anahtarları yalnızca SHA-256 özetiyle saklanır.
- Host betikleri POSIX `sh`, `set -eu`; Debian/Ubuntu hedefli; root gerektiren adımlar açıkça söylenir.
- Kullanıcıya dönük metinler Türkçe, i18n (`tr`).
- Plan 1/2 kuralları geçerli (izinler, kapsam 404, CSRF, LF, `go test ./...` + `bash test/e2e/e2e.sh` yeşil).

## Review Focus

1. **Ajan uç noktasına yol enjeksiyonu** (`../`, mutlak yol, NUL) Maildir silmede → yalnızca `/var/vmail/<punycode-domain>/<local>` biçimi kabul, ret testi → Task 1.
2. **Kaba kuvvet engeli Docker geçidi IP'si** (userland proxy) → tüm istemcileri aynı IP'de toplar; engel geçit IP'sini kilitlememeli: geçit IP'si için engel yerine yalnızca gecikme → Task 4 testi.
3. **Gönderim limiti panel kapalıyken** → Postfix policy zaman aşımında `DUNNO` (posta durmaz), log yazılır → Task 5 testi.
4. **TOTP saat kayması** ±1 adım kabul, aynı kod iki kez kullanılamaz → Task 3 testi.
5. **Yedekten geri yükleme sonrası** `secret.key` ile panel.db eşleşmeli; eşleşmezse panel açılışta açık hata verir → Task 8 testi.

---

### Task 1: mailbaa-agent ve iç ağ

**Files:** Create `cmd/mailbaa-agent/main.go`, `internal/agent/{server.go,postfix.go,dovecot.go,client.go}`; Modify `docker/postfix/{Dockerfile,entrypoint.sh,main.cf}`, `docker/dovecot/{Dockerfile,entrypoint.sh,dovecot.conf}`, `docker/panel/*`, `docker-compose.yml`, `cmd/mailbaa/main.go` (token üretimi); Test `internal/agent/*_test.go`.

**Interfaces:**
- `mailbaa-agent -role postfix|dovecot -listen :8700 -token-file /data/agent/token`.
- Postfix rolü: `GET /queue` (`postqueue -j` → JSON dizi: id, sender, recipients, size, arrival, reason), `POST /queue/flush`, `POST /queue/{id}/delete` (id `^[0-9A-F]{6,20}$`), `POST /queue/{id}/requeue`, `GET /logs?lines=N&grep=S` (`maillog_file = /var/log/postfix/postfix.log`, N ≤ 2000, `grep` sabit metin, regex değil), `POST /reload`.
- Dovecot rolü: `GET /logs` (aynı), `GET /quota` (`doveadm -f json quota get -A` → adres, bayt, limit), `POST /maildir/delete` gövdesi `{domain, local}`: doğrulama `store.NormalizeDomain`/`ParseAddress` eşdeğeri (ajan store'u import etmez; `internal/addr` paylaşılan küçük paket çıkar), hedef `/var/vmail/<domain>/<local>` → önce `/var/vmail/.trash/<unixts>-<domain>-<local>`'a taşı (rename), 7 günden eski trash girdileri her saat silinir; `POST /reload`.
- `agent.Client{BaseURL, Token string; HTTP *http.Client}` + her uç nokta için tipli metot; panel `web.Config.Agents{Postfix, Dovecot *agent.Client}` alır (nil → ilgili özellik "kullanılamıyor").
- Compose: sabit alt ağ, statik IP'ler, `mb-agent` volume; panel açılışta token yoksa üretir.

- [ ] Testler: `TestAgentRequiresToken` (401, sabit zamanlı karşılaştırma), `TestQueueIDValidation`, `TestLogsLinesCapped`, `TestMaildirDeleteRejectsTraversal` (`../x`, `/etc`, `a/b`, NUL, büyük harf normalize), `TestMaildirDeleteMovesToTrash`, `TestTrashPurgeAfter7Days`, `TestPostqueueJSONParse` (örnek çıktı fixture). Komutlar arayüz üzerinden sahte; gerçek komut e2e'de.
- [ ] `go test ./...`, e2e → ALL PASSED (+ adım: panel konteynerinden `agent` `/queue` 200, token'sız 401).
- [ ] Commit.

### Task 2: Kuyruk, loglar, kaynak özeti ve Maildir silme (panel)

**Files:** Create `internal/web/handlers_ops.go`, `templates/{queue,logs,resources}.html`; Modify `handlers_mailboxes.go` (silmede Maildir), `handlers_domains.go`, `layout.html`, `tr.json`; Test `internal/web/ops_test.go`.

- Rotalar (yalnızca süper): `GET /queue`, `POST /queue/flush`, `POST /queue/{id}/delete`, `POST /queue/{id}/requeue`; `GET /logs?svc=postfix|dovecot&grep=` ; `GET /resources` (kutu başına kullanım `/quota`'dan, domain toplamları, disk; panel kendi `runtime` bellek kullanımını gösterir).
- Domain admin: `GET /domains/{id}` sayfasında kendi kutularının kota kullanımı (ajanın `/quota`'sından filtreli).
- Kutu silme: DB silindikten sonra ajan `maildir/delete`; hata → uyarı bandı, DB silmesi geri alınmaz; silme onayı formunda "mailler 7 gün çöp kutusunda tutulur, sonra kalıcı silinir" metni; Plan 1'in "adres yeniden kullanılırsa eski mailler görünür" uyarısı kaldırılır. Domain silme: tüm kutular zaten silinmiş olmalı (Plan 1 kuralı) — domain dizini boşsa ajan ile kaldırılır.
- [ ] Testler (sahte ajan): `TestQueueSuperOnly` (domain admin 403), `TestQueueDeletePassesValidatedID`, `TestLogsGrepEscapedInHTML`, `TestMailboxDeleteCallsAgent`, `TestMailboxDeleteAgentDownStillDeletesDB` (uyarı), `TestDomainAdminSeesOnlyOwnQuota`.
- [ ] `go test ./...`; e2e: kutu sil → Dovecot'ta `/var/vmail/<d>/<l>` yok, `.trash` altında var.
- [ ] Commit.

### Task 3: TOTP 2FA ve API anahtarları

**Files:** Create `internal/totp/totp.go`, `internal/store/{totp,apikeys}.go`, `internal/web/{handlers_2fa,handlers_apikeys,api}.go`, templates; panel migration `0002_panel.sql` (yeni tablolar/sütunlar — yeni migration, düzenleme değil: Plan 2 sonrası artık yayınlanmış sayılır); Test ilgili `_test.go`.

- TOTP: RFC 6238, SHA1, 6 hane, 30 sn, ±1 adım; son kullanılan zaman adımı kaydedilir (tekrar kullanım reddi). Sır 20 bayt, panel DB'de şifreli. Kurulum: `otpauth://` URI + QR (QR'yi sunucuda PNG üretmek için yeni bağımlılık yok: URI'yi ve base32 sırrı metin olarak göster; QR isteğe bağlı değil — **karar:** küçük, saf Go QR kodlayıcı (`internal/qr`, Byte modu, ECC M) yazılır ve SVG çıktılanır). 10 tek kullanımlık kurtarma kodu (bcrypt özetli).
- Giriş akışı: şifre doğru → TOTP etkinse `/login/2fa` adımı (yarım oturum, 5 dk, 5 deneme); oturum yalnızca ikinci adımda tam olur.
- Süper admin "tüm yöneticilere 2FA zorunlu" ayarı: zorunluyken 2FA'sız yönetici girişten sonra yalnızca 2FA kurulum sayfasını görür.
- API anahtarları: `mb_<32 hex>` biçimi; yalnızca oluşturulduğunda bir kez gösterilir; DB'de SHA-256; sahibinin rol ve domain kapsamıyla sınırlı; `Authorization: Bearer` ile JSON API: `GET /api/v1/domains`, `GET/POST /api/v1/domains/{id}/mailboxes`, `DELETE /api/v1/mailboxes/{id}`, `POST/DELETE` alias — handler'lar web ile aynı store + authz yolunu kullanır (kod tekrarı yok); CSRF API için geçerli değil, cookie ile API'ye erişim yok.
- [ ] Testler: RFC 6238 test vektörleri, `TestTOTPReplayRejected`, `TestTOTPSkewWindow`, `TestLoginRequiresSecondStep`, `TestHalfSessionCannotReachApp`, `TestRecoveryCodeSingleUse`, `TestEnforced2FARedirectsToSetup`, `TestAPIKeyShownOnce`, `TestAPIKeyScopedToDomainAdmin` (başka domain 404), `TestAPIRejectsCookieAuth`, QR: bilinen girdi için çözülebilir matris (referans vektör).
- [ ] Commit.

### Task 4: Kaba kuvvet koruması (Dovecot auth policy + panel girişi)

**Files:** Create `internal/guard/guard.go`, `internal/web/handlers_guard.go`; Modify `docker/dovecot/dovecot.conf` (`auth_policy_server_url = http://panel:8081/auth-policy`, `auth_policy_hash_nonce` → ortamdan), `cmd/mailbaa/main.go` (iç dinleyici :8081), panel giriş rate limiter'ı guard'a bağla; Test `internal/guard/guard_test.go`, `internal/web/guard_test.go`.

- Dovecot auth policy protokolü: `command=allow` öncesi ve `command=report` sonrası istekleri; panel IP başına başarısız sayısını tutar (bellek + panel DB'ye dakikalık özet), eşik: 10 başarısız / 10 dk → 30 dk engel (`status: -1` döner), tekrar eden engelde süre ikiye katlanır (en çok 24 saat).
- Geçit IP'si (compose ağının `.1`'i, alt ağdan hesaplanır) ve iç ağ adresleri asla engellenmez; bunlar için yalnızca gecikme (`status: <ms>`) — Review Focus 2.
- Panel `/login` aynı guard'ı kullanır (Plan 1'in bellek içi sınırlayıcısının yerine; aynı davranış korunur).
- Süper admin `GET /security`: engelli IP listesi, kalan süre, "engeli kaldır", kalıcı izin listesi (CIDR).
- [ ] Testler: `TestBlockAfterThreshold`, `TestBackoffDoubles`, `TestGatewayNeverBlocked`, `TestAllowlistCIDR`, `TestPolicyProtocolAllowReport` (Dovecot JSON biçimi), `TestUnblockSuperOnly`; e2e: 11 yanlış IMAP girişi → 12. giriş doğru şifreyle de reddedilir (tester IP'si geçit değil, iç ağda ama iç hizmet IP'si de değil — kural: yalnızca panel/postfix/dovecot/rspamd'in sabit IP'leri ve geçit muaf).
- [ ] Commit.

### Task 5: Gönderim limiti (Postfix policy) ve smarthost relay

**Files:** Create `internal/policy/policy.go`, `internal/web/handlers_relay.go`, `templates/relay.html`; Modify `docker/postfix/{main.cf,master.cf,entrypoint.sh}`, `internal/dnsplan` çağrı yeri (SPFInclude), `tr.json`; Test.

- Policy: panel `:10031` Postfix policy delegation sunucusu; yalnızca submission/smtps'te `smtpd_end_of_data_restrictions = check_policy_service { inet:panel:10031, timeout=5s, default_action=DUNNO }`; `sasl_username`'in domaininin `send_limit_per_hour` > 0 ise kayan 1 saatlik pencerede alıcı sayısı (recipient_count) sayılır; aşınca `DEFER_IF_PERMIT 4.7.1 Saatlik gönderim limiti aşıldı`. Sayaçlar bellekte + panel DB'de dakikalık; panel yeniden başlarsa DB'den yüklenir.
- Relay: `/settings/relay` (süper): host, port (25/465/587), kullanıcı, şifre (şifreli saklanır), TLS zorunlu; kaydedince panel `/data/agent/relay/{relayhost,sasl_passwd}` (0640 GID 5001) yazar ve ajan `POST /reload` çağırır; Postfix entrypoint bu dosyalardan `relayhost`/`smtp_sasl_*` ayarlarını üretip `postmap lmdb:` yapar. "SPF include" alanı (ör. `amazonses.com`) → `dnsplan.DomainParams.SPFInclude`; wizard ve dnscheck bunu kullanır.
- [ ] Testler: `TestPolicyUnderLimitDunno`, `TestPolicyOverLimitDefer`, `TestPolicySlidingWindow`, `TestPolicyUnlimitedZero`, `TestPolicyMalformedRequest`, `TestRelaySettingsSuperOnlyEncrypted`, `TestRelayFilesWritten`, `TestSPFIncludeFlowsToWizard`; e2e: limit 2 iken 3. gönderim 451 4.7.1; panel durdurulunca gönderim yine geçer (DUNNO).
- [ ] Commit.

### Task 6: Spam — domain başına eylem ve Junk öğrenme

**Files:** Modify `docker/rspamd/local.d/*` (controller iç ağda parola ile), `docker/dovecot/{dovecot.conf,Dockerfile}` (sieve_before: spam → Junk; IMAPSieve: Junk'a taşı → `learn_spam`, Junk'tan çık → `learn_ham`, `rspamc` ile `rspamd:11334`), panel domain sayfası "spam eylemi: Junk'a taşı / reddet", Postfix `smtpd_milter_maps` veya rspamd settings ile domain başına reddetme eşiği — **karar:** reddetme eşiği tüm sistemde 15 kalır; "Junk'a taşı" seçili domainlerde rspamd `settings` ile `reject` eylemi kapatılır (rcpt domain eşleşmesi), panel bu ayar dosyasını `/data/agent/rspamd/settings.conf` olarak yazar ve rspamd controller'a reload gönderir. Test: panel dosya üretimi birim testi; e2e: GTUBE "Junk" domaininde reddedilmez, Junk klasörüne düşer; normal domainde 554.
- [ ] Commit.

### Task 7: Posta kullanıcısı self-servis (şifre, yönlendirme, otomatik yanıt)

**Files:** Create `internal/sieve/managesieve.go` (minimal istemci: AUTHENTICATE PLAIN, PUTSCRIPT, SETACTIVE, GETSCRIPT, DELETESCRIPT), `internal/web/handlers_me.go`, `templates/me*.html`; Modify `docker/dovecot/dovecot.conf` (master passdb: `mailbaa-panel*` kullanıcısı, şifre `/data/agent/dovecot-master` dosyasından; `submission_host = postfix:10025`), `docker/postfix/master.cf` (iç `10025` dinleyici: yalnızca Dovecot'un sabit IP'si `mynetworks` ile, `smtpd_relay_restrictions=permit_mynetworks,reject`; port 25 değişmez), panel oturum modeli (`sessions.kind` = admin|mailbox).
- `/me/login` (kutu adresi + şifre, aynı guard), `/me`: şifre değiştir (eski şifre gerekli), yönlendirme (Plan 1 `SetForwarding`), otomatik yanıt (konu, metin, başlangıç/bitiş tarihi → Sieve `vacation`), filtreler yok (kapsam dışı). Sieve betiği adı `mailbaa`; kullanıcının başka betikleri varsa dokunulmaz, yalnızca `mailbaa` betiği aktif edilir (kullanıcıya bilgi).
- [ ] Testler: ManageSieve istemcisi sahte sunucuya karşı (protokol satırları), `TestMeLoginMailboxOnly` (admin bilgisiyle /me giriş olmaz, kutu bilgisiyle /admin olmaz), `TestMePasswordRequiresOld`, `TestVacationScriptEscaping` (Sieve string kaçışı, çok satırlı metin), `TestMeCannotTouchOtherMailbox`; e2e: otomatik yanıt açılınca dışarıdan gelen maile yanıt postfix kuyruğuna/tester'a gider; 10025 dışarıdan (tester IP) erişilemez/relay reddi.
- [ ] Commit.

### Task 8: Kurulum, güncelleme, yedek/geri yükleme

**Files:** Create `install.sh`, `scripts/mailbaa` (host CLI: `install|update|backup|restore|status|admin|logs`), `internal/web/handlers_backup.go` (zamanlanmış yerel yedek ayarı), `cmd/mailbaa` alt komutu `backup-db` (SQLite `VACUUM INTO` ile tutarlı kopya, iki DB); Modify README.
- `install.sh`: Docker yoksa resmi kurulum betiğini kullanıcı onayıyla çalıştırır (yalnızca Debian/Ubuntu); hostname/e-posta/ilk admin sorar (şifre `stty -echo`); 25/80/443 port boş mu; giden 25 testi (`nc -w5 gmail-smtp-in.l.google.com 25`); `.env` yazar (0600); `docker compose up -d`; ilk admin; panel adresini yazar. Tekrar çalıştırılırsa mevcut `.env`'i korur.
- `scripts/mailbaa update`: `git pull --ff-only` (veya imaj modunda `docker compose pull`), `docker compose up -d --build`, migration panel açılışında; önce otomatik yedek.
- `backup`: panel'de `backup-db` → `/data/backup-staging`; ardından host'ta tüm volume'ların (mb-db snapshot, mb-panel snapshot + secret.key, mb-dkim, mb-certs, mb-vmail, mb-agent) `tar.gz`'si `./backups/mailbaa-<ts>.tar.gz` (0600); `restore <file>`: stack durdurulur, volume'lar geri yazılır, başlatılır. Panel açılışında `secret.key` ile panel.db'deki bir doğrulama değeri (`settings.key_check` = Seal("mailbaa")) çözülemezse açık hata (Review Focus 5).
- Panelden zamanlanmış yedek (süper): günlük, saat, saklama sayısı → panel `/data/backups` (yeni volume, yalnızca panel + host erişimi) altına yalnızca DB+anahtar+DKIM yedeği (Maildir hariç; README Maildir'i host yedeği ile almayı söyler).
- [ ] Testler: `TestBackupDBConsistent` (yazma sürerken), `TestKeyCheckMismatchFailsStartup`, `TestScheduledBackupRetention`; betikler için `shellcheck` temiz (konteynerde `koalaman/shellcheck` ile), e2e: `scripts/mailbaa backup` → `down -v` → `restore` → aynı kutuya IMAP girişi ve eski mail mevcut.
- [ ] Commit.

### Task 9: Proxy modu ve CI imajları

**Files:** Modify `cmd/mailbaa/main.go` (`-proxy` modu: yalnızca `127.0.0.1:8080` HTTP, `X-Forwarded-For` yalnızca `-trusted-proxy` CIDR'den gelince kullanılır, guard bunu kullanır; ACME DNS-01 Cloudflare token ile — **karar:** proxy modunda sertifika yalnızca Cloudflare DNS-01 ya da `-certs-dir`'e elle konmuş dosya; Postfix/Dovecot yine `/data/certs` kullanır), `install.sh` (80/443 doluysa proxy modu önerir + örnek nginx bloğu yazdırır), `docker-compose.proxy.yml` (override), `.github/workflows/images.yml` (buildx amd64+arm64, GHCR'a `v*` etiketlerinde push; bu planda yalnızca dosya — push/yayın yapılmaz).
- [ ] Testler: `TestProxyModeTrustsXFFOnlyFromTrusted`, `TestDNS01UsesCloudflareToken` (sahte), workflow `actionlint` ile (konteyner) temiz; e2e proxy modu ayrı küçük senaryo (nginx konteyneri önde, panel login çalışır).
- [ ] Commit.

### Task 10: Uçtan uca genişletme ve son RAM ölçümü

**Files:** `test/e2e/e2e.sh` ve overlay.
- Önceki görevlerin e2e adımları tek betikte birleşik ve sıralı; son adım: tüm özellikler açıkken 60 sn boşta `docker stats` toplamı < 700 MB (ajanlar dahil).
- [ ] `bash test/e2e/e2e.sh` → ALL PASSED. Commit.

---

**Kapsam dışı:** S3 uyumlu uzak yedek hedefi, webmail, antivirüs, tam metin arama, CalDAV/CardDAV, çok sunuculu kurulum, Sieve filtre editörü (yalnızca yönlendirme + otomatik yanıt), GHCR'a gerçek yayın (kullanıcı onayı gerekir).
