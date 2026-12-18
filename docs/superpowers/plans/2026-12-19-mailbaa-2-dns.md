# mailbaa Plan 2 — DNS, Cloudflare sihirbazı, autoconfig Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Domain eklerken DNS kayıtlarını Cloudflare'e tek tuşla (önizleme + çakışma seçimi ile) ekleyen sihirbaz, her domain için DNS sağlık kontrolü, istemci otomatik ayarı (Thunderbird/Outlook/Apple) ve güvenli DKIM rotasyonu; ayrıca sırları posta daemon'larının erişemeyeceği ayrı bir panel veritabanına taşımak.

**Architecture:** Panel iki SQLite dosyası kullanır: paylaşılan `mail.db` (domains, mailboxes, aliases, domain_aliases + view'lar; Postfix/Dovecot okur) ve yalnızca panelin eriştiği `panel.db` (admins, sessions, settings, dkim_keys, cf_tokens, dns_checks). Cloudflare erişimi ince bir REST istemcisiyle (`internal/cloudflare`), istenen kayıtlar ve mevcut kayıtlarla karşılaştırma saf bir planlayıcıyla (`internal/dnsplan`), DNS doğrulaması enjekte edilebilir resolver'lı bir denetleyiciyle (`internal/dnscheck`) yapılır. Autoconfig uç noktaları panelin herkese açık mux'ında Host'a göre yanıt verir.

**Tech Stack:** Go 1.27, mevcut paketler (db, store, authz, web, dkim, tlscert, i18n), `crypto/aes`+`crypto/cipher` (AES-256-GCM), `net/http`, `net` (Resolver), `encoding/xml`. Yeni dış bağımlılık yok.

**Spec:** `docs/superpowers/specs/2026-12-18-mailbaa-design.md` (özellikle §8.2, §8.3, §8.6, §7.4)
**Önceki plan:** `docs/superpowers/plans/2026-12-18-mailbaa-1-core.md` (branch `mailbaa-1-core`; bu plan `mailbaa-2-dns` dalında, onun üstüne kurulur)

## Global Constraints

- Panel veritabanı: `/data/panel/panel.db`; dizin `/data/panel` sahibi UID 5002, GID 5002 (mailbaa grubu DEĞİL), mod `0700`. Postfix/Dovecot/Rspamd bu dizini mount etmez.
- Paylaşılan DB yolu ve izinleri değişmez: `/data/db/mailbaa.db`, `2770`, GID 5001.
- Şifreleme anahtarı: `/data/panel/secret.key`, 32 rastgele bayt, mod `0600`; ilk açılışta oluşturulur, asla loglanmaz.
- Cloudflare token'ları: AES-256-GCM ile şifreli saklanır; arayüzde yalnızca etiket + son 4 karakter gösterilir; log, hata mesajı veya HTML'de asla düz metin geçmez.
- Cloudflare API tabanı: varsayılan `https://api.cloudflare.com/client/v4`; `MAILBAA_CF_API_BASE` ortam değişkeni ile değiştirilebilir (yalnızca test). Tüm dış HTTP istekleri 15 sn zaman aşımlı.
- Cloudflare'e eklenen her kayıt `proxied: false`, `ttl: 1` (auto).
- Mevcut DNS kaydı kullanıcının açık seçimi olmadan asla silinmez veya üzerine yazılmaz (spec anti-hedef).
- Yetki: domain admin yalnızca kendi domainleri ve kendi token'ları; sunucu düzeyi kayıtlar (hostname A/AAAA) ve genel ayarlar yalnızca süper admin. Kapsam dışı kaynak → 404 (Plan 1 kuralı).
- Tüm domainlerin MX'i tek sunucu hostname'ine (`settings.hostname`) işaret eder.
- Arayüz metinleri `i18n` anahtarlarıyla, yalnızca `tr`.
- Plan 1 kuralları geçerli: SQLite `modernc.org/sqlite`, DSN `_txlock=immediate`, Go NOT on PATH (`/c/Program Files/Go/bin`), LF satır sonları, `go test ./...` ve `bash test/e2e/e2e.sh` yeşil kalır.

## Review Focus

1. **Alt alan adı zone'u** (`mail` hizmeti `sub.ornek.com` için, zone `ornek.com`): `FindZone` en uzun eşleşen zone'u bulmalı → Task 3 testi.
2. **Mevcut SPF** (`v=spf1 include:_spf.google.com ~all`): birleştirme tek, geçerli bir SPF üretmeli (`v=spf1 mx include:_spf.google.com ~all`), iki SPF kaydı asla oluşmamalı → Task 4 testi.
3. **Token doğrulanır ama yazma yetkisi yok** (CF 403 yazmada): kullanıcı hangi kayıtların eklendiğini/eklenemediğini açıkça görmeli; panel çökmemeli → Task 5 testi.
4. **Sihirbaz iki kez çalıştırılır**: ikinci uygulamada her şey "değişiklik yok" olmalı (idempotent) → Task 4 ve Task 9 testi.
5. **Barındırılmayan ya da pasif domain için autoconfig isteği**: 404, başka domain bilgisi sızmaz → Task 7 testi.

---

## Dosya yapısı

```
internal/db/migrations/0001_init.sql          # MODIFY: panel tablolarını çıkar (R18)
internal/db/panel_migrations/0001_panel.sql   # NEW: admins, admin_domains, sessions, settings, dkim_keys, cf_tokens, dns_checks
internal/db/db.go                              # MODIFY: OpenPanel/MigratePanel
internal/secret/secret.go                      # NEW: anahtar + Seal/Open
internal/store/*.go                            # MODIFY: Store{DB, PanelDB}; cftokens.go, dnschecks.go NEW
internal/cloudflare/client.go                  # NEW
internal/dnsplan/plan.go                       # NEW
internal/dnscheck/check.go                     # NEW
internal/autoconfig/autoconfig.go              # NEW (XML/plist üretimi + handler)
internal/web/handlers_dns.go, handlers_cftokens.go, handlers_settings.go  # NEW
internal/web/templates/{dns,dns_preview,dns_result,cftokens,settings}.html
internal/tlscert/extra.go                      # NEW: autoconfig/autodiscover adları için ek sertifikalar
cmd/mailbaa/main.go                            # MODIFY: -panel-db, -secret-key bayrakları
docker-compose.yml, docker/panel/*             # MODIFY: mb-panel volume
test/e2e/cfmock/main.go, test/e2e/*            # NEW/MODIFY
```

---

### Task 1: Sırları ayrı panel veritabanına taşı

**Files:** Modify `internal/db/migrations/0001_init.sql`, `internal/db/db.go`, `internal/store/{domains,admins,dkim,settings}.go`, `internal/web/server.go`, `internal/web/session.go`, `cmd/mailbaa/main.go`, `docker-compose.yml`, `docker/panel/entrypoint.sh` (ve panel Dockerfile gerekiyorsa), tüm etkilenen testler. Create `internal/db/panel_migrations/0001_panel.sql`. Test: `internal/db/panel_test.go`, `internal/store/split_test.go`.

**Interfaces:**
- Produces:
  - `db.OpenPanel(path string) (*sql.DB, error)` (aynı DSN pragmaları), `db.MigratePanel(*sql.DB) error` (ayrı gömülü dizin, ayrı `schema_migrations`).
  - `store.New(mailDB, panelDB *sql.DB) *Store`; `Store{DB *sql.DB /*mail*/; PanelDB *sql.DB}`. Admin, session, setting, DKIM fonksiyonları `PanelDB` kullanır; imzaları değişmez.
  - `web.Config{DB, PanelDB *sql.DB; ...}`.
  - `serve`/`admin create`/`migrate`: yeni bayrak `-panel-db` (varsayılan `/data/panel/panel.db`); `migrate` iki DB'yi de taşır.
- Panel şeması (`0001_panel.sql`), sütunlar sabit:
  - `admins`, `sessions`, `settings` Plan 1'deki gibi.
  - `admin_domains(admin_id FK→admins CASCADE, domain_id INTEGER NOT NULL /*FK yok: mail.db'de*/, PRIMARY KEY(admin_id, domain_id))`.
  - `dkim_keys(id PK, domain_id INTEGER NOT NULL, selector TEXT NOT NULL, private_pem TEXT NOT NULL, public_b64 TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','active','retired')), created_at, activated_at TEXT, retired_at TEXT, UNIQUE(domain_id, selector))`.
  - `cf_tokens(id PK, admin_id FK→admins CASCADE, label TEXT NOT NULL, token_enc TEXT NOT NULL, last4 TEXT NOT NULL, created_at)`.
  - `dns_checks(domain_id INTEGER PRIMARY KEY, checked_at TEXT NOT NULL, result_json TEXT NOT NULL)`.
- `DeleteDomain`: mail DB'deki silme başarılı olduktan sonra panel DB'den `admin_domains`, `dkim_keys`, `dns_checks` satırlarını siler (ikinci adım başarısızsa hata döner ama domain silinmiş kalır; log). `ActiveDKIMKey`/`ActiveDKIMPrivate` `state='active'` ile çalışır; `AddDKIMKey` `state='active'` ekler (rotasyon Task 8).
- `setAdminDomains`: FK yok → domain id'lerini mail DB'de `SELECT id FROM domains WHERE id IN (...)` ile doğrular; eksik → `ErrNotFound` (Plan 1 davranışı korunur).

- [ ] **Step 1: Failing testler** — `TestMailDBHasNoSecrets` (Migrate sonrası mail DB'de `admins`, `sessions`, `settings`, `dkim_keys`, `admin_domains` tablosu yok), `TestPanelDBSchema` (MigratePanel tüm 7 tabloyu oluşturur, idempotent), `TestDeleteDomainCleansPanelRows` (admin_domains, dkim_keys, dns_checks satırları gider), `TestSetAdminDomainsValidatesAgainstMailDB` (olmayan id → ErrNotFound, admin değişmez). Mevcut tüm testler yeni `store.New(mail, panel)` imzasına uyarlanır.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. Compose: `mb-panel:/data/panel` yalnızca `panel` servisinde; entrypoint dizini `5002:5002` ve `0700` yapar.
- [ ] **Step 4:** `go test ./...` PASS; `bash test/e2e/e2e.sh` → `ALL PASSED`; ek doğrulama: `docker compose exec postfix ls /data/panel` → "No such file or directory".
- [ ] **Step 5:** Commit.

### Task 2: Şifreleme ve Cloudflare token deposu

**Files:** Create `internal/secret/secret.go`, `internal/store/cftokens.go`; Test `internal/secret/secret_test.go`, `internal/store/cftokens_test.go`.

**Interfaces:**
- Produces:
  - `secret.LoadOrCreateKey(path string) ([]byte, error)` — yoksa 32 bayt üretir ve `0600` ile atomik yazar; varsa okur; uzunluk ≠ 32 → hata.
  - `secret.Seal(key, plaintext []byte) (string, error)` → base64url(nonce‖ciphertext); `secret.Open(key []byte, sealed string) ([]byte, error)`; `secret.ErrDecrypt`.
  - `store.CFToken{ID, AdminID int64; Label, Last4 string; CreatedAt string}` (şifreli değer struct'ta YOK).
  - `(*Store) AddCFToken(adminID int64, label, tokenEnc, last4 string) (CFToken, error)`, `ListCFTokens(adminID int64) ([]CFToken, error)`, `CFTokenSealed(id, adminID int64) (string, error)` (başka admin'in token'ı → `ErrNotFound`), `DeleteCFToken(id, adminID int64) error`.
  - `serve`: `-secret-key` bayrağı (varsayılan `/data/panel/secret.key`), açılışta `LoadOrCreateKey`; `web.Config{SecretKey []byte}`.

- [ ] **Step 1: Failing testler** — `TestSealOpenRoundTrip`, `TestOpenTampered` (bir bayt değişince `ErrDecrypt`), `TestSealNonceUnique` (aynı metin iki kez → farklı çıktı), `TestLoadOrCreateKeyPersists` (ikinci çağrı aynı anahtar; Windows dışı `0600`), `TestCFTokenOwnership` (admin 2, admin 1'in token'ını alamaz/silemez → ErrNotFound), `TestCFTokenListHasNoSecret` (struct'ta şifreli alan yok — derleme zamanı; test `ListCFTokens` sonucunun etiket ve last4 döndürdüğünü doğrular).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 3: Cloudflare API istemcisi

**Files:** Create `internal/cloudflare/client.go`; Test `internal/cloudflare/client_test.go`.

**Interfaces:**
- Produces:
  - `cloudflare.New(token string) *Client` (taban URL `MAILBAA_CF_API_BASE` ya da varsayılan; `http.Client{Timeout: 15s}`), `Client{BaseURL, token string; HTTP *http.Client}` (token alanı dışa açık değil).
  - `type Zone struct{ ID, Name string }`
  - `type Record struct{ ID, Type, Name, Content string; TTL int; Proxied *bool; Priority *uint16; Data *SRVData }`, `type SRVData struct{ Priority, Weight, Port uint16; Target string }` (Cloudflare SRV biçimi: `name` = `_submissions._tcp.ornek.com`, `data` nesnesi).
  - `(c *Client) VerifyToken(ctx) error` (`GET /user/tokens/verify`, `result.status == "active"`).
  - `(c *Client) FindZone(ctx, domain string) (Zone, error)` — `domain`'in her son ekini (`a.b.ornek.com` → `b.ornek.com` → `ornek.com`) `GET /zones?name=<x>&status=active` ile dener, ilk (en uzun) eşleşme.
  - `(c *Client) ListRecords(ctx, zoneID, name string) ([]Record, error)` — `GET /zones/{id}/dns_records?name=<name>&per_page=100`, sayfalama.
  - `(c *Client) CreateRecord(ctx, zoneID string, r Record) (Record, error)`, `UpdateRecord(ctx, zoneID, recordID string, r Record) error` (PUT), `DeleteRecord(ctx, zoneID, recordID string) error`.
  - Hatalar: `ErrUnauthorized` (401/403 veya CF kodu 9109/10000), `ErrZoneNotFound`, `*APIError{Status int; Code int; Message string}`. Hata metinleri token içermez.
  - Header: `Authorization: Bearer <token>`, `Content-Type: application/json`.

- [ ] **Step 1: Failing testler** (`httptest.Server` ile CF taklidi) — `TestVerifyTokenActive`, `TestVerifyTokenInvalid` (→ ErrUnauthorized, hata metninde token yok), `TestFindZoneLongestSuffix` (`mail.sub.ornek.com` için yalnızca `ornek.com` zone'u var → onu bulur; ikisi de varsa `sub.ornek.com`), `TestFindZoneNotFound`, `TestListRecordsPaginates` (2 sayfa), `TestCreateSRVBody` (gövde `data` nesnesi ve `proxied:false`, `ttl:1`), `TestCreateRecordAPIErrorMapped` (CF `success:false, errors:[{code:81057,...}]` → `*APIError` Code 81057), `TestAuthHeader`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 4: DNS kayıt planlayıcısı

**Files:** Create `internal/dnsplan/plan.go`; Test `internal/dnsplan/plan_test.go`.

**Interfaces:**
- Consumes: `cloudflare.Record`, `cloudflare.SRVData`.
- Produces:
  - `type Want struct{ Type, Name, Content string; Priority uint16; SRV *cloudflare.SRVData; Purpose string /*i18n key: dns.purpose.mx ...*/ }`
  - `type DomainParams struct{ Domain, Hostname, DKIMSelector, DKIMPublicB64, SPFInclude string }` (`SPFInclude` boş = yok; Plan 3 relay için).
  - `ServerRecords(hostname string, ipv4, ipv6 []string) []Want` → `A`/`AAAA` `hostname`.
  - `DomainRecords(p DomainParams) []Want` → sırasıyla: `MX <domain> 10 <hostname>`; `TXT <domain> "v=spf1 mx -all"` (SPFInclude varsa `v=spf1 mx include:<x> -all`); `TXT <sel>._domainkey.<domain> "v=DKIM1; k=rsa; p=<pub>"`; `TXT _dmarc.<domain> "v=DMARC1; p=quarantine; rua=mailto:postmaster@<domain>"`; `CNAME autoconfig.<domain> <hostname>`; `CNAME autodiscover.<domain> <hostname>`; `SRV _submissions._tcp.<domain> 0 1 465 <hostname>`; `SRV _imaps._tcp.<domain> 0 1 993 <hostname>`; `SRV _autodiscover._tcp.<domain> 0 1 443 autodiscover.<domain>`.
  - `type ActionKind int` (`Create`, `Update`, `Keep`, `Conflict`); `type Action struct{ Kind ActionKind; Want Want; Existing *cloudflare.Record; Suggested string /*SPF birleştirme önerisi*/; Reason string /*i18n key*/ }`.
  - `Plan(want []Want, existing []cloudflare.Record) []Action` — kurallar:
    - Aynı tip+ad+içerik (MX'te öncelik dahil, SRV'de data dahil) → `Keep`; A/AAAA/CNAME `proxied:true` ise → `Update` (proxied false) — Reason `dns.reason.unproxy`.
    - Ad için o tipte kayıt yok ve çakışan tip yok → `Create`.
    - DKIM TXT (aynı selector adı) farklı içerik → `Update` (bizim anahtarımız).
    - SPF: aynı adda `v=spf1` ile başlayan başka TXT → `Conflict`, `Suggested` = birleştirilmiş SPF: mevcut mekanizmalar korunur, `mx` yoksa `v=spf1`'den hemen sonra eklenir, mevcut `all` niteleyicisi korunur; birden fazla `v=spf1` kaydı varsa `Conflict` ve Suggested boş (kullanıcı elle çözer).
    - MX: aynı adda başka MX'ler → `Conflict` (Reason `dns.reason.other_mx`).
    - DMARC farklı içerik → `Conflict`. CNAME istenen adda A/AAAA/TXT var (veya tersi) → `Conflict`.
    - Ad karşılaştırmaları küçük harf ve sondaki nokta olmadan.
  - `ManualLines(want []Want) []string` — `ad TÜR [öncelik] içerik` biçiminde kopyalanabilir satırlar (TXT tırnaklı).
  - `PlanHash(actions []Action) string` — sıralı, kararlı SHA-256 (önizleme/uygulama tutarlılığı için).

- [ ] **Step 1: Failing testler** (tablo testleri) — `TestDomainRecordsExact` (yukarıdaki 9 kayıt birebir), `TestPlanAllCreate`, `TestPlanAllKeepIdempotent` (Plan'ın çıktısını "uygulanmış" kabul edip tekrar planla → tümü Keep), `TestPlanUnproxy`, `TestPlanDKIMUpdate`, `TestSPFMergeKeepsQualifier` (`v=spf1 include:_spf.google.com ~all` → `v=spf1 mx include:_spf.google.com ~all`), `TestSPFAlreadyHasMx` (`v=spf1 mx a ~all` farklı içerik ama mx var → Conflict, Suggested = mevcut içerik — değişiklik gerekmez sinyali `Reason dns.reason.spf_ok`), `TestTwoSPFRecords` (Suggested boş), `TestOtherMXConflict`, `TestCNAMEvsAConflict`, `TestNameCaseAndDot` (`Ornek.COM.` eşleşir), `TestManualLines`, `TestPlanHashStable`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 5: Sihirbaz arayüzü (token'lar, önizleme, uygulama, sunucu kayıtları)

**Files:** Create `internal/web/handlers_cftokens.go`, `handlers_dns.go`, `handlers_settings.go`, `templates/{cftokens,dns,dns_preview,dns_result,settings}.html`; Modify `server.go` (rotalar), `templates/domain.html` (DNS bölümüne "DNS sihirbazı" bağlantısı), `layout.html` (menü), `tr.json`; Test `internal/web/dns_test.go`.

**Interfaces:**
- Consumes: Task 1–4; Plan 1 web API (`scopedDomain`, `principalFrom`, `s.render`, CSRF).
- Web paketinin Cloudflare'e erişimi bir arayüz üzerinden: `type dnsProvider interface{ VerifyToken; FindZone; ListRecords; CreateRecord; UpdateRecord }` ve `Config.NewCF func(token string) dnsProvider` (varsayılan `cloudflare.New`) — testlerde sahte.
- Rotalar:
  - `GET /cloudflare/tokens`, `POST /cloudflare/tokens` (etiket + token; önce `VerifyToken`, başarısızsa 422 `error.cf_token_invalid`; başarılıysa `secret.Seal` ile sakla), `POST /cloudflare/tokens/{id}/delete`. Yalnızca kendi token'ları.
  - `GET /domains/{id}/dns` — sağlayıcı seçimi (Cloudflare: kendi token listesi / Elle: `ManualLines` + "Kontrol et" bağlantısı).
  - `POST /domains/{id}/dns/preview` (`token_id`) — `FindZone(domain)`, istenen her ad için `ListRecords`, `Plan`; tabloyu çiz: her satırda eylem; her `Conflict` için radyo: `skip` (varsayılan) / `overwrite` / `merge` (yalnızca Suggested doluysa); gizli `plan_hash`.
  - `POST /domains/{id}/dns/apply` (`token_id`, `plan_hash`, `choice_<index>`) — planı sunucuda yeniden hesapla; hash farklıysa 409 + `dns.error.changed` ("DNS önizlemeden sonra değişti, tekrar önizleyin"); aksi halde Create/Update ve seçilen Conflict'leri uygula; her eylemin sonucu (ok/hata kodu) `dns_result.html`'de listelenir; ilk hata sonrası diğerleri yine denenir; yetki hatası → `dns.error.cf_forbidden` satırı. Uygulama sonrası Task 6 denetimi çağrılır (Task 6'dan önce: bağlantı gösterilir).
  - Domain alias'ları: hedef domainin önizlemesinde her aktif domain alias adı için de `DomainRecords` (DKIM selector'ı hedefinkiyle) eklenir; alias zone'u farklıysa ayrı `FindZone`.
  - Aynı domain için eşzamanlı apply → ikinci istek 409 (`sync.Mutex` haritası, domain id başına).
  - `GET/POST /settings` (yalnızca süper): `public_ipv4`, `public_ipv6` ayarları (doğrulanmış IP), varsayılanı `MAILBAA_PUBLIC_IP` ortam değişkeni; `POST /settings/dns/preview` ve `/settings/dns/apply` — `ServerRecords(hostname, ...)` için aynı akış (hostname zone'unda).
  - Her uygulanan eylem stdout'a loglanır: admin kullanıcı adı, domain, tip, ad, eylem — token asla.

- [ ] **Step 1: Failing testler** (sahte `dnsProvider` ile) — `TestTokenAddVerifiesAndEncrypts` (DB'deki `token_enc` düz token içermez; sayfa yalnızca last4 gösterir), `TestTokenInvalid422`, `TestDomainAdminCannotUseOthersToken` (başka admin'in token id'si → 404), `TestPreviewShowsConflictsWithDefaultSkip`, `TestApplyCreatesRecordsNotProxied`, `TestApplySkipsConflictByDefault` (mevcut SPF dokunulmadan kalır), `TestApplyMergeSPF` (merge seçimi → Update ile Suggested içerik), `TestApplyPlanChanged409`, `TestApplyPartialForbidden` (sahte ilk Create OK, sonra 403 → sonuç sayfası 1 ok + N hata, 200 döner), `TestApplySecondRunAllKeep`, `TestDomainAdminDNSOtherDomain404`, `TestSettingsSuperOnly` (domain admin 403), `TestServerRecordsPreview`, `TestTokenNeverInLogsOrHTML` (log buffer ve tüm yanıtlar düz token içermez).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 6: DNS sağlık kontrolü

**Files:** Create `internal/dnscheck/check.go`, `internal/store/dnschecks.go`; Modify `handlers_dns.go`, `templates/{domain,domains,dns_result}.html`, `tr.json`; Test `internal/dnscheck/check_test.go`, `internal/web/dnscheck_test.go`.

**Interfaces:**
- Produces:
  - `type Resolver interface{ LookupMX(ctx, name) ([]*net.MX, error); LookupTXT(ctx, name) ([]string, error); LookupHost(ctx, name) ([]string, error); LookupAddr(ctx, addr) ([]string, error); LookupCNAME(ctx, name) (string, error) }` — `*net.Resolver` bunu sağlar; `dnscheck.NewResolver(server string) Resolver` (`MAILBAA_DNS_SERVER` doluysa o sunucuya `PreferGo` dialer, yoksa sistem).
  - `type Status string` (`ok`, `warn`, `fail`); `type Item struct{ Key /*i18n*/ string; Status Status; Detail string }`; `type Report struct{ Items []Item; CheckedAt time.Time }`; `(r Report) Worst() Status`.
  - `CheckDomain(ctx, r Resolver, p Params) Report`, `Params{ Domain, Hostname, DKIMSelector, DKIMPublicB64 string; PublicIPs []string }`. Maddeler: `check.mx` (tüm MX'ler hostname'e mi; başka MX varsa warn), `check.spf` (tek `v=spf1`; `mx` veya sunucu IP'si içeriyor mu; iki SPF → fail), `check.dkim` (TXT birebir `p=` eşleşmesi), `check.dmarc` (var mı; `p=none` → warn), `check.autoconfig` (CNAME/host çözülüyor mu; yoksa warn).
  - `CheckServer(ctx, r Resolver, hostname string, publicIPs []string) Report`: `check.host_a` (hostname A/AAAA = publicIPs), `check.ptr` (her public IP'nin PTR'si hostname'e eşit; değilse fail + Detail "VPS sağlayıcınızın panelinden ayarlayın"), `check.not_proxied` (hostname IP'leri gömülü Cloudflare IP aralıklarında değil; varsa fail), `check.port25_out` (enjekte edilebilir `Dialer` ile `gmail-smtp-in.l.google.com:25`'e 5 sn içinde TCP bağlantısı; başarısız → warn "giden 25 kapalı olabilir, relay gerekebilir").
  - Cloudflare IPv4/IPv6 aralıkları kod içinde sabit liste (kaynak yorumuyla: cloudflare.com/ips, 2026-12).
  - Store: `SaveDNSCheck(domainID int64, r dnscheck.Report) error`, `LastDNSCheck(domainID int64) (dnscheck.Report, bool, error)`; sunucu raporu `settings` içinde `server_dns_check` anahtarıyla JSON.
  - Web: `POST /domains/{id}/dns/check` (kapsamlı), `POST /settings/dns/check` (süper); domain sayfası ve `GET /` listesinde son sonucun özeti (yeşil/sarı/kırmızı rozet, metinle: renk tek başına bilgi taşımaz). Apply sonrası otomatik çalışır (DNS yayılımı için sonuçta "birkaç dakika sürebilir" notu).

- [ ] **Step 1: Failing testler** (sahte Resolver ile) — `TestCheckDomainAllOK`, `TestCheckDomainOtherMXWarn`, `TestCheckTwoSPFFail`, `TestCheckDKIMMismatchFail`, `TestCheckDMARCNoneWarn`, `TestCheckPTRMismatchFail`, `TestCheckProxiedFail` (104.16.0.1), `TestPort25Unreachable` (sahte dialer hata → warn), `TestReportWorst`, web: `TestDomainCheckSavedAndShown`, `TestDomainAdminCheckOtherDomain404`, `TestServerCheckSuperOnly`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 7: İstemci otomatik ayarı (autoconfig, autodiscover, mobileconfig) + ek sertifikalar

**Files:** Create `internal/autoconfig/autoconfig.go`, `internal/tlscert/extra.go`; Modify `internal/web/server.go` (herkese açık rotalar), `cmd/mailbaa/main.go` (:80 yönlendiricisine istisna, ek sertifika yöneticisi, SNI seçimi), `templates/domain.html` (Apple profili indirme bağlantısı); Test `internal/autoconfig/autoconfig_test.go`, `internal/tlscert/extra_test.go`, `cmd/mailbaa/main_test.go`.

**Interfaces:**
- Produces:
  - `autoconfig.Handler(lookup func(domain string) (ok bool), hostname string) http.Handler` — rotalar (oturum gerektirmez):
    - `GET /mail/config-v1.1.xml` ve `GET /.well-known/autoconfig/mail/config-v1.1.xml`: domain = `?emailaddress=` parametresinin domaini, yoksa Host'un `autoconfig.` önekinden sonrası. Thunderbird `clientConfig` XML: IMAP `hostname:993 SSL`, SMTP `hostname:465 SSL` ve `hostname:587 STARTTLS`, `username=%EMAILADDRESS%`, `authentication=password-cleartext`.
    - `POST /autodiscover/autodiscover.xml` ve `/Autodiscover/Autodiscover.xml` (Outlook POX): istek gövdesinden `EMailAddress` (en fazla 64 KB), yanıt `IMAP 993 SSL on` + `SMTP 465 SSL on`, `LoginName` = e-posta.
    - `GET /mobileconfig?email=<addr>`: imzasız Apple `.mobileconfig` (Content-Type `application/x-apple-aspen-config`), şifre içermez, `PayloadUUID`'ler adresten deterministik (UUIDv5).
    - Domain barındırılmıyor/pasif veya adres geçersiz → 404 (gövde sabit, domain listesi sızmaz). Yanıtlar `Cache-Control: no-store`.
  - Panel kök mux'ı bu yolları oturumsuz sunar; :80 sunucusu yalnızca `/mail/config-v1.1.xml` ve `/.well-known/autoconfig/` yollarını HTTPS'e yönlendirmeden yanıtlar (Thunderbird HTTP yedeği); autodiscover ve mobileconfig yalnızca HTTPS.
  - `tlscert.ExtraManager{Dir string /*<certs-dir>/extra*/; ...}`: `Names() []string` (aktif her domain için `autoconfig.<d>`, `autodiscover.<d>`), her ad için ayrı sertifika `<certs-dir>/extra/<name>/{fullchain,privkey}.pem`; yalnızca ad sunucunun IP'sine çözülüyorsa (dnscheck `LookupHost`) ACME HTTP-01 ile alınır; 12 saatte bir kontrol; başarısızlık loglanır, diğer adları etkilemez. Let's Encrypt sınırları için: aynı ad için başarısız denemeden sonra 6 saat bekleme.
  - `CertSource.GetCertificate` SNI'ya göre: ad ek sertifikalarda varsa onu, yoksa ana sertifikayı verir (Postfix/Dovecot yalnızca ana sertifikayı kullanmaya devam eder).

- [ ] **Step 1: Failing testler** — `TestThunderbirdXML` (XML parse; 993 SSL, 465 SSL, 587 STARTTLS, hostname), `TestThunderbirdFromHost` (`Host: autoconfig.ornek.com`), `TestAutodiscoverPOX` (Outlook isteği → doğru LoginName ve portlar), `TestAutodiscoverBodyLimit` (>64 KB → 400), `TestMobileconfigNoPassword` (çıktıda `Password` anahtarı yok; UUID deterministik), `TestUnknownDomain404SameBody` (barındırılmayan ve pasif domain aynı 404 gövdesi), `TestHTTP80ServesAutoconfigOnly` (:80'de `/mail/config-v1.1.xml` 200, `/login` 308), `TestCertSourceSNI` (ek sertifika adı → ek sertifika; başka ad → ana), `TestExtraNamesOnlyResolvable` (sahte resolver: çözülmeyen ad için ACME çağrılmaz — ACME çağrısı arayüzle sahte).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 8: Güvenli DKIM rotasyonu

**Files:** Modify `internal/store/dkim.go`, `internal/dkim/dkim.go`, `internal/web/handlers_dns.go` (ve/veya `handlers_domains.go`), `templates/domain.html`, `tr.json`; Test `internal/dkim/rotate_test.go`, `internal/web/rotate_test.go`.

**Interfaces:**
- Produces:
  - `(*Store) AddPendingDKIMKey(domainID int64, selector, priv, pub string) error`, `PendingDKIMKey(domainID int64) (selector, pub string, ok bool, err error)`, `ActivateDKIMKey(domainID int64, selector string, now time.Time) error` (tek transaction: pending → active, önceki active → retired `retired_at=now`), `RetiredDKIMKeys(domainID int64) ([]DKIMKeyInfo, error)`, `DKIMKeyInfo{Selector string; RetiredAt time.Time}`.
  - `dkim.Rotate(s *store.Store, domainID int64, now time.Time) (selector string, err error)` — pending anahtar üretir; selector `mb<YYYYMMDD>`, aynı gün varsa `mb<YYYYMMDD>b`, `c`, … (Plan 1 ertelenmiş çakışma). Zaten pending varsa onu döner (yeni üretmez).
  - `dkim.WriteFiles` yalnızca `state='active'` anahtarları yazar (pending yazılmaz → Rspamd yeni selector'la DNS'te yokken imzalamaz).
  - Web: domain sayfasında "DKIM anahtarını yenile" (`POST /domains/{id}/dkim/rotate`) → pending oluşur, sayfa pending TXT kaydını gösterir ve sihirbaz önizlemesi pending kaydı da `Create` olarak içerir (`DomainRecords` + ek Want). "Aktifleştir" (`POST /domains/{id}/dkim/activate`) yalnızca `dnscheck` pending TXT'nin yayımlandığını doğrularsa çalışır; değilse 422 `dkim.error.not_published`. Aktifleştirmeden sonra `WriteFiles`. Emekli selector'ların DNS kaydı için: 7 günden eskiyse sayfada "eski kaydı silebilirsiniz" notu; Cloudflare token'ı seçilmişse "Eski kaydı Cloudflare'den sil" düğmesi (`POST /domains/{id}/dkim/cleanup`, yalnızca 7+ gün emekli selector'ların TXT kayıtlarını, açık tıklama ile).

- [ ] **Step 1: Failing testler** — `TestRotateCreatesPendingNotWritten` (selectors.map değişmez), `TestRotateSameDaySuffix` (`mb20261219` varken → `mb20261219b`), `TestRotateIdempotentWhilePending`, `TestActivateSwitchesMapAndRetiresOld`, `TestActivateRequiresPublished` (sahte resolver TXT yok → 422, durum pending kalır), `TestCleanupOnlyOldRetired` (6 günlük emekli silinmez, 8 günlük silinir; aktif ve pending asla), `TestDomainAdminRotateOtherDomain404`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 9: Uçtan uca: sahte Cloudflare ile sihirbaz ve autoconfig

**Files:** Create `test/e2e/cfmock/main.go` (+ Dockerfile ya da tester imajına derleme), Modify `test/e2e/docker-compose.test.yml` (servis `cfmock`; panel'e `MAILBAA_CF_API_BASE=http://cfmock:8080/client/v4`), `test/e2e/e2e.sh` (yeni adımlar).

`cfmock`: bellek içi; `GET /user/tokens/verify` (yalnızca `Bearer test-token` aktif), `GET /zones?name=`, `GET/POST /zones/{id}/dns_records`, `PUT/DELETE /zones/{id}/dns_records/{rid}`; başlangıçta `ornek.test` zone'u ve önceden var olan `TXT ornek.test "v=spf1 include:_spf.example.net ~all"`; ek uç `GET /_dump` (testin kayıtları okuması için, JSON).

Yeni e2e adımları (mevcut 0–10 adımlarından sonra, aynı PASS/FAIL biçimi):
11. Panelden Cloudflare token ekle (`test-token`) → listede yalnızca last4.
12. `ornek.test` için önizleme → SPF satırı Conflict; `merge` seçerek uygula → `_dump`: MX `10 <hostname>`, DKIM TXT, DMARC, autoconfig/autodiscover CNAME, 3 SRV mevcut; tüm A/CNAME `proxied:false`; tek SPF `v=spf1 mx include:_spf.example.net ~all`.
13. Önizlemeyi tekrar çalıştır → tüm satırlar "değişiklik yok" (idempotent).
14. `curl -H 'Host: autoconfig.ornek.test' http://panel/mail/config-v1.1.xml` → 200, `993` ve hostname içerir; `Host: autoconfig.yok.test` → 404.
15. Panel konteynerinin dışında sır yok: `docker compose exec postfix sh -c 'test ! -e /data/panel'` başarılı.

- [ ] **Step 1:** cfmock ve adımları yaz. **Step 2:** `bash test/e2e/e2e.sh` → `ALL PASSED`. **Step 3:** Başarısız adım ürün hatasıysa üründe düzelt (Go ise testle). **Step 4:** Commit.

---

**Bu planın kapsamı dışında:** MTA-STS ve TLS-RPT kayıtları (spec'te opsiyonel; Plan 3), Cloudflare dışı sağlayıcılar için otomatik ekleme (elle mod her sağlayıcıda çalışır), gelen port 25'in dışarıdan erişilebilirlik testi (dış bir sonda gerektirir), DMARC `rua` adresinin otomatik kutu olarak açılması.

**R18 (planlayıcı kararı):** Plan 1 henüz hiçbir yere kurulmadığı için `0001_init.sql` doğrudan düzenlenir; veri taşıma migration'ı yazılmaz.
