# mailbaa Plan 1 — Çekirdek (mail yığını + temel panel) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `docker compose up` ile ayağa kalkan, panelden domain/kutu/alias yönetilen, rol bazlı (süper admin / domain admin) yetkilendirmesi olan, DKIM imzalı mail alıp gönderen çalışan bir posta sunucusu.

**Architecture:** Go ile yazılmış `panel` tek binary'si SQLite veritabanının tek yazarıdır. Postfix ve Dovecot aynı SQLite dosyasını paylaşılan volume üzerinden doğrudan okur (kullanıcı değişikliği için reload gerekmez). Rspamd DKIM anahtarlarını panelin yazdığı dosya/map'lerden okur (map'ler otomatik izlenir). Reload yalnızca sertifika değişince gerekir; bunu Postfix/Dovecot konteynerlerinin içindeki `inotifywait` döngüsü yapar (Docker socket yok).

**Tech Stack:** Go 1.23+, `modernc.org/sqlite` (cgo yok), `golang.org/x/crypto/bcrypt`, `golang.org/x/net/idna`, `github.com/go-acme/lego/v4`, `html/template` + htmx (gömülü statik dosya), Debian trixie-slim (Postfix + `postfix-sqlite`, Dovecot 2.4 + `dovecot-sqlite`/`dovecot-lmtpd`/`dovecot-imapd`/`dovecot-managesieved`/`dovecot-sieve`), resmi `rspamd/rspamd` imajı, `redis:7-alpine`, Alpine + unbound.

**Spec:** `docs/superpowers/specs/2026-12-18-mailbaa-design.md`

**Bu planın kapsamı dışında (Plan 2 ve 3):** Cloudflare sihirbazı, DNS sağlık kontrolü, autoconfig/autodiscover, MTA-STS; install.sh, `mailbaa update/backup`, smarthost relay, kuyruk/log ekranları, TOTP 2FA, API anahtarları, kaba kuvvet engelleme, self-servis kullanıcı sayfası, Sieve/IMAPSieve spam öğrenme, proxy modu, CI imaj yayını, İngilizce çeviri metinleri (i18n altyapısı bu planda kurulur), gönderim limitinin Rspamd ratelimit ile uygulanması (`send_limit_per_hour` sütunu bu planda var ama uygulanmaz), domain başına spam eylemi (Junk'a taşı/reddet), kaynak kullanımı özeti, Maildir'in diskten silinmesi.

## Global Constraints

- Go modül adı: `mailbaa`. SQLite sürücüsü `modernc.org/sqlite` (Windows'ta cgo'suz test edilebilmeli).
- Veritabanı yolu (konteyner içi): `/data/db/mailbaa.db`; WAL modu, `busy_timeout=5000`, `foreign_keys=ON`.
- Paylaşılan DB dizini `/data/db` grup sahipliği **GID 5001 (`mailbaa`)**, mod `2770`; dosyalar `0660`. Postfix ve Dovecot'un DB okuyan kullanıcıları bu gruba eklenir (WAL okuyucuları `-shm` dosyasına yazmak zorundadır; salt-okunur izin yetmez).
- Posta deposu: `/var/vmail/<domain>/<local_part>/Maildir`, sahibi `vmail` **UID/GID 5000**.
- Şifre şeması: Dovecot `{BLF-CRYPT}` + bcrypt cost 10 (ARGON2 değil: Dovecot'ta giriş başına 64 MB bellek tüketir, 1 GB hedefini bozar). Yönetici şifreleri de bcrypt.
- Tüm adresler ve domainler küçük harfle saklanır; domainler IDNA punycode (`xn--...`) olarak saklanır.
- Postfix: `smtpd` süreçleri chroot **kapalı** (master.cf'de `n`), aksi halde SQLite dosyasına erişemez.
- Postfix → Dovecot teslim: `lmtp:inet:dovecot:24`. SASL: `inet:dovecot:12345`. Milter: `inet:rspamd:11332`.
- Portlar: 25, 465, 587, 143, 993, 4190, 80, 443.
- Submission (587/465) TLS + kimlik doğrulama zorunlu; 25'te relay yalnızca yerel domainlere (open relay yok); gönderen adresi `smtpd_sender_login_maps` ile kullanıcıya bağlı.
- Sertifika dosyaları: `/data/certs/fullchain.pem`, `/data/certs/privkey.pem`.
- DKIM dosyaları: `/data/dkim/<domain>.<selector>.key` (0640, GID 5001), selector map `/data/dkim/selectors.map` (`<domain> <selector>` satırları). Varsayılan selector: `mb<YYYYMMDD>`; RSA 2048.
- Dovecot 2.4 config sözdizimi (2.3 değil; değişkenler `%{user | domain}` biçiminde).
- Boşta mailbaa konteynerlerinin `docker stats` toplamı < 700 MB.
- Panel arayüz metinleri doğrudan kodda değil `i18n` anahtarlarıyla; bu planda yalnızca `tr` dosyası doldurulur.

## Review Focus

1. **Büyük/küçük harf karışık adres** (`Ali@Ornek.COM`): teslim, giriş ve alias çözümleme küçük harfli kayda eşleşmeli → Task 5 view testleri + Task 4 testi.
2. **Türkçe karakterli domain** (`şirket.com`): punycode olarak saklanıp eşleşmeli, panelde Unicode gösterilmeli → Task 3 testi.
3. **İçinde kutu olan domaini silme**: sessizce mail verisi silinmemeli; `ErrDomainNotEmpty` döner → Task 3 testi.
4. **Postfix okurken panel yazıyor** (`SQLITE_BUSY`): ikinci bağlantı yazarken okuma hata vermemeli → Task 1 testi.
5. **Domain admin'in URL'deki ID'yi değiştirip başka domaine erişmesi**: 404 dönmeli (varlığı bile sızmamalı) → Task 9 testi.

---

## Dosya yapısı

```
go.mod
cmd/mailbaa/main.go                 # alt komutlar: serve, migrate, admin create
internal/db/db.go                   # Open, Migrate
internal/db/migrations/0001_init.sql
internal/db/migrations/0002_views.sql
internal/passwd/passwd.go           # Dovecot BLF-CRYPT hash/verify
internal/store/domains.go
internal/store/mailboxes.go
internal/store/aliases.go
internal/store/admins.go
internal/store/errors.go
internal/authz/authz.go             # Principal, Can*, scope filtreleri
internal/dkim/dkim.go
internal/tlscert/tlscert.go         # self-signed + ACME HTTP-01
internal/i18n/i18n.go, tr.json
internal/web/server.go, session.go, csrf.go
internal/web/handlers_domains.go, handlers_mailboxes.go, handlers_aliases.go, handlers_admins.go
internal/web/templates/*.html, static/htmx.min.js
docker/panel/Dockerfile
docker/postfix/{Dockerfile,main.cf,master.cf,entrypoint.sh,sql/*.cf}
docker/dovecot/{Dockerfile,dovecot.conf,entrypoint.sh}
docker/rspamd/local.d/*.conf
docker/unbound/{Dockerfile,unbound.conf}
docker-compose.yml
test/e2e/e2e.sh
```

---

### Task 1: Proje iskeleti, veritabanı ve şema

**Files:**
- Create: `go.mod`, `cmd/mailbaa/main.go`, `internal/db/db.go`, `internal/db/migrations/0001_init.sql`, `.gitignore`
- Test: `internal/db/db_test.go`

**Interfaces:**
- Produces: `db.Open(path string) (*sql.DB, error)` (WAL, busy_timeout=5000, foreign_keys=ON pragma'larıyla DSN), `db.Migrate(*sql.DB) error` (gömülü `migrations/*.sql`, `schema_migrations(version)` tablosu, idempotent).

Şema (`0001_init.sql`), sütunlar sabittir:
- `domains(id INTEGER PK, name TEXT UNIQUE NOT NULL, active INT NOT NULL DEFAULT 1, max_mailboxes INT NOT NULL DEFAULT 0, max_total_quota INT NOT NULL DEFAULT 0, max_mailbox_quota INT NOT NULL DEFAULT 0, default_quota INT NOT NULL DEFAULT 1073741824, send_limit_per_hour INT NOT NULL DEFAULT 0, created_at TEXT)` — `0` = sınırsız, boyutlar byte.
- `mailboxes(id PK, domain_id FK→domains ON DELETE RESTRICT, local_part TEXT NOT NULL, password_hash TEXT NOT NULL, quota INT NOT NULL, display_name TEXT, active INT DEFAULT 1, created_at, UNIQUE(domain_id, local_part))`
- `aliases(id PK, domain_id FK ON DELETE CASCADE, source TEXT UNIQUE NOT NULL, goto TEXT NOT NULL, active INT DEFAULT 1)` — `source` tam adres ya da catch-all için `@domain`; `goto` virgülle ayrılmış adresler.
- `domain_aliases(id PK, alias_name TEXT UNIQUE NOT NULL, target_domain_id FK ON DELETE CASCADE, active INT DEFAULT 1)`
- `admins(id PK, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('super','domain')), active INT DEFAULT 1, created_at)`
- `admin_domains(admin_id FK ON DELETE CASCADE, domain_id FK ON DELETE CASCADE, PRIMARY KEY(admin_id, domain_id))`
- `dkim_keys(id PK, domain_id FK ON DELETE CASCADE, selector TEXT NOT NULL, private_pem TEXT NOT NULL, public_b64 TEXT NOT NULL, active INT DEFAULT 1, created_at, UNIQUE(domain_id, selector))`
- `sessions(token_hash TEXT PK, admin_id FK ON DELETE CASCADE, csrf TEXT NOT NULL, expires_at TEXT NOT NULL)`
- `settings(key TEXT PK, value TEXT NOT NULL)`

- [ ] **Step 1:** `git init`, `go mod init mailbaa`, `.gitignore` (`/bin`, `*.db*`).
- [ ] **Step 2: Failing testler** — `TestMigrateCreatesTables` (tüm tablolar `sqlite_master`'da), `TestMigrateIdempotent` (iki kez çağrı hata vermez, `schema_migrations` satır sayısı değişmez), `TestConcurrentReadDuringWrite` (bağlantı A transaction açıp `domains`'e yazarken, ayrı `db.Open` ile açılan B `SELECT count(*) FROM domains` hatasız döner; A commit eder).
- [ ] **Step 3:** `go test ./internal/db/...` → FAIL.
- [ ] **Step 4:** `db.Open`, `db.Migrate` ve şemayı yaz; `main.go`'da `migrate` alt komutu (`-db` bayrağı).
- [ ] **Step 5:** `go test ./internal/db/...` → PASS.
- [ ] **Step 6:** Commit: `feat: db şeması ve migration`.

### Task 2: Dovecot uyumlu şifre hash'i

**Files:** Create `internal/passwd/passwd.go`; Test `internal/passwd/passwd_test.go`

**Interfaces:**
- Produces: `passwd.Hash(plain string) (string, error)` → `"{BLF-CRYPT}$2y$10$..."`; `passwd.Verify(hash, plain string) bool`; `passwd.ErrTooShort` (8 karakterden kısa).

- [ ] **Step 1: Failing testler** — `TestHashPrefix` (`{BLF-CRYPT}$2y$10$` ile başlar), `TestVerify` (doğru → true, yanlış → false), `TestTooShort` (`"1234567"` → `ErrTooShort`), `TestVerifyAccepts2a` (`$2a$` ile üretilmiş hash'i de doğrular).
- [ ] **Step 2:** Çalıştır → FAIL.
- [ ] **Step 3:** Uygula: `bcrypt.GenerateFromPassword` çıktısındaki `$2a$` önekini `$2y$` yap (Dovecot/glibc crypt ikisini de kabul eder; `$2y$` standart PHP/Dovecot biçimi), `Verify` önce şema önekini ayıklar ve `$2y$`'yi bcrypt için `$2a$`'ya çevirir.
- [ ] **Step 4:** Çalıştır → PASS. **Step 5:** Commit.

### Task 3: Domain deposu

**Files:** Create `internal/store/errors.go`, `internal/store/domains.go`; Test `internal/store/domains_test.go`

**Interfaces:**
- Consumes: `db.Open`, `db.Migrate`.
- Produces:
  - `type Store struct{ DB *sql.DB }`, `store.New(db *sql.DB) *Store`
  - `type Domain struct{ ID int64; Name string /*punycode*/; DisplayName string /*unicode*/; Active bool; MaxMailboxes, MaxTotalQuota, MaxMailboxQuota, DefaultQuota int64; SendLimitPerHour int }`
  - `NormalizeDomain(in string) (ascii, unicode string, err error)` — trim, küçük harf, sondaki `.` atılır, `idna.Lookup.ToASCII`; en az bir nokta; `ErrInvalidDomain`.
  - `(*Store) CreateDomain(d Domain) (Domain, error)`, `GetDomain(id int64) (Domain, error)`, `GetDomainByName(name string)`, `ListDomains(ids []int64 /*nil=hepsi*/) ([]Domain, error)`, `UpdateDomain(d Domain) error`, `DeleteDomain(id int64) error`
  - Hatalar: `ErrNotFound`, `ErrExists`, `ErrInvalidDomain`, `ErrDomainNotEmpty`, `ErrLimitExceeded`, `ErrInvalidAddress`.

- [ ] **Step 1: Failing testler** — `TestCreateDomainLowercases` (`"Ornek.COM."` → `"ornek.com"`), `TestCreateDomainIDN` (`"şirket.com"` → Name `"xn--irket-ova.com"`, DisplayName `"şirket.com"`), `TestCreateDomainDuplicate` (`ErrExists`), `TestCreateDomainInvalid` (`"localhost"`, `"a b.com"`, `""` → `ErrInvalidDomain`), `TestDeleteDomainWithMailboxes` (kutusu olan domain → `ErrDomainNotEmpty`, domain hâlâ var), `TestDeleteEmptyDomain` (siler; DKIM ve alias'ları cascade ile gider), `TestListDomainsScoped` (ids verilince yalnızca o domainler).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula (kutu ekleme testi için `mailboxes`'e doğrudan SQL insert kullan; Task 4'e bağımlılık yok). **Step 4:** PASS. **Step 5:** Commit.

### Task 4: Posta kutusu deposu (domain sınırlarıyla)

**Files:** Create `internal/store/mailboxes.go`; Test `internal/store/mailboxes_test.go`

**Interfaces:**
- Consumes: Task 2 `passwd.Hash`, Task 3 `Store`, hatalar.
- Produces:
  - `type Mailbox struct{ ID, DomainID int64; LocalPart, Address, DisplayName string; Quota int64; Active bool }`
  - `(*Store) CreateMailbox(domainID int64, localPart, password, displayName string, quota int64 /*0=domain default*/) (Mailbox, error)`
  - `GetMailbox(id int64)`, `ListMailboxes(domainID int64)`, `UpdateMailbox(m Mailbox) error`, `SetMailboxPassword(id int64, password string) error`, `DeleteMailbox(id int64) error` (yalnızca DB kaydı; Maildir silme Plan 3'te)
  - `ParseAddress(in string) (local, domain string, err error)` — küçük harf; local part `^[a-z0-9._+-]{1,64}$`, başta/sonda nokta yok.

- [ ] **Step 1: Failing testler** — `TestCreateMailboxLowercase` (`"Ali"` → `ali`, Address `ali@ornek.com`), `TestMaxMailboxes` (max=2, üçüncüsü `ErrLimitExceeded`), `TestMaxMailboxQuota` (domain max 1 GiB, 2 GiB istek → `ErrLimitExceeded`), `TestMaxTotalQuota` (toplam 3 GiB, 2+2 → ikincisi `ErrLimitExceeded`), `TestDefaultQuota` (quota=0 → domain `DefaultQuota`), `TestMailboxConflictsWithAlias` (aynı adreste alias varsa `ErrExists`), `TestInvalidLocalPart` (`".ali"`, `"a@b"`, 65 karakter → `ErrInvalidAddress`), `TestPasswordStoredHashed` (`password_hash` `{BLF-CRYPT}` ile başlar).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula (sınır kontrolü + insert tek transaction'da). **Step 4:** PASS. **Step 5:** Commit.

### Task 5: Alias, catch-all, yönlendirme, domain alias + Postfix/Dovecot sorgu view'ları

**Files:**
- Create: `internal/store/aliases.go`, `internal/db/migrations/0002_views.sql`, `docker/postfix/sql/{virtual_domains,virtual_mailboxes,virtual_aliases,sender_login}.cf`, `docker/dovecot/sql_queries.conf`
- Test: `internal/store/aliases_test.go`, `internal/store/mailqueries_test.go`

**Interfaces:**
- Produces:
  - `type Alias struct{ ID, DomainID int64; Source string; Goto []string; Active bool }`
  - `(*Store) CreateAlias(domainID int64, source string, gotos []string) (Alias, error)` — `source` domain'e ait olmalı; `"@ornek.com"` catch-all.
  - `SetForwarding(mailboxID int64, targets []string, keepCopy bool) error` — `source=kutu adresi`, keepCopy ise `goto` kutunun kendisini de içerir; boş targets → alias silinir.
  - `CreateDomainAlias(aliasName string, targetDomainID int64) error`, `ListAliases(domainID int64)`, `DeleteAlias(id int64)`, `DeleteDomainAlias(id int64)`.
  - View'lar (`0002_views.sql`), Postfix/Dovecot yalnızca bunları sorgular:
    - `v_domains(name)` — aktif domainler + aktif domain alias'ları.
    - `v_mailboxes(address, maildir, quota, password, domain, local_part)` — aktif kutu + aktif domain; `maildir = domain || '/' || local_part || '/'`.
    - `v_alias_map(source, goto)` — aktif alias'lar ∪ her kutunun kendine eşlemesi (alias'ı olmayan kutular için; catch-all kutuları yutmasın diye) ∪ domain alias genişlemesi (`ali@alias.com → ali@hedef.com`, hem kutular hem alias'lar için).
    - `v_sender_login(address, owner)` — kutu kendi adresine; alias adresleri `goto`'sundaki yerel kutulara.
  - `.cf` dosyalarındaki `query =` satırları Postfix `%s` yer tutucusunu kullanır ve `lower('%s')` ile karşılaştırır.

- [ ] **Step 1: Failing store testleri** — `TestCatchAllDoesNotShadowMailbox`, `TestForwardKeepCopy` (`goto` = `[ali@ornek.com, x@gmail.com]`), `TestAliasSourceOtherDomainRejected` (`ErrInvalidAddress`), `TestDomainAliasNameCannotBeExistingDomain` (`ErrExists`).
- [ ] **Step 2: Failing sorgu testleri** — `mailqueries_test.go`, `docker/postfix/sql/*.cf` dosyalarını okuyup `query =` satırını alır, `%s` yerine değeri koyup sorgular (yapılandırma ile test aynı SQL'i kullanır). Fixture: `ornek.com` (kutu `ali`, alias `info→ali`, catch-all `@ornek.com→ali`), domain alias `ornek.net→ornek.com`, pasif kutu `eski`.
  - `virtual_domains("ORNEK.com")` → 1 satır; `("ornek.net")` → 1; `("yok.com")` → 0.
  - `virtual_aliases("info@ornek.com")` → `ali@ornek.com`; `("ali@ornek.net")` → `ali@ornek.com`; `("random@ornek.com")` → 0 satır (catch-all `@ornek.com` anahtarıyla ayrıca sorgulanır → `ali@ornek.com`); `("ali@ornek.com")` → `ali@ornek.com`.
  - `virtual_mailboxes("Ali@Ornek.com")` → `ornek.com/ali/`; `("eski@ornek.com")` → 0.
  - `sender_login("info@ornek.com")` → `ali@ornek.com`.
  - Dovecot: `sql_queries.conf`'taki passdb sorgusu (`%{user}` yerine değer) `ali@ornek.com` için `password` döner; `eski@ornek.com` için 0 satır.
- [ ] **Step 3:** FAIL. **Step 4:** View'ları, store fonksiyonlarını ve `.cf`/Dovecot sorgu dosyalarını yaz. **Step 5:** PASS. **Step 6:** Commit.

### Task 6: Yöneticiler ve yetkilendirme

**Files:** Create `internal/store/admins.go`, `internal/authz/authz.go`; Test `internal/store/admins_test.go`, `internal/authz/authz_test.go`

**Interfaces:**
- Produces:
  - `type Admin struct{ ID int64; Username string; Role string /*"super"|"domain"*/; Active bool; DomainIDs []int64 }`
  - `(*Store) CreateAdmin(username, password, role string, domainIDs []int64) (Admin, error)`, `GetAdmin(id)`, `GetAdminByUsername(u)`, `ListAdmins()`, `UpdateAdmin(a Admin) error` (rol + domainler), `SetAdminPassword(id, pw)`, `DeleteAdmin(id) error` (son aktif süper admin silinemez → `authz.ErrLastSuperAdmin`), `CheckAdminLogin(username, password string) (Admin, error)` (pasif/yanlış → `ErrNotFound`; zamanlama için kullanıcı yoksa da sahte bcrypt karşılaştırması).
  - `authz.Principal{ AdminID int64; Role string; DomainIDs []int64 }`
  - `(p Principal) IsSuper() bool`, `CanManageDomain(domainID int64) bool`, `CanCreateDomain() bool` (yalnızca super), `CanManageAdmins() bool` (yalnızca super), `CanEditDomainLimits() bool` (yalnızca super), `DomainScope() []int64` (super → nil, domain admin → kendi listesi; boşsa `[]int64{}` — nil değil, hiçbir şey göremez).
  - `authz.ErrForbidden`, `authz.ErrLastSuperAdmin`.

- [ ] **Step 1: Failing testler** — `TestDomainAdminScope` (domain 1'e atanmış admin: `CanManageDomain(1)` true, `(2)` false, `CanCreateDomain()` false), `TestDomainAdminEmptyScopeSeesNothing` (`DomainScope()` boş slice, `ListDomains` 0 sonuç), `TestSuperSeesAll`, `TestCannotDeleteLastSuper`, `TestCheckAdminLoginInactive`, `TestRoleValidation` (`"root"` → hata).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 7: DKIM anahtarları

**Files:** Create `internal/dkim/dkim.go`, `internal/store/dkim.go` (`AddDKIMKey`, `ActiveDKIMKey`); Test `internal/dkim/dkim_test.go`

**Interfaces:**
- Consumes: `store.Store`, `store.Domain`.
- Produces:
  - `dkim.Generate(domainID int64, now time.Time) (selector, privatePEM, publicB64 string, err error)` — RSA 2048, selector `"mb" + now.Format("20060102")`.
  - `dkim.TXTValue(publicB64 string) string` → `"v=DKIM1; k=rsa; p=<publicB64>"`.
  - `(*Store) AddDKIMKey(domainID int64, selector, privPEM, pubB64 string) error`, `ActiveDKIMKey(domainID int64) (selector, pubB64 string, err error)`.
  - `dkim.WriteFiles(dir string, s *store.Store) error` — tüm aktif anahtarları `<domain>.<selector>.key` (0640) olarak yazar, `selectors.map`'i atomik (geçici dosya + rename) yazar, artık aktif olmayan `.key` dosyalarını siler. Domain alias'ları da hedef domainin anahtarıyla map'e eklenir (`ornek.net mbYYYYMMDD` → dosya `ornek.net.<selector>.key` kopyası).
  - Domain oluşturulunca DKIM anahtarı otomatik üretilir: `CreateDomain` sonrası çağrılacak `dkim.EnsureForDomain(s *store.Store, dir string, domainID int64) error`.

- [ ] **Step 1: Failing testler** — `TestGenerateSelectorFormat` (`2026-12-18` → `mb20261218`), `TestTXTValueParses` (`p=` sonrası base64 decode → `x509.ParsePKIXPublicKey` RSA 2048), `TestWriteFilesMap` (iki domain → map'te iki satır, iki dosya, izin 0640 — Windows'ta izin kontrolünü `runtime.GOOS` ile atla), `TestWriteFilesRemovesStale`, `TestEnsureForDomainIdempotent`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 8: Web iskeleti — oturum, CSRF, i18n, giriş

**Files:** Create `internal/i18n/i18n.go`, `internal/i18n/tr.json`, `internal/web/server.go`, `session.go`, `csrf.go`, `templates/layout.html`, `templates/login.html`, `static/htmx.min.js`; Test `internal/web/session_test.go`

**Interfaces:**
- Produces:
  - `i18n.T(lang, key string, args ...any) string` (anahtar yoksa anahtarın kendisini döner; `tr` varsayılan).
  - `web.Config{ DB *sql.DB; DKIMDir string; SecureCookies bool; Now func() time.Time }`, `web.New(cfg Config) http.Handler`.
  - Oturum: rastgele 32 byte token, cookie `mb_session` (HttpOnly, SameSite=Strict, Secure=cfg.SecureCookies, 12 saat), DB'de `sha256(token)` saklanır. `principalFrom(r *http.Request) (authz.Principal, bool)` — handler'lar bunu kullanır.
  - CSRF: her POST/DELETE form alanı `csrf` ya da `X-CSRF-Token` header'ı oturumun `csrf` değeriyle eşleşmeli, yoksa 403.
  - Rotalar: `GET /login`, `POST /login`, `POST /logout`, `GET /static/...`. Oturumsuz istekler `/login`'e 303.
  - Giriş denemesi rate limit: IP başına 10 deneme / 15 dk, aşılınca 429 (bellek içi; kalıcı engelleme Plan 3).

- [ ] **Step 1: Failing testler** (`httptest`) — `TestLoginSuccessSetsCookie`, `TestLoginWrongPassword` (200 + hata mesajı, cookie yok), `TestProtectedRedirects` (`GET /` → 303 `/login`), `TestPostWithoutCSRF403`, `TestLogoutInvalidatesSession` (aynı cookie ile `GET /` → 303), `TestLoginRateLimit` (11. deneme 429), `TestI18nFallback`.
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 9: Domain, kutu ve alias sayfaları (yetki kontrollü)

**Files:** Create `internal/web/handlers_domains.go`, `handlers_mailboxes.go`, `handlers_aliases.go`, ilgili `templates/*.html`; Test `internal/web/handlers_test.go`

**Interfaces:**
- Consumes: Task 3–8.
- Produces rotalar:
  - `GET /` → domain listesi (`ListDomains(p.DomainScope())`), her domainde kutu sayısı / kota kullanımı (DB'deki kota toplamı).
  - `GET /domains/new`, `POST /domains` (yalnızca super; DKIM `EnsureForDomain` + `WriteFiles` çağrılır).
  - `GET /domains/{id}`, `POST /domains/{id}` (limit alanları yalnızca super tarafından değiştirilebilir; domain admin gönderse bile yok sayılır), `POST /domains/{id}/delete` (yalnızca super; `ErrDomainNotEmpty` → kullanıcıya mesaj).
  - `GET /domains/{id}` sayfası DNS kayıtları bölümünü gösterir: MX, SPF (`v=spf1 mx -all`), DKIM (`<selector>._domainkey` + `TXTValue`), DMARC — sunucu hostname'i `settings.hostname`'den. (Cloudflare butonu Plan 2.)
  - `POST /domains/{id}/mailboxes`, `GET/POST /mailboxes/{id}`, `POST /mailboxes/{id}/password`, `POST /mailboxes/{id}/forwarding`, `POST /mailboxes/{id}/delete`.
  - `POST /domains/{id}/aliases`, `POST /aliases/{id}/delete`, `POST /domains/{id}/domain-aliases`.
  - Yetki kuralı: kapsam dışındaki her kaynak için **404** (403 değil). Store hataları: `ErrLimitExceeded`/`ErrExists`/`ErrInvalid*` → 422 + form üstünde i18n mesajı.
  - htmx: listeler `hx-post` ile kısmi şablon döner; JavaScript olmadan da formlar çalışır (normal POST + 303).

- [ ] **Step 1: Failing testler** — `TestDomainAdminCannotSeeOtherDomain` (`GET /domains/2` → 404), `TestDomainAdminCannotCreateMailboxInOtherDomain` (`POST /domains/2/mailboxes` → 404, DB'de kayıt yok), `TestDomainAdminCannotEditMailboxByID` (domain 2'deki kutunun ID'si ile `POST /mailboxes/{id}/password` → 404), `TestDomainAdminCannotCreateDomain` (`POST /domains` → 403), `TestDomainAdminLimitFieldsIgnored` (`max_mailboxes=999` gönderir, değer değişmez), `TestSuperCreatesDomainWritesDKIM` (DKIM dizininde `selectors.map` satırı oluşur), `TestLimitErrorShown` (422 ve `i18n` mesajı gövdede), `TestDomainPageShowsDNSRecords` (gövdede `v=DKIM1; k=rsa; p=` ve `v=spf1 mx -all`).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula. **Step 4:** PASS. **Step 5:** Commit.

### Task 10: Yönetici yönetimi sayfası ve CLI

**Files:** Create `internal/web/handlers_admins.go`, `templates/admins.html`; Modify `cmd/mailbaa/main.go`; Test `internal/web/admins_test.go`, `cmd/mailbaa/main_test.go`

**Interfaces:**
- Produces:
  - `GET /admins`, `POST /admins`, `POST /admins/{id}` (rol + domain seçimi + aktif), `POST /admins/{id}/password`, `POST /admins/{id}/delete` — hepsi yalnızca super (diğerleri 403).
  - CLI: `mailbaa admin create -db <path> -username <u> -password-stdin -role super|domain` (şifre stdin'den; ilk kurulumda süper admin oluşturmak için). `mailbaa serve -db <path> -dkim-dir <dir> -certs-dir <dir> -http :80 -https :443 -hostname <h>`. `serve` başlarken `settings.hostname`'i yazar ve migration'ı çalıştırır.

- [ ] **Step 1: Failing testler** — `TestDomainAdminCannotOpenAdmins` (403), `TestSuperAssignsDomains` (admin'e domain 1,3 atanır → `admin_domains`'te 2 satır), `TestCannotDeleteLastSuperViaUI` (422), `TestCLICreateAdmin` (`run([]string{"admin","create",...}, stdin)` sonrası `CheckAdminLogin` başarılı).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula (`main.go`'da test edilebilir `run(args []string, stdin io.Reader, stdout io.Writer) int`). **Step 4:** PASS. **Step 5:** Commit.

### Task 11: TLS sertifikası (self-signed yedek + ACME HTTP-01)

**Files:** Create `internal/tlscert/tlscert.go`; Modify `cmd/mailbaa/main.go`; Test `internal/tlscert/tlscert_test.go`

**Interfaces:**
- Produces:
  - `tlscert.EnsureSelfSigned(dir, hostname string, now time.Time) (created bool, err error)` — `fullchain.pem` yoksa ECDSA P-256 self-signed (SAN = hostname, 90 gün) yazar; varsa dokunmaz.
  - `tlscert.NeedsRenewal(certPEM []byte, now time.Time) (bool, error)` — self-signed ise ya da kalan süre < 30 gün ise true.
  - `tlscert.Manager{ Dir, Hostname, Email string; Staging bool }`, `(m *Manager) ObtainHTTP01(ctx) error` (lego, HTTP-01 challenge'ını panelin :80 handler'ına bağlayan `http.Handler` döndüren `ChallengeHandler() http.Handler`), `(m *Manager) Run(ctx)` — açılışta ve 12 saatte bir `NeedsRenewal` → `ObtainHTTP01`; başarısızlık self-signed'ı bozmaz, loglanır. Dosyalar geçici dosya + rename ile atomik yazılır (Postfix/Dovecot yarım dosya okumasın).
  - `serve`: :80 → ACME challenge + HTTPS'e yönlendirme; :443 → panel, `GetCertificate` her çağrıda diskteki güncel sertifikayı (mtime cache) kullanır.

- [ ] **Step 1: Failing testler** — `TestEnsureSelfSignedCreates`, `TestEnsureSelfSignedKeepsExisting` (mtime değişmez), `TestNeedsRenewalSelfSigned` (true), `TestNeedsRenewalFresh` (60 gün kalan CA imzalı test sertifikası → false; test içinde kendi CA'sını üretir), `TestNeedsRenewalExpiring` (20 gün → true).
- [ ] **Step 2:** FAIL. **Step 3:** Uygula (ACME çağrısının kendisi birim testlenmez; e2e'de staging ile denenmez, Plan 3 kurulum testinde). **Step 4:** PASS. **Step 5:** Commit.

### Task 12: Konteynerler ve compose

**Files:** Create `docker/panel/Dockerfile`, `docker/postfix/{Dockerfile,main.cf,master.cf,entrypoint.sh}`, `docker/dovecot/{Dockerfile,dovecot.conf,entrypoint.sh}`, `docker/rspamd/local.d/{worker-proxy.inc,dkim_signing.conf,arc.conf,redis.conf,options.inc,actions.conf,milter_headers.conf}`, `docker/unbound/{Dockerfile,unbound.conf}`, `docker-compose.yml`

**Interfaces:**
- Consumes: Task 5 `.cf` ve `sql_queries.conf`; Global Constraints'teki yollar/UID/GID.
- Produces (compose servis adları sabit — e2e ve Plan 2/3 bunları kullanır): `panel`, `postfix`, `dovecot`, `rspamd`, `redis`, `unbound`. Volume'lar: `mb-db:/data/db`, `mb-dkim:/data/dkim`, `mb-certs:/data/certs`, `mb-vmail:/var/vmail`, `mb-redis`. Ortam: `MAILBAA_HOSTNAME`.

Kurallar:
- `panel`: çok aşamalı build (golang → debian-slim/distroless), `CGO_ENABLED=0`, kullanıcı UID 5002 + GID 5001; 80/443.
- `postfix`: `postfix`, `postfix-sqlite`, `inotify-tools`, `ca-certificates`. `postfix` kullanıcısı GID 5001'e eklenir. `main.cf`: `myhostname=$MAILBAA_HOSTNAME`, `virtual_mailbox_domains/maps`, `virtual_alias_maps` → `sqlite:/etc/postfix/sql/*.cf`; `virtual_transport=lmtp:inet:dovecot:24`; `smtpd_milters=inet:rspamd:11332`, `non_smtpd_milters` aynı, `milter_default_action=accept`; `smtpd_tls_security_level=may`, submission/smtps'te `encrypt` + `smtpd_sasl_auth_enable=yes` + `smtpd_sender_restrictions=reject_sender_login_mismatch`; `smtpd_relay_restrictions=permit_sasl_authenticated,reject_unauth_destination`; `mynetworks=127.0.0.0/8`; `smtpd_tls_protocols=>=TLSv1.2`; `message_size_limit=52428800`. `entrypoint.sh`: `MAILBAA_HOSTNAME`'i yerleştirir, sertifika yoksa bekler, postfix'i başlatır, `inotifywait -m -e close_write,moved_to /data/certs` ile `postfix reload`.
- `dovecot`: Dovecot 2.4 + sqlite/lmtpd/imapd/managesieved/sieve. `vmail` 5000:5000; auth süreci kullanıcısı GID 5001'e eklenir. Dinleyiciler: imap 143 (STARTTLS) / imaps 993, lmtp `inet 24` (yalnızca compose ağı), auth `inet 12345` (Postfix SASL), managesieve 4190. `ssl=required`, `auth_allow_cleartext=no` (TLS dışında düz metin giriş yok), `mail_location` = `maildir:/var/vmail/%{user|domain}/%{user|username}/Maildir`, quota plugin (`quota_storage_size` = `v_mailboxes.quota` byte), özel klasörler: Drafts, Sent, Junk, Trash (auto=subscribe). `auth_failure_delay=2s`. Entrypoint: Postfix'teki gibi inotify ile `doveadm reload`.
- `rspamd`: `worker-proxy.inc` milter modu 11332; `redis.conf` → `redis:6379`; `options.inc` DNS → `unbound:53`; `dkim_signing.conf`: `path = "/data/dkim/$domain.$selector.key"; selector_map = "/data/dkim/selectors.map"; use_domain = "header"; allow_username_mismatch = true; sign_authenticated = true; sign_local = true;` `arc.conf` aynı anahtarlarla. `actions.conf`: `reject = 15; add_header = 6; greylist = 4;`. Redis `maxmemory 64mb`, `maxmemory-policy allkeys-lru`. Rspamd `count = 1` normal worker (RAM).
- `unbound`: yalnızca compose ağına açık, DNSSEC doğrulama, cache 16m.
- Tüm servislerde `restart: unless-stopped` ve `mem_limit` (panel 128m, postfix 128m, dovecot 192m, rspamd 384m, redis 96m, unbound 64m) — bunlar tavan, hedef değil.

- [ ] **Step 1:** Dosyaları yaz.
- [ ] **Step 2:** `docker compose build` → tüm imajlar başarıyla oluşur.
- [ ] **Step 3:** `MAILBAA_HOSTNAME=mail.test.local docker compose up -d` → `docker compose ps` altı servis `running`; `docker compose exec postfix postfix check` çıktı yok; `docker compose exec dovecot doveconf -n` hata yok; `docker compose exec rspamd rspamadm configtest` → `syntax OK`.
- [ ] **Step 4:** `docker compose exec postfix postmap -q ali@ornek.com sqlite:/etc/postfix/sql/virtual_mailboxes.cf` (önce CLI ile domain+kutu oluşturulduktan sonra) → `ornek.com/ali/`. Bu, GID 5001 / WAL izinlerinin çalıştığını kanıtlar.
- [ ] **Step 5:** Commit.

### Task 13: Uçtan uca test

**Files:** Create `test/e2e/e2e.sh`, `test/e2e/docker-compose.test.yml` (`swaks` ve `curl` içeren `tester` servisi, aynı ağda)

Senaryo (betik her adımda başarısızlıkta çıkış kodu ≠ 0 verir):
1. Compose temiz volume'larla kalkar; `mailbaa admin create` ile süper admin; panel CLI/HTTP üzerinden `ornek.test` domaini + `ali` ve `veli` kutuları.
2. `swaks --server postfix:587 --tls --auth-user ali@ornek.test --auth-password ... --to veli@ornek.test` → `250`.
3. `curl --insecure imaps://dovecot/INBOX -u veli@ornek.test:...` → mesaj var; gövdede `DKIM-Signature:` ve `d=ornek.test`.
4. **Open relay testi:** `swaks --server postfix:25 --from x@disari.test --to y@baskadisari.test` kimlik doğrulamasız → `554`/`454 Relay access denied`.
5. **Kimlik doğrulamasız submission:** 587'de AUTH olmadan gönderim → reddedilir.
6. **Sahte gönderen:** `ali` ile giriş yapıp `From/MAIL FROM: veli@ornek.test` → `reject_sender_login_mismatch` ile reddedilir.
7. **GTUBE** test spam metni 25'ten → `554` reddedilir.
8. **Büyük harfli adres:** `VELI@Ornek.TEST`'e teslim → veli'nin INBOX'ına düşer.
9. **Panel değişikliği reload'suz geçerli:** panelden yeni kutu oluştur → 2 saniye içinde mail alabilir.
10. **RAM:** 60 saniye bekle, `docker stats --no-stream` toplamı < 700 MB.

- [ ] **Step 1:** Betiği yaz. **Step 2:** `bash test/e2e/e2e.sh` → `ALL PASSED`. **Step 3:** Başarısız adım varsa düzelt (`superpowers:systematic-debugging`), tekrar çalıştır. **Step 4:** Commit.
