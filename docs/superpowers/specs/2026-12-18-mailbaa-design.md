# mailbaa — Tasarım Belgesi

Tarih: 2026-12-18
Durum: Onaylandı (2026-12-18)

## 1. Amaç ve neden

mailcow'un yaptığı işi yapan, self-hosted bir posta sunucusu: birden fazla domain, posta kutuları,
mail alma/gönderme, spam filtresi ve bunları yöneten bir web paneli. Fark: mailcow çok ağır
(15+ konteyner, 3–6 GB RAM; ClamAV, SOGo, Solr, MySQL vb.). mailbaa küçük bir VPS'te
(512 MB–1 GB RAM) rahat çalışmalı, ama mailcow kadar sağlam olmalı.

Ek olarak domain kurulumu Cloudflare ile "tek tuşla" yapılabilmeli: kullanıcı bir sihirbazda
ileri-ileri diyerek tüm DNS kayıtlarını Cloudflare'e otomatik ekletebilmeli.

## 2. Hedefler

- Çoklu domain, posta kutusu, alias, yönlendirme, catch-all yönetimi tek panelden.
- Standart istemcilerle (Thunderbird, Outlook, iOS/Android Mail) IMAP + SMTP Submission ile kullanım.
- Spam filtresi, DKIM imzalama, SPF/DMARC doğrulama.
- Cloudflare otomatik DNS sihirbazı + her domain için DNS sağlık kontrolü.
- Otomatik Let's Encrypt sertifikası.
- Boşta toplam RAM < 700 MB (hedef), kesinlikle < 1 GB.
- Tek komutla kurulum, tek komutla güncelleme.

## 3. Kapsam dışı (v1)

- Webmail (ileride isteğe bağlı SnappyMail konteyneri olarak eklenebilir).
- Antivirüs (ClamAV) — ileride isteğe bağlı profil.
- Tam metin arama (Solr/Xapian).
- Takvim/kişiler (CalDAV/CardDAV).
- Toplu e-posta / pazarlama kampanyaları.
- Çok sunuculu küme / yüksek erişilebilirlik.
- Cloudflare dışındaki DNS sağlayıcıları için otomatik ekleme (elle mod tüm sağlayıcılarda çalışır;
  sağlayıcı arayüzü ileride başka sağlayıcı eklenebilecek şekilde tasarlanır).

## 4. Anti-hedefler (çalışsa bile başarısızlık sayılır)

- Boşta 1 GB RAM'i aşması.
- Open relay olması veya kimlik doğrulamasız gönderime izin vermesi.
- Kullanıcının mevcut DNS kayıtlarını sormadan silmesi/üzerine yazması.
- `mail.` kaydını Cloudflare proxy (turuncu bulut) açık şekilde eklemesi.
- Kurulumun elle ayar dosyası düzenlemeyi gerektirmesi.

## 5. Kısıtlar

- Hedef ortam: Linux VPS (Debian/Ubuntu), Docker + Docker Compose, amd64 ve arm64.
- Gelen mail için 25. port dışarıdan erişilebilir olmalı. Giden 25 kapalıysa (birçok sağlayıcı
  kapatır) kurulum scripti uyarır ve panelden **smarthost/relay** (ör. SES, Mailgun, sağlayıcı relay'i;
  host, port, kullanıcı, şifre) tanımlanabilir. Relay tanımlıysa sihirbaz SPF'e relay'in `include:`
  değerini ekler. **Benim kararım** (mailcow da destekliyor, maliyeti düşük).
- PTR (reverse DNS) kaydı Cloudflare'den yapılamaz; VPS sağlayıcısının panelinden yapılır.
  Panel bunu kontrol edip uyarır, ekleyemez.

## 6. Yaklaşımlar

| Yaklaşım | Artı | Eksi |
|---|---|---|
| **A. Postfix + Dovecot + Rspamd + kendi Go panelimiz** (SEÇİLDİ) | Yıllarca sahada kanıtlanmış parçalar, bol dokümantasyon, mailcow ile aynı çekirdek | Birden fazla servisin ayarını panelden üretmek gerekiyor |
| B. Stalwart + üstüne panel | En hafif (~150 MB), en az kod | Stalwart'ın zaten paneli var; onun API'sine bağımlılık; daha genç |
| C. Mail sunucusunu sıfırdan Go ile yazmak | Tam kontrol | Aylar sürer, güvenlik riski, sağlamlık hedefine ters — elendi |

Kullanıcı A'yı seçti. Gerekçe: "mailcow kadar sağlam" hedefi kanıtlanmış parçalarla sağlanıyor;
hafiflik ağır ekstraların (ClamAV, SOGo, Solr, MySQL) çıkarılmasıyla elde ediliyor.

## 7. Mimari

### 7.1 Konteynerler

| Konteyner | Görev | Yaklaşık RAM |
|---|---|---|
| `panel` | Go ile yazılmış tek binary: web panel, API, ayar üretici, ACME, DNS işleri, autoconfig | 30–60 MB |
| `postfix` | SMTP (25 alma, 587/465 gönderim) | 30–60 MB |
| `dovecot` | IMAP (143/993), LMTP teslim, ManageSieve (4190), SASL auth, kota | 30–80 MB |
| `rspamd` | Spam filtresi, DKIM imzalama, SPF/DMARC/ARC kontrolü | 150–250 MB |
| `redis` | Rspamd'nin bayes/greylist/ratelimit verisi | 10–30 MB |
| `unbound` | Yerel DNSSEC doğrulayan resolver (RBL sorguları public resolver'larda engellenir) | 20–40 MB |

Mailcow'un çekirdeğiyle aynı mantık; bilerek çıkarılanlar: ClamAV, SOGo, Solr, MySQL, PHP-FPM, nginx (panel kendi HTTP sunucusu), ACME konteyneri, netfilter konteyneri.

### 7.2 Veri ve kimlik doğrulama

- Tek kaynak: panelin SQLite veritabanı (WAL modu), paylaşılan volume'da.
- Postfix `sqlite` lookup tabloları ile domain/kutu/alias sorgular (salt okunur).
- Dovecot `passdb`/`userdb` sqlite sürücüsü ile kimlik doğrular (salt okunur).
- Postfix SMTP AUTH'u Dovecot SASL üzerinden yapar.
- Şifreler: Dovecot uyumlu `ARGON2ID` (veya `BLF-CRYPT`) hash.
- Postalar: Maildir, `/var/vmail/<domain>/<kullanıcı>`, kota Dovecot quota plugin ile.

### 7.3 Ayar üretimi

Panel, Postfix/Dovecot/Rspamd için gereken dinamik ayar parçalarını (DKIM anahtar haritası,
sertifika yolları, hostname vb.) şablondan üretir, paylaşılan volume'a yazar ve ilgili servise
reload sinyali gönderir (Docker API ya da servislerin içindeki küçük bir reload tetikleyicisi —
yöntem uygulayıcıya bırakıldı). Statik ayarlar imajların içinde gelir.

### 7.4 TLS

- Panel ACME istemcisi gömülü (ör. `lego`).
- Cloudflare token'ı varsa DNS-01, yoksa port 80 üzerinden HTTP-01.
- Sertifika: sunucu hostname'i (Postfix/Dovecot bunu kullanır) + panel/HTTPS için her domainin
  `autoconfig.<domain>`, `autodiscover.<domain>` (ve opsiyonel `mail.<domain>`) isimleri.
- Yenileme otomatik; Postfix/Dovecot reload edilir.

### 7.5 Portlar

25, 465, 587, 143, 993, 4190, 80, 443 (panel + autoconfig/autodiscover + ACME).

**Benim kararım:** varsayılan kurulum sunucunun mail'e ayrılmış olduğunu varsayar; panel 80/443'ü
kendisi kullanır. Kurulum scripti 80/443 doluysa bunu fark edip "proxy arkası" moduna geçmeyi önerir:
panel iç bir portta (ör. 127.0.0.1:8080) dinler, mevcut nginx/Apache için örnek proxy ayarı verilir,
sertifika Cloudflare DNS-01 ile alınır (Cloudflare yoksa mevcut web sunucusunun sertifikası yolu girilir).

## 8. Panel özellikleri (v1)

### 8.1 Yönetim
- Domain: ekle/sil/askıya al, varsayılan kota, maks. kutu sayısı.
- Posta kutusu: oluştur/sil/askıya al, şifre, kota, görünen ad.
- Alias, yönlendirme (kopyasını tut seçeneğiyle), catch-all.
- Domain alias (ornek.net → ornek.com).
- Kullanıcı başına gönderim limiti (Rspamd ratelimit).
- Posta kuyruğu görüntüleme, yeniden dene, sil.
- Log görüntüleyici (son N satır, filtrelenebilir: gönderim/teslim/spam/auth).
- Kaynak kullanımı özeti (RAM, disk, kutu boyutları).

### 8.2 Cloudflare otomatik DNS sihirbazı

Adımlar:
1. Domain adı girilir.
2. DNS sağlayıcı seçilir: Cloudflare / Elle.
3. Cloudflare: API token girilir (yalnızca "Zone → DNS → Edit" yetkisi) → Doğrula → zone bulunur.
   Token şifreli saklanır, birden çok domainde tekrar kullanılabilir.
4. Eklenecek kayıtlar önizlenir:
   - Tüm domainler tek sunucu hostname'ini kullanır (ör. `mail.anadomain.com`). Bu hostname'in
     `A`/`AAAA` kaydı (**proxy kapalı, zorunlu**) ilk kurulumda bir kez eklenir; PTR ve HELO da
     bu isimle eşleşir. **Benim kararım:** domain başına ayrı `mail.<domain>` kullanılmaz, çünkü
     tek PTR/HELO olduğu için teslim edilebilirliği bozar ve her domaine sertifika/SNI gerektirir.
   - (opsiyonel, kullanıcı kolaylığı) `CNAME` `mail.<domain>` → sunucu hostname'i (proxy kapalı)
   - `MX` `<domain>` → sunucu hostname'i (öncelik 10)
   - `TXT` SPF: `v=spf1 mx -all` (mevcut SPF varsa birleştirme önerilir)
   - `TXT` DKIM: `<selector>._domainkey.<domain>`
   - `TXT` DMARC: `_dmarc.<domain>` → `v=DMARC1; p=quarantine; rua=mailto:postmaster@<domain>`
   - `CNAME` `autoconfig`, `autodiscover` (proxy kapalı)
   - `SRV` `_submissions._tcp`, `_imaps._tcp`, `_autodiscover._tcp`
   - (opsiyonel) MTA-STS ve TLS-RPT kayıtları
5. Çakışma varsa her kayıt için: Üzerine yaz / Atla / Birleştir (SPF). Sessiz silme yok.
6. "Cloudflare'e ekle" → kayıtlar eklenir → otomatik DNS sağlık kontrolü sonuçları gösterilir.

Elle mod: aynı kayıt listesi kopyalanabilir gösterilir; "Kontrol et" butonu.

DKIM anahtarı yenilendiğinde Cloudflare'deki kayıt aynı mekanizmayla güncellenir
(eski selector bir süre tutulur, sonra silinir).

### 8.3 DNS sağlık kontrolü
Her domain için: MX, SPF, DKIM, DMARC, A/AAAA, PTR (sunucu IP → hostname eşleşmesi),
mail kaydının proxy'de olmadığı, port 25 erişilebilirliği. Panel ana sayfasında yeşil/kırmızı özet.

### 8.4 Hesaplar, roller ve güvenlik

Kullanıcı kararı: mailcow'daki gibi, bir yönetici hesabı açılırken tam yetkili mi yoksa belirli
domainlerle sınırlı mı olacağı seçilir. Rol/yetki modeli baştan kurulur; her panel sayfası ve
API uç noktası yetki kontrolünden geçer.

| Rol | Yetki |
|---|---|
| **Süper admin** | Her şey: tüm domainler, sistem ayarları (hostname, relay, TLS, yedek), kuyruk ve loglar, yönetici hesapları oluşturma/yetkilendirme |
| **Domain admin** | Yalnızca kendisine atanmış domainler: kutu/alias/yönlendirme/catch-all yönetimi, o domainlerin DNS sihirbazı ve sağlık kontrolü, o domainlerin kutu kullanım istatistikleri. Yeni domain ekleyemez, domain silemez, sistem ayarlarını göremez. |
| **Posta kullanıcısı** | Self-servis sayfası (aşağıda) |

- Süper admin, domain admin'e domain atarken o domain için sınır koyar: maks. kutu sayısı,
  toplam kota, kutu başına maks. kota, gönderim limiti. Domain admin bu sınırları aşamaz.
- **Benim kararım:** domain admin v1'de posta kuyruğunu ve sistem loglarını görmez (log'ları domaine
  göre filtrelemek ayrı iş; ileride eklenebilir).
- **Benim kararım:** Cloudflare token'ı hesaba aittir; domain admin kendi token'ını girebilir,
  süper adminin token'ını göremez/kullanamaz.
- API anahtarları sahibinin rolü ve domain kapsamıyla sınırlıdır.
- Tüm yönetici hesaplarında TOTP 2FA (süper admin zorunlu kılabilir).
- Posta kullanıcıları için basit self-servis sayfası: şifre değiştirme, yönlendirme/otomatik yanıt (Sieve).
- Kaba kuvvet koruması: panel login'de rate limit; IMAP/SMTP auth için Dovecot auth penalty
  + panelin logları izleyip tekrar eden başarısız IP'leri geçici engellemesi (engelleme yöntemi:
  Postfix/Dovecot düzeyinde erişim listesi; host iptables'a dokunmak uygulayıcının kararına bırakıldı,
  ama varsayılan kurulumda host firewall'una dokunmamalı).
- Panel API'si için API anahtarı (otomasyon için).

### 8.5 Spam
- Rspamd varsayılan ayarlarla + Redis bayes.
- Kullanıcı bir maili Junk'a taşıyınca spam, Junk'tan çıkarınca ham olarak öğrenme (Dovecot IMAPSieve).
- Spam skoru eşiğe göre: Junk klasörüne taşı / reddet (domain başına ayarlanabilir).

### 8.6 Otomatik istemci ayarı
- Thunderbird autoconfig (`/mail/config-v1.1.xml`), Outlook autodiscover, Apple `.mobileconfig` indirme.

## 9. Kurulum ve güncelleme

- `install.sh`: Docker kontrol/kurulum, hostname ve admin e-posta/şifresi sorar, port 25 testi,
  `docker compose up -d`, panel adresini yazar.
- Panel ilk açılışta kısa bir ilk kurulum sihirbazı (ana hostname, ilk domain → Cloudflare sihirbazı).
- `mailbaa update`: imajları çeker, DB migration çalıştırır, yeniden başlatır.
- `mailbaa backup` / `restore`: SQLite + Maildir + DKIM anahtarları tek arşiv; panelden zamanlanmış
  yedek (yerel dizin; S3 uyumlu hedef isteğe bağlı).

## 10. Teknoloji kararları

- Panel: Go, tek binary, arayüz içine gömülü. **Benim kararım:** sunucu tarafı şablonlar + htmx
  (Node build adımı yok, hafif). Panel dili Türkçe + İngilizce (i18n altyapısıyla). **Benim kararım.**
- Veritabanı: SQLite (WAL). Migration'lar binary içine gömülü.
- Cloudflare: resmi Cloudflare API (v4), token ile.
- İmajlar: Debian slim tabanlı, Postfix/Dovecot/Rspamd dağıtım paketleri ya da resmi depoları.
  **Benim kararım:** imajlar CI (GitHub Actions) ile amd64+arm64 olarak önceden derlenip bir
  registry'ye (GHCR) sürüm etiketiyle yayınlanır; VPS derleme yapmaz. `mailbaa update` belirli bir
  sürüm etiketine geçer. Geliştirme için yerelde `docker compose build` de çalışır.

## 11. Uygulayıcıya bırakılanlar

- Servis reload mekanizması (Docker API / sinyal / küçük ajan).
- Kod organizasyonu, paket yapısı, test stratejisinin detayları.
- Statik Postfix/Dovecot/Rspamd ayarlarının ayrıntıları (güvenli varsayılanlar: TLS zorunlu
  submission, eski protokoller kapalı, open relay yok).
- Log toplama yöntemi (Docker log'larını okumak vs. ortak syslog).
- UI görsel tasarımı.

## 12. Başarı ölçütü

- Temiz bir 1 GB RAM'li VPS'te `install.sh` sonrası panelden domain eklenip Cloudflare sihirbazıyla
  DNS kurulabiliyor, kutu açılıp Thunderbird ile mail alınıp gönderilebiliyor.
- Gönderilen mail Gmail'de SPF/DKIM/DMARC "PASS" görünüyor.
- Boşta mailbaa konteynerlerinin toplam RAM'i < 700 MB; işletim sistemi + Docker dahil tüm makine
  1 GB'lık VPS'e sığar (swap'a sürekli düşmeden). **Benim kararım:** ölçüm `docker stats` toplamı ile.
- mail-tester.com skoru 10/10 (PTR doğru ayarlıyken).
