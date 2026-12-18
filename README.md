# mailbaa

Kendi sunucunuzda çalışan, hafif bir e-posta sunucusu: yönetim paneli +
Postfix + Dovecot + Rspamd, hepsi Docker Compose ile.

*English: a lightweight self-hosted mail server (Go panel + Postfix/Dovecot/Rspamd) run with Docker Compose.*

## Gerekenler

- Bir Linux VPS (sanal sunucu); `install.sh` Debian ve Ubuntu içindir
- Docker ve Docker Compose v2 (yoksa `install.sh` onayınızla kurar)
- 25 numaralı portun açık olması (bazı sağlayıcılar varsayılan olarak kapatır; destekten açtırın)
- Sunucu adı için bir DNS A kaydı, örneğin `mail.example.com` → sunucunun IP adresi
- En az 1 GB RAM. İmajlar sunucuda derlenir; 1 GB RAM'li bir VPS'te ilk derleme
  için **swap** gerekir (ör. 2 GB). `install.sh` RAM 1,5 GB'tan azsa ve swap
  yoksa uyarır ve swap açma komutlarını gösterir. İmajlar bellek yetsin diye
  tek tek derlenir (`install.sh` ve `scripts/mailbaa update`).

## Hızlı başlangıç

Debian ya da Ubuntu bir sunucuda, depoyu klonladıktan sonra proje klasöründe:

```sh
sudo sh install.sh
```

Kurulum betiği:

- Docker yoksa Docker'ın resmi kurulum komutunu (`curl -fsSL https://get.docker.com | sh`)
  gösterir ve **onayınızı alarak** çalıştırır;
- sunucu adını, Let's Encrypt e-postasını ve genel IP adresini sorar (IP,
  sunucunun varsayılan rotasından tahmin edilir) ve `.env` dosyasını yazar
  (izinler `0600`). Betik tekrar çalıştırılırsa mevcut `.env` korunur;
- 25, 80 ve 443 numaralı portların boş olduğunu ve dışarıya port 25 ile
  bağlanılabildiğini kontrol eder (giden 25 kapalıysa yalnızca uyarır); 80 ya
  da 443 başka bir web sunucusundaysa [proxy modunu](#proxy-modu-nginx-arkasında)
  önerir;
- imajları tek tek derleyip (`docker compose build <hizmet>`) yığını
  `docker compose up -d` ile başlatır, panelin hazır olmasını
  bekler, ilk süper yöneticiyi oluşturur (şifre ekranda görünmez) ve panelin
  adresini yazar.

Ardından:

1. Tarayıcıda `https://mail.example.com` adresini açın ve `admin` kullanıcısıyla giriş yapın.
2. **Ayarlar** sayfasında sunucunun genel IP adresini kontrol edin ve sunucu adının
   A/AAAA kayıtlarını ekleyin (aşağıda: [Sunucu adının DNS kayıtları](#sunucu-adının-dns-kayıtları-aaaaa)).
3. Panelden bir domain ekleyin ve domain sayfasındaki **DNS sihirbazı** ile kayıtlarını
   oluşturun (Cloudflare ile otomatik ya da elle).
4. VPS sağlayıcınızın panelinden sunucu IP'si için PTR (ters DNS) kaydını `mail.example.com` olarak ayarlayın.
   PTR olmadan gönderdiğiniz mailler çoğu zaman spam'e düşer.
5. Domain sayfasındaki **Kontrol et** ile DNS'in doğru olduğunu doğrulayın.

Sertifika Let's Encrypt'ten otomatik alınır; alınana kadar geçici, kendinden
imzalı bir sertifika kullanılır. Bunun için 80 ve 443 numaralı portlar
internetten erişilebilir olmalı. Sunucuda bu portları kullanan bir web sunucusu
zaten varsa: [Proxy modu](#proxy-modu-nginx-arkasında).

### Elle kurulum

`install.sh` kullanmadan: proje klasöründe bir `.env` dosyası oluşturun
(Docker Compose bunu kendiliğinden okur; değişkenlerin hepsi
[Ortam değişkenleri](#ortam-değişkenleri) tablosunda):

```sh
MAILBAA_HOSTNAME=mail.example.com
MAILBAA_PUBLIC_IP=203.0.113.10
MAILBAA_ACME_EMAIL=siz@example.com
```

Sonra yığını başlatın ve ilk süper yöneticiyi oluşturun (`PASSWORD` yerine
kendi şifrenizi yazın):

```sh
docker compose up -d --build
printf '%s\n' 'PASSWORD' | docker compose exec -T panel mailbaa admin create -username admin -password-stdin -role super
```

Henüz hiç yönetici yoksa panel, açılışta bu komutu loglarına da yazar
(`docker compose logs panel`).

## Sunucu komutu: `scripts/mailbaa`

Kurulumdan sonraki işler için proje klasöründeki `scripts/mailbaa` betiği
(Docker'a erişebilen bir kullanıcıyla, genelde `sudo` ile):

| Komut | Ne yapar |
|---|---|
| `scripts/mailbaa install` | `install.sh`'i çalıştırır. |
| `scripts/mailbaa update` | Önce tam yedek alır (`./backups`'ta en yeni 3 yedek kalır, eskileri silinir), sonra `git pull --ff-only`, imajları tek tek derler ve `docker compose up -d`; veritabanı geçişleri panel açılırken uygulanır. Çalışma ağacında kaydedilmemiş değişiklik varsa durur. Sonunda sürümü (`git describe`) yazar. |
| `scripts/mailbaa backup [--with-queue] [--keep N]` | Tam yedek (aşağıda). `--keep N`: yedek başarılı olunca `./backups`'ta en yeni N arşiv kalır. |
| `scripts/mailbaa restore <dosya>` | Yedeği geri yükler (aşağıda). |
| `scripts/mailbaa status` | Sürüm, konteynerler, panelin durumu, son yedek, boş disk. |
| `scripts/mailbaa admin create <kullanıcı> [--role super\|domain] [--domains 1,2]` | Yönetici oluşturur; şifreyi iki kez sorar. |
| `scripts/mailbaa admin reset-2fa <kullanıcı>` | Yöneticinin 2FA'sını kaldırır (aşağıda: [2FA kurtarma](#2fa-kurtarma)). |
| `scripts/mailbaa logs [hizmet...] [-f]` | Konteyner kayıtları (son 200 satır). |

`-p PROJE` ve `-f COMPOSE_DOSYASI` seçenekleri (komuttan önce) `docker compose`'a
aktarılır; göreli `-f` yolları proje klasörüne görelidir.

### Plan 2'den yükseltme

`scripts/mailbaa` ve tam yedek Plan 3 ile geldi. Daha eski (Plan 2) bir
kurulumda çalışan panelde `backup-db`/`health` komutları, `mb-backup` ve
`mb-agent` volume'ları yoktur; `scripts/mailbaa update`/`backup` bunu görür ve
yedek almaya çalışmadan ilk yükseltme yolunu yazar. İlk yükseltme bir kez
elle yapılır:

```sh
git pull --ff-only
docker compose up -d --build
scripts/mailbaa backup
```

Sonraki güncellemeler için `scripts/mailbaa update` yeterlidir. `restore`,
yardımcı olarak kullandığı panel imajında `integrity-check` komutu yoksa
(eski imaj) imajı bu klasörden yeniden derler; bu durum "veritabanı bozuk"
diye raporlanmaz.

## Sunucu adının DNS kayıtları (A/AAAA)

Sunucu adı (`MAILBAA_HOSTNAME`) sunucunun genel IP adresine yönlenmelidir.

- Genel IP'yi `MAILBAA_PUBLIC_IP` ile verin (IPv4 ve varsa IPv6, virgül ya da
  boşlukla ayrılmış) **ya da** panelde **Ayarlar** sayfasında girip kaydedin.
  Ayarlar'da kaydedilen değer, ortam değişkeninin önüne geçer.
- Aynı sayfadaki **Sunucu adının DNS kayıtları (A/AAAA)** bölümü bu kayıtları
  Cloudflare'e ekleyebilir (önizle → uygula) ya da elle girmeniz için gösterir.

## Cloudflare API token'ı

Domainleriniz Cloudflare'deyse panel DNS kayıtlarını sizin yerinize ekleyebilir.

1. Cloudflare panelinde **My Profile → API Tokens → Create Token** adımlarını izleyin.
2. **Edit zone DNS** şablonunu seçin.
3. **Zone Resources** kısmında yalnızca gereken zone'ları (domainleri) seçin.
4. Oluşan token'ı kopyalayın ve panelde üst menüdeki **Cloudflare** sayfasından
   ekleyin (**Doğrula ve kaydet**).

Token şifrelenerek saklanır ve bir daha gösterilmez; yalnızca son 4 karakteri
görünür. Her yönetici yalnızca kendi eklediği token'ları kullanabilir.

## Domainin DNS sihirbazı

Domain sayfasındaki **DNS sihirbazı** şu kayıtları hazırlar: MX, SPF, DKIM,
DMARC, `autoconfig`/`autodiscover` CNAME'leri ve SRV kayıtları (domain takma
adları için de aynısı).

1. **1. Yol: Cloudflare ile otomatik**: bir token seçip **Önizle**'ye basın.
   Önizleme her kayıt için ne olacağını gösterir: *Eklenecek*, *Güncellenecek*,
   *Zaten doğru* ya da *Çakışma*.
2. *Güncellenecek* satırların yanında bir onay kutusu vardır; mevcut kaydınızın
   değişmesini istemiyorsanız kutuyu kaldırın.
3. Çakışmalarda (örneğin başka bir MX ya da farklı bir SPF kaydı) ne yapılacağını
   siz seçersiniz. Varsayılan **Dokunma**'dır.
4. **Uygula**'ya basın. Hiçbir kayıt silinmez; siz seçmedikçe yabancı bir kayda dokunulmaz.
   Uygulamadan sonra DNS kontrolü kendiliğinden çalışır.

**2. Yol: Elle**: Cloudflare kullanmıyorsanız aynı sayfa kayıtları zone dosyası
biçiminde gösterir; bunları DNS sağlayıcınızda oluşturun. Domain sayfasındaki
DNS tablosu da aynı kayıtları listeler.

## DNS kontrolü

Domain sayfasındaki **Kontrol et** düğmesi, kayıtları internetten sorgulayarak
bu sunucuya göre doğru olup olmadığını kontrol eder. Sonuç domain listesinde
de rozet olarak görünür. Genel IP girilmemişse önce Ayarlar'da kaydedin.

## E-posta istemcilerinin otomatik ayarı

- **Thunderbird** `autoconfig.<domain>` adresinden, **Outlook** `autodiscover.<domain>`
  ve `_autodiscover._tcp.<domain>` SRV kaydı üzerinden kendini ayarlar.
- **iPhone, iPad ve Mac** için domain sayfasında her posta kutusunun satırında
  **Apple profili** bağlantısı vardır. Profil şifre içermez; kurulumda sorulur.

Bunun çalışması için:

- `autoconfig.<domain>` ve `autodiscover.<domain>` CNAME kayıtları sunucu adına
  yönlenmeli (DNS sihirbazı ekler);
- Let's Encrypt açık olmalı (`MAILBAA_ACME=true`, varsayılan) ve 80/443 portları
  internetten erişilebilir olmalı. Panel bu adlar için sertifikayı, adlar
  sunucuya yönlendiğinde kendisi alır: açılıştan bir dakika sonra, sonra 12
  saatte bir ve bir domain eklendiğinde ya da sihirbaz bir kayıt yazdığında hemen.

## DKIM anahtarını yenileme

Domain sayfasının DKIM bölümünde:

1. **DKIM anahtarını yenile**: yeni bir anahtar hazırlanır, ama henüz imzalamada kullanılmaz.
2. Yeni TXT kaydını yayınlayın: **DNS sihirbazı** ekleyebilir ya da elle girin.
   Mevcut DKIM kaydını silmeyin.
3. Kayıt DNS'te görününce **Aktifleştir**'e basın. Panel kaydı DNS'te göremezse
   aktifleştirmez; DNS önbellekleri bunu 30 dakikaya kadar geciktirebilir.
4. En az 7 gün sonra eski anahtarın kaydı **Eski DKIM kayıtları** altında
   listelenir; **Eski kaydı Cloudflare'den sil** ile ya da elle silebilirsiniz.

Bir domainin DKIM anahtarı yoksa (örneğin oluşturulurken bir hata olduysa)
aynı bölümde **DKIM anahtarı oluştur** düğmesi görünür.

## İki adımlı doğrulama (2FA)

Her yönetici üst menüdeki **Hesabım → 2FA ayarları** sayfasından TOTP tabanlı
iki adımlı doğrulamayı açabilir. Doğrulama uygulamasıyla (Aegis, Google
Authenticator, 1Password vb.) QR kodu okutun ve uygulamanın gösterdiği kodla
onaylayın. Ardından gösterilen 10 kurtarma kodunu saklayın: bunlar yalnızca
bir kez gösterilir ve her biri bir kez kullanılabilir.

- Girişte şifreden sonra 6 haneli kod (ya da bir kurtarma kodu) istenir. Bu
  adım 5 dakika ve 5 deneme ile sınırlıdır.
- 2FA'yı kapatmak ya da yeni kurtarma kodları üretmek için şifre **ve** güncel
  kod gerekir. Bu sayfalarda 5 hatalı koddan sonra işlem 15 dakika kilitlenir.
- Süper yönetici **Ayarlar → Güvenlik** bölümünden 2FA'yı tüm yöneticiler için
  zorunlu yapabilir. 2FA kurmamış bir yönetici giriş yaptıktan sonra yalnızca
  kurulum sayfasını görür. Telefonunu ve kurtarma kodlarını kaybeden başka bir
  yöneticinin 2FA'sını **Yöneticiler** sayfasından sıfırlayabilir.

### 2FA kurtarma

Tek süper yönetici telefonunu ve kurtarma kodlarını birlikte kaybederse panele
giremez; 2FA'yı sunucudan kaldırın:

```sh
scripts/mailbaa admin reset-2fa admin
# ya da: docker compose exec panel mailbaa admin reset-2fa -username admin
```

Komut yöneticinin TOTP sırrını, kurtarma kodlarını ve yarım kalmış 2FA
girişlerini siler ve bir uyarı yazar: hesap bundan sonra yalnızca şifreyle
girer. Giriş yapıp 2FA'yı **hemen** yeniden açın. Sunucuya erişebilen herkes bu
komutu çalıştırabileceği için 2FA, sunucu erişimine karşı değil panel şifresinin
çalınmasına karşı bir korumadır.

## API

**Hesabım → API anahtarları** bölümünden bir anahtar oluşturun
(`mb_` ile başlar). Anahtar yalnızca oluşturulduğunda gösterilir; veritabanında
yalnızca SHA-256 özeti saklanır.

Anahtar, sahibi olan yöneticinin yetkileriyle çalışır. Domain yöneticisinin
anahtarı yalnızca kendi domainlerini görür; başka bir domain `404` döner.
İstekler yalnızca `Authorization: Bearer <anahtar>` başlığıyla doğrulanır.
Panel oturum çerezi API'de geçmez.

```sh
KEY=mb_0123456789abcdef0123456789abcdef
curl -H "Authorization: Bearer $KEY" https://mail.example.com/api/v1/domains
curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"local_part":"ali","password":"Uzun-Bir-Sifre1","display_name":"Ali","quota_mib":1024}' \
  https://mail.example.com/api/v1/domains/1/mailboxes
```

| Uç nokta | Açıklama |
|---|---|
| `GET /api/v1/domains` | Erişilebilen domainler |
| `GET /api/v1/domains/{id}/mailboxes` | Domainin posta kutuları |
| `POST /api/v1/domains/{id}/mailboxes` | `{local_part, password, display_name, quota_mib}` → `201` |
| `DELETE /api/v1/mailboxes/{id}` | Posta kutusunu ve Maildir'ını siler → `204` |
| `POST /api/v1/domains/{id}/aliases` | `{source_local, goto: [...]}` (boş `source_local`: catch-all) → `201` |
| `DELETE /api/v1/aliases/{id}` | Takma adı siler → `204` |

Hatalar `{"error":"<kod>"}` biçiminde döner:

| Durum | Kod |
|---|---|
| `400` | `bad_request` |
| `401` | `unauthorized` |
| `403` | `2fa_required` (2FA zorunluyken anahtar sahibinde 2FA yoksa) |
| `404` | `not_found` |
| `409` | `exists` |
| `422` | Doğrulama hatası; örneğin `password_too_short`, `invalid_address` |
| `429` | `rate_limited` (aynı IP'den 15 dakikada 10 geçersiz anahtar) |

## Kaba kuvvet koruması

Panel, Dovecot'un kimlik doğrulama politika sunucusudur (iç port 8081, dışarı
açılmaz). IMAP, ManageSieve ve SMTP kimlik doğrulaması (Postfix, Dovecot
üzerinden doğrular) bu denetimden geçer.

- Bir adresten 10 dakikada 10 hatalı posta girişi o adresi 30 dakika engeller.
  Engel tekrarlandıkça süre ikiye katlanır (en çok 24 saat). Aynı hesap için
  aynı yanlış şifre (ör. eski şifreyi deneyip duran bir telefon) bir kez
  sayılır. Dovecot'un iç hataları ya da süresi dolmuş/kapalı hesaplar
  sayılmaz.
- Posta girişinden engellenen adres panele de giriş yapamaz. Panel girişinde
  15 dakikada 10 hatalı deneme 15 dakikalık engel getirir (tekrarda iki kat).
- Docker ağ geçidi, iç hizmet adresleri ve **Güvenlik** sayfasındaki izin
  listesi hiç engellenmez, yalnızca 2 saniye yavaşlatılır.
- Panel kapalıysa posta girişleri durmaz (koruma o sırada çalışmaz).

**Ağ geçidi uyarısı.** Docker'ın userland proxy'si üzerinden gelen
bağlantılar (IPv6 istemcilerin yayınlanmış portlara gelmesi, hairpin NAT,
rootless Docker) Dovecot'a ağ geçidinin adresinden (`172.31.250.1`) görünür.
Bu adres engellenemez; bunun yerine ağ geçidi üzerinden 10 dakikada 10 farklı
yanlış şifre alan **hesap**, ağ geçidi üzerinden engellenir. Bu durum
**Güvenlik** sayfasında uyarı olarak görünür. Gerçek istemci adreslerini
görmek için compose ağında IPv6'yı açın ya da Docker ayarında
(`/etc/docker/daemon.json`) `"userland-proxy": false` kullanıp Docker'ı yeniden
başlatın.

Panel girişleri için de aynısı geçerlidir: ağ geçidinden gelen `/login`
denemeleri **yönetici hesabına** göre (15 dakikada 10 farklı yanlış şifre →
15 dakika, tekrarda iki kat), `/me` denemeleri **posta hesabına** göre sayılır.
`/me` denemeleri posta girişleriyle aynı sayaca girer: ağ geçidi üzerinden
posta tarafında engellenen bir hesap `/me`'ye de giremez, `/me`'de yanlış
şifre deneyen de posta girişini kilitler. Deneme, şifre kontrol edilmeden önce
ayrılır; aynı anda gönderilen istekler eşiği aşamaz. Bu hesap engelleri
yalnızca ağ geçidinden gelen girişleri etkiler: aynı hesap gerçek bir adresten
girebilir. API anahtarları rastgele ve uzun olduğundan ağ geçidinde yalnızca
yavaşlatılır.

**Engeli kaldırma.** Süper yönetici **Güvenlik** sayfasından engelleri görür
ve kaldırır. Kendi adresiniz engellendiyse ve panele giremiyorsanız sunucuda:

```sh
docker compose exec panel mailbaa guard list
docker compose exec panel mailbaa guard unblock 203.0.113.7   # adres (IPv6: /64)
docker compose exec panel mailbaa guard unblock ali@example.com  # ağ geçidi hesap engeli (posta, /me ya da yönetici adı)
docker compose exec panel mailbaa guard unblock all
```

## Saatlik gönderim limiti

Domain ayarlarındaki **saatlik gönderim limiti** (0 = sınırsız), o domainin her
posta hesabının son bir saatte gönderebileceği alıcı sayısıdır. Postfix, 587 ve
465 portlarından gelen her postanın sonunda panelin politika sunucusuna sorar
(iç port 10031, dışarı açılmaz; yalnızca Postfix'in sabit adresine cevap verir).
Limit aşılınca posta `451 4.7.1 Saatlik gönderim limiti aşıldı` ile geri
çevrilir; istemci daha sonra yeniden dener. Sayaçlar paneli yeniden başlatınca
kaybolmaz. Panel kapalıyken Postfix postayı limitsiz geçirir (posta durmaz).

## Spam

Gelen her posta Rspamd ile puanlanır:

- **6 ve üstü** puan alan posta her domainde alıcının **Junk** klasörüne
  konur (Rspamd postaya `X-Spam: Yes` başlığı ekler, Dovecot bunu Junk'a
  taşır).
- **15 ve üstü** puan alan postada ne olacağını domain ayarlarındaki
  **spam eylemi** belirler (domain yöneticileri de değiştirebilir):
  - **Reddet** (varsayılan): posta SMTP aşamasında `554` ile geri çevrilir.
  - **Junk klasörüne taşı**: posta reddedilmez, o da Junk'a konur. Bir
    postanın alıcılarından biri bile böyle bir domaindeyse posta hiç
    reddedilmez ve bütün alıcılara Junk klasörüne gider.
- GTUBE test kalıbı her domainde reddedilir (Rspamd bunu domain ayarına
  bakmadan önce yakalar).

Spam eylemi değişikliği yaklaşık bir dakikada etkinleşir: Rspamd ayarları
panelden 30 saniyede bir çeker ve son kopyayı kendi diskinde saklar (yeniden
başlatmada ve panel kapalıyken o kopya kullanılır). Yalnızca ilk kurulumda,
Rspamd ayarları panelden ilk kez alana kadar geçen birkaç saniyede bütün
domainler 15 üstünü reddeder.

Kullanıcılar filtreyi kendileri eğitebilir: bir postayı Junk klasörüne
taşımak onu **spam**, Junk'tan başka bir klasöre (Çöp kutusu hariç) taşımak
**spam değil** olarak öğretir. Rspamd'nin denetim portu (11334) dışarı açılmaz
ve yalnızca Dovecot'un sabit adresinden gelen öğretme isteklerini kabul eder.

**Yönlendirmeler.** Bir posta kutusu en fazla 5 adrese yönlendirilebilir
(yönetici sayfasında da `/me`'de de; kutunun kendisinde kopya tutmak
sayılmaz). Daha fazlası gerekirse yönetici bir takma ad (alias) oluşturur.
Yönlendirme, domainin spam kurallarının kutuya bıraktığı her postayı
gönderir: Junk'a konacak (6 ve üstü puanlı) postalar da yönlendirilir; spam
eylemi **Junk klasörüne taşı** olan bir domainde 15 üstü puanlı postalar da.
Bu, sunucunuzun dışarıdaki itibarını etkileyebilir. Yönlendirmeler spam'e
karşı ayrıca süzülmez.

## Relay (dış SMTP sunucusu)

**Ayarlar → Relay ayarları** (yalnız süper yönetici) ile giden postaları
Amazon SES, Mailgun gibi bir SMTP sunucusu üzerinden gönderebilirsiniz: sunucu
adı, port (25, 465 ya da 587), kullanıcı adı ve şifre. Bağlantı her zaman
şifrelidir (465 doğrudan TLS, 25/587 STARTTLS). Şifre panel veritabanında
şifreli saklanır ve sayfada bir daha gösterilmez; düzenlerken boş bırakırsanız
eskisi korunur. Kaydedince Postfix hemen yeniden yapılandırılır. **SPF include**
alanına sağlayıcının SPF alan adını (ör. `amazonses.com`) yazarsanız, relay
açıkken DNS sihirbazı SPF kaydına `include:` olarak ekler ve DNS kontrolü bunu
arar.

## Ortam değişkenleri

`.env` dosyasına ya da komut satırına yazılır.

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `MAILBAA_HOSTNAME` | (zorunlu) | Sunucu adı, ör. `mail.example.com`. MX kayıtları ve sertifika bu adı kullanır. |
| `MAILBAA_ACME` | `true` | Let's Encrypt sertifikası alınsın mı. Yerel deneme için `false` (yalnızca kendinden imzalı sertifika). |
| `MAILBAA_ACME_EMAIL` | boş | Let's Encrypt hesabı için iletişim e-postası (isteğe bağlı). |
| `MAILBAA_PUBLIC_IP` | boş | Sunucunun genel IP adres(ler)i, virgül ya da boşlukla ayrılmış. Ayarlar sayfasında kaydedilene kadar kullanılır. |
| `MAILBAA_DNS_SERVER` | boş | DNS kontrolünde, DKIM aktifleştirmede ve otomatik ayar sertifikalarında kullanılacak DNS sunucusu, ör. `1.1.1.1` ya da `1.1.1.1:53`. Boşsa sistemin DNS'i kullanılır. |
| `MAILBAA_SUBNET` | `172.31.250.0/24` | İç compose ağının alt ağı (/24). Sabit adresler: Dovecot `.10`, panel `.20`, Postfix `.30`, Rspamd `.40`. Değiştirirseniz `MAILBAA_IP_PREFIX`'i de aynı ağa göre ayarlayın. |
| `MAILBAA_IP_PREFIX` | `172.31.250` | `MAILBAA_SUBNET`'in ilk üç sekizlisi (sabit adresler bundan türetilir). |
| `MAILBAA_PROXY` | `false` | Proxy modu (panel bir web sunucusunun arkasında). Tek başına yetmez: `COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml` de gerekir; ikisini `install.sh` yazar. |
| `MAILBAA_TRUSTED_PROXY` | compose ağ geçidi (`<MAILBAA_IP_PREFIX>.1/32`) | Proxy modunda `X-Forwarded-For` başlığına güvenilen adresler (CIDR, virgülle ayrılmış). |

Panel, Postfix ve Dovecot konteynerlerindeki iç ajana (`mailbaa-agent`, port
8700, dışarı açılmaz) ilk açılışta üretilen `/data/agent/token` ile erişir. Bu
dosya yalnızca panel kullanıcısına ve root'a açıktır (`0600`); Postfix/Dovecot
süreçleri onu okuyamaz.

## Proxy modu (nginx arkasında)

Sunucuda 80/443'ü kullanan bir web sunucusu (nginx, Caddy, Apache) varsa panel
onun arkasında çalışabilir. `install.sh` bu portları dolu bulunca proxy modunu
önerir ve `.env`'e şunları yazar:

```sh
MAILBAA_PROXY=true
COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml
```

Bu modda:

- Panel 80/443'ü kullanmaz; konteynerin içinde düz HTTP `:8080`'de dinler ve
  bu port sunucuda yalnızca `127.0.0.1:8080`'e açılır (`docker-compose.proxy.yml`,
  `ports: !override` için Docker Compose 2.24.4+). Postfix ve Dovecot portları
  (25, 465, 587, 143, 993) değişmez.
- `X-Forwarded-For` yalnızca güvenilen proxy'den gelirse dikkate alınır
  (`MAILBAA_TRUSTED_PROXY`, varsayılan compose ağ geçidi `<MAILBAA_IP_PREFIX>.1/32`:
  sunucudaki nginx yayınlanan porta bu adresten ulaşır). İstemci, zincirde en
  sağdaki güvenilmeyen adrestir; bozuk bir başlık yok sayılır. Kaba kuvvet
  koruması ve kayıtlar bu adresi görür. Başka bir adresten gelen başlık yok
  sayılır.
- Oturum çerezleri yine `Secure`'dır: panele yalnızca `https://` ile dışarıdaki
  site üzerinden girin.
- Let's Encrypt HTTP doğrulaması (port 80) yapılmaz.
- Web sunucusu bir isteği düz HTTP ile aldıysa (`X-Forwarded-Proto: http`)
  panel yalnızca Thunderbird'ün otomatik ayar yollarını yanıtlar; giriş, panel
  ve API `https://<sunucu adı>`'na yönlendirilir (308).
- Bozuk bir `X-Forwarded-For` (istemci yerinde IP olmayan bir değer) güvenilen
  proxy'nin adresine düşmez: bu istekler ortak `100::` adresinden (`100::/64`,
  günlükte `invalid-xff`) sayılır ve eşik aşılınca birlikte engellenir.
  Başlıksız gelen istekler proxy'nin adresinden sayılır; panel bunu bir kez
  uyarı olarak günlüğe yazar.
- Güvenilen adres compose ağ geçidi olduğu için sunucunun kendisinde çalışan
  her süreç (`127.0.0.1:8080`'e bağlanan) güvenilir sayılır ve
  `X-Forwarded-For` gönderebilir. Sunucuda güvenmediğiniz kullanıcılar varsa
  bunu göz önünde bulundurun.
- `127.0.0.1`'e yayınlanan portların yalnızca sunucudan erişilebilir olması
  için Docker 28 veya yenisi önerilir (eski sürümlerde aynı ağdaki makineler
  bu porta doğrudan yönlendirmeyle ulaşabiliyordu).

`install.sh` sonunda örnek bir nginx ayarı yazdırır. Özü:

```nginx
server {
    listen 443 ssl;
    server_name mail.example.com;
    ssl_certificate     /etc/letsencrypt/live/mail.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mail.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
# Thunderbird düz HTTP'yi de dener: 80'de yalnızca otomatik ayar yollarını iletin.
server {
    listen 80;
    server_name autoconfig.ornek.com autodiscover.ornek.com;
    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location ^~ /.well-known/autoconfig/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        return 301 https://$host$request_uri;
    }
}
```

`autoconfig.`/`autodiscover.` adlarının HTTPS'i (sertifikası dahil) proxy
modunda web sunucunuzun işidir: panel bu adlar için sertifika almaz; 443
bloğunu bu adları içeren bir sertifikayla çoğaltın.

`X-Forwarded-For`'u `$proxy_add_x_forwarded_for` ile ekleyin (üzerine yazan
`$remote_addr` da olur); nginx ile panel arasında başka bir proxy varsa onu
`MAILBAA_TRUSTED_PROXY`'ye ekleyin.

**Cloudflare proxy'si (turuncu bulut).** Sunucu adı (`MAILBAA_HOSTNAME`)
her zaman **yalnızca DNS** (gri bulut) kalmalıdır: MX kayıtları bu ada
yönlenir, IMAP/SMTP istemcileri bu adla bağlanır ve Cloudflare'in proxy'si
posta portlarını (25, 465, 587, 143, 993) taşımaz. Paneli yine de
Cloudflare'in arkasına almak isterseniz ayrı bir ad kullanın (ör.
`panel.example.com`); bu kurulum **desteklenmez** ve yalnızca dıştaki nginx o
adı da (kendi sertifikasıyla) sunuyorsa çalışır. Cloudflare'de SSL/TLS modu
**Full (strict)** olmalı, **Flexible değil**: Flexible'da Cloudflare nginx'e
düz HTTP ile bağlanır, panel bu istekleri `https://`'e yönlendirir ve sonsuz
yönlendirme döngüsü oluşur (trafik de Cloudflare ile sunucu arasında
şifresiz gider).

Böyle ayrı bir panel adı Cloudflare'in arkasındaysa nginx'in gördüğü adres
Cloudflare'inkidir. nginx'te gerçek istemciyi geri alın (Cloudflare'in güncel
IP aralıklarının tamamını yazın):

```nginx
# http { ... } içinde
set_real_ip_from 173.245.48.0/20;   # ... Cloudflare'in diğer IPv4/IPv6 aralıkları
set_real_ip_from 2400:cb00::/32;
real_ip_header CF-Connecting-IP;
```

Böylece `$proxy_add_x_forwarded_for` gerçek istemciyi ekler.

### Postfix/Dovecot sertifikası (proxy modu)

Posta sunucuları `/data/certs/fullchain.pem` ve `privkey.pem`'i kullanmaya devam
eder. Proxy modunda bu sertifika iki yoldan biriyle gelir:

1. **Cloudflare DNS-01 (önerilen).** Ayarlar > *Sertifika (proxy modu)*
   bölümünde kendi Cloudflare token'larınızdan birini seçin (token'ın
   `Zone:DNS:Edit` izni olmalı). Panel Let's Encrypt'ten sunucu adı için
   DNS-01 ile sertifika alır ve yeniler. Bu sırada Cloudflare'de **yalnızca**
   `_acme-challenge.<ad>` TXT kayıtları eklenir ve doğrulamadan sonra silinir;
   başka kayda dokunulmaz. Token yalnızca sahibi aktif bir süper yönetici
   olduğu sürece kullanılır ve kayıtlara yazılmaz. Başka bir süper yöneticinin
   seçtiği token, siz "Hiçbiri" ile kaydetseniz de kalır; kaldırmak için
   "Diğer yöneticinin token'ını kaldır" kutusunu işaretleyin.
2. **Elle.** Token seçilmezse sertifika dosyaları elle konur; ör. sunucudaki
   certbot'un sertifikası:

   ```sh
   docker compose cp -L /etc/letsencrypt/live/mail.example.com/fullchain.pem panel:/data/certs/fullchain.pem
   docker compose cp -L /etc/letsencrypt/live/mail.example.com/privkey.pem panel:/data/certs/privkey.pem
   docker compose restart panel   # izinleri düzeltir; Postfix/Dovecot yeni sertifikayı yükler
   ```

   certbot sertifikayı yeniledikçe bu adımları tekrarlayın (ör. certbot'un
   `--deploy-hook`'unda).

İkisi de yoksa posta sunucularının başlayabilmesi için kendinden imzalı
sertifika kullanılır; panel bu durumda süper yöneticilere ana sayfada ve
Ayarlar'da büyük bir uyarı gösterir.

## İşletim

Panelin günlük işletim sayfaları (aksi yazmıyorsa yalnızca süper yönetici):

| Sayfa | Ne var |
|---|---|
| `/queue` | Postfix'in posta kuyruğu: gönderen, alıcılar, boyut, bekleme nedeni. **Kuyruğu işle** hepsini yeniden dener; satırdaki düğmeler bir postayı siler ya da yeniden kuyruğa alır. |
| `/logs` | Postfix ya da Dovecot günlüğünün son satırları (en fazla 2000), düz metin aramayla. |
| `/resources` | Domain başına posta kutusu sayısı, ayrılan ve kullanılan kota; panelin bellek kullanımı ve sürümü. |
| `/security` | Kaba kuvvet korumasının engelleri (adres ya da ağ geçidi üzerinden hesap) ve izin listesi; engeli kaldırma (yukarıda: [Kaba kuvvet koruması](#kaba-kuvvet-koruması)). |
| `/account` | Her yönetici için: şifre değiştirme, **iki adımlı doğrulama** (`/account/2fa`, kurtarma kodları) ve **API anahtarları** (oluşturma ve silme; anahtar yalnızca oluşturulurken bir kez gösterilir). |
| `/me` | Posta kutusu kullanıcıları için (yönetici değil): kendi adres ve şifreleriyle girip şifre, yönlendirme (en fazla 5 adres) ve otomatik yanıt ayarlar. |

Sunucuda, panel konteynerinin içinde:

```sh
docker compose exec panel mailbaa guard list                 # etkin engeller
docker compose exec panel mailbaa guard unblock <adres|hesap|all>
docker compose exec panel mailbaa health                     # panel hazır mı (çıkış kodu)
scripts/mailbaa admin reset-2fa <kullanıcı>                  # 2FA kurtarma
```

## Veri ve yedek

Veriler Docker volume'larında durur:

| Volume | İçindekiler |
|---|---|
| `mb-panel` | Panelin kendi veritabanı (yöneticiler, oturumlar, ayarlar, **DKIM özel anahtarları**, şifreli Cloudflare token'ları ve relay şifresi) ve `secret.key` (bunları şifreleyen anahtar). |
| `mb-db` | Posta veritabanı: domainler, posta kutuları, takma adlar. |
| `mb-vmail` | Maillerin kendisi. |
| `mb-dkim` | Rspamd'nin imzalarken okuduğu DKIM anahtar kopyaları (panel açılışta `mb-panel`'den yeniden yazar). |
| `mb-certs` | TLS sertifikaları. |
| `mb-agent` | İç ajan token'ı, kaba kuvvet korumasının token'ları, relay ayarı (`relay/relay.json`), Dovecot ana kullanıcı şifresi. |
| `mb-backup` | Panelin zamanlanmış yedekleri ve `scripts/mailbaa backup` için ara kopyalar (yalnızca panel bağlar). |
| `mb-postfix`, `mb-redis`, `mb-rspamd` | Posta kuyruğu ve geçici/öğrenme verileri. |

### Tam yedek (sunucuda)

```sh
scripts/mailbaa backup                # ./backups/mailbaa-<UTC zaman>.tar.gz (0600)
scripts/mailbaa backup --with-queue   # posta kuyruğu (mb-postfix) da dahil
scripts/mailbaa backup --keep 7       # sonra ./backups'ta en yeni 7 arşiv kalır
```

Elle alınan yedeklerde `--keep` verilmezse hiçbir arşiv silinmez;
`scripts/mailbaa update`'in aldığı yedekler en yeni 3 arşivi bırakır. Silme
yalnızca yedek başarıyla yazıldıktan sonra yapılır ve yalnızca
`./backups/mailbaa-*.tar.gz` dosyalarına dokunur. Yedekten önce betik
volume'ların boyutunu ölçer (`du`); `./backups`'ın bulunduğu diskte bunun
yaklaşık iki katı boş yer yoksa hiçbir şey yazmadan durur.

Her gece yedek için root'un crontab'ına (`sudo crontab -e`), proje klasörünü
kendi yolunuzla değiştirerek:

```sh
30 3 * * * cd /opt/mailbaa && scripts/mailbaa backup --keep 7 >>/var/log/mailbaa-backup.log 2>&1
```

Yığın çalışırken alınabilir. Veritabanları canlı dosyalardan değil, panelin
`VACUUM INTO` ile aldığı tutarlı anlık görüntülerden (`mailbaa backup-db`)
gelir. Arşivde bunlar ve `mb-panel` (`secret.key`), `mb-dkim`, `mb-certs`,
`mb-agent`, `mb-vmail` bulunur; bir `manifest` (sürüm, zaman, sunucu adı,
volume'lar) ve her parçanın SHA-256 özeti (`SHA256SUMS`) de vardır. Arşiv
`secret.key`'i ve tüm postaları içerir: sunucunun dışında güvenli bir yere
kopyalayın ve orada da gizli tutun.

Yedekte olmayanlar: `mb-redis` (Rspamd'nin Bayes öğrenme verisi ve
gri listesi) ve `mb-rspamd` (Rspamd'nin önbelleği, panelden çektiği spam
ayarlarının kopyası), posta kuyruğu da (`--with-queue` verilmezse). Yeni bir
sunucuya taşıyıp geri yükleyince spam filtresi öğrendiklerini unutur ve
kullanıcıların Junk'a taşıdıkça yeniden öğrenir; spam ayarları panelden
yeniden çekilir.

### Geri yükleme

```sh
scripts/mailbaa restore backups/mailbaa-20261218T030000Z.tar.gz
```

Betik önce arşivi ve özetleri doğrular, sonra onay için sunucu adını yazmanızı
ister. Ardından yığını durdurur, arşivdeki volume'ların içeriğini silip
yedektekiyle değiştirir (arşivde olmayan volume'lar olduğu gibi kalır),
veritabanı anlık görüntülerini yerine koyar ve **bütün** yığını yeniden başlatır
(Dovecot ana şifreyi yalnızca açılışta okur), sonra panelin açılmasını bekler.
Yeni bir sunucuya taşımak için: depoyu klonlayın, `.env`'i yazın (ya da
`install.sh` ile kurun), arşivi kopyalayıp `restore` çalıştırın.

`secret.key` ve panel veritabanı birbirine bağlıdır: panel açılışta
veritabanındaki bir doğrulama değerini (`key_check`) anahtarla çözer; farklı
yedeklerden gelmişlerse **başlamaz** ve kayıtlarında
`secret.key bu panel.db ile eşleşmiyor` hatası görünür. İkisini aynı yedekten
geri yükleyin.

### Zamanlanmış yedek (panelden)

**Ayarlar → Yedek ayarları** (süper yönetici): günlük yedek, saat (sunucu
saati, **UTC**) ve saklanacak yedek sayısı (varsayılan 7; fazlası en eskiden
başlayarak silinir). Panel her gün iki veritabanının anlık görüntüsünü,
`secret.key`'i, DKIM anahtarlarını ve `mb-agent` dosyalarını tek arşive yazar
(`mb-backup` volume'u, `/data/backups/scheduled`). Sayfada son çalışmanın
zamanı ve sonucu görünür; **Şimdi yedekle** ile beklemeden alınır. Panel o saatte
kapalıysa yedek bir sonraki açılışta alınır.

Bu yedekte **mailler (Maildir) yoktur**; mailler için sunucuda
`scripts/mailbaa backup` kullanın (ör. her gece cron ile). Zamanlanmış
yedekler aynı sunucunun diskinde durur; dışarı kopyalayın:

```sh
docker compose cp panel:/data/backups/scheduled ./zamanlanmis-yedekler
```

Bu arşivler de `scripts/mailbaa restore` ile geri yüklenir (yalnızca
veritabanları, anahtarlar, DKIM ve ajan dosyaları; mailler olduğu gibi kalır).

Veritabanı ikiye bölünmeden önceki bir geliştirme kurulumunuz varsa volume'ları
silip yeniden oluşturun (bütün veriler silinir):

```sh
docker compose down -v
```

## Konteyner imajları (CI)

`.github/workflows/images.yml`: `v*` etiketlerinde (ve elle çalıştırıldığında)
önce `go vet` ve `go test`, sonra panel, postfix, dovecot, rspamd ve unbound
imajlarını `linux/amd64` ve `linux/arm64` için derler. Etiketlerde
`ghcr.io/<sahip>/mailbaa-<servis>` adıyla sürüm etiketleriyle (`v1.2.3` → `v1.2.3`,
`1.2.3`, `1.2`, `latest`) GHCR'a gönderir; elle çalıştırmada yalnızca derler.

## Bilinen sınırlar

- Posta kutusu kullanıcıları `https://<sunucu>/me` adresinden kendi
  adresleri ve şifreleriyle girip şifrelerini, yönlendirmelerini ve otomatik
  yanıtlarını (tarih aralıklı, her gönderene günde en fazla bir yanıt)
  yönetir. Kendi Sieve filtrelerini yazamazlar: ManageSieve portu (4190)
  dışarı açılmaz; panel kullanıcının `mailbaa` betiğini Dovecot'un ana
  kullanıcısıyla (yalnızca panelin adresinden ve yalnızca ManageSieve için)
  yazar. Otomatik yanıtlar Postfix'in iç `10025` portundan çıkar (yalnızca
  Dovecot kullanabilir) ve DKIM ile imzalanır.
- Silinen bir posta kutusunun mailleri hemen yok olmaz: Dovecot'un iç ajanı
  Maildir'i `mb-vmail` içindeki `.trash` klasörüne taşır ve 7 gün sonra
  kalıcı olarak siler. Aynı adres yeniden açılırsa boş bir kutuyla başlar;
  eski mailler 7 gün boyunca sunucuda (`/var/vmail/.trash`, Dovecot
  konteyneri) elle geri alınabilir. Ajan o an ulaşılamazsa kutu yine silinir,
  mailler eski yerinde kalır ve panel bir uyarı gösterir; bu durumda aynı
  adresi yeniden açmadan önce o klasörü sunucuda kaldırın.
