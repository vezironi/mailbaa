# mailbaa

Kendi sunucunuzda çalışan, hafif bir e-posta sunucusu: yönetim paneli +
Postfix + Dovecot + Rspamd, hepsi Docker Compose ile.

*English: a lightweight self-hosted mail server (Go panel + Postfix/Dovecot/Rspamd) run with Docker Compose.*

## Gerekenler

- Bir Linux VPS (sanal sunucu)
- Docker ve Docker Compose
- 25 numaralı portun açık olması (bazı sağlayıcılar varsayılan olarak kapatır; destekten açtırın)
- Sunucu adı için bir DNS A kaydı, örneğin `mail.example.com` → sunucunun IP adresi

## Hızlı başlangıç

1. Sunucuyu başlatın:

   ```sh
   MAILBAA_HOSTNAME=mail.example.com docker compose up -d
   ```

2. İlk süper yöneticiyi oluşturun (`PASSWORD` yerine kendi şifrenizi yazın):

   ```sh
   printf '%s\n' 'PASSWORD' | docker compose exec -T panel mailbaa admin create -username admin -password-stdin -role super
   ```

   Henüz hiç yönetici yoksa panel, açılışta bu komutu loglarına da yazar
   (`docker compose logs panel`).

3. Tarayıcıda `https://mail.example.com` adresini açın ve `admin` kullanıcısıyla giriş yapın.
4. Panelden bir domain ekleyin.
5. Panelin o domain için gösterdiği DNS kayıtlarını (MX, SPF, DKIM, DMARC) domainin DNS ayarlarına girin.
6. VPS sağlayıcınızın panelinden sunucu IP'si için PTR (ters DNS) kaydını `mail.example.com` olarak ayarlayın.
   PTR olmadan gönderdiğiniz mailler çoğu zaman spam'e düşer.

Sertifika Let's Encrypt'ten otomatik alınır; alınana kadar geçici, kendinden
imzalı bir sertifika kullanılır.

## Bilinen sınırlar

- Sieve filtreleri (yönlendirme, otomatik yanıt) sonraki bir sürümde gelecek;
  ManageSieve portu (4190) şimdilik dışarı açılmıyor.
- Silinen bir posta kutusunun mailleri diskte kalır. Aynı adres yeniden
  açılırsa yeni sahibi eski mailleri görür; disk temizliği gelene kadar
  silinen adresleri başkasına vermeyin.
