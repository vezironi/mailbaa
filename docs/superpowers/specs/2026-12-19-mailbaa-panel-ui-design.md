# mailbaa — Panel arayüzü yenileme (kısa tasarım)

Tarih: 2026-12-19 · Durum: Onaylandı (kullanıcı: "tamam")

## Amaç ve neden
Panel şu an "boş bir WordPress teması" gibi: 48 satırlık tek CSS, üstte düz link satırı, ortalanmış çıplak tablolar. Kullanıcı gerçek bir yönetim paneli istiyor: modern, emek verilmiş CSS, **gradient yok**.

## Hedefler
- Stripe / Vercel / Cloudflare paneli tarzı: açık tema, beyaz zemin, ince gri çizgiler, bol boşluk, çok az gölge, tek koyu mavi vurgu rengi.
- Sol sabit menü (açık renk, ince SVG ikonlar, aktif sayfa belirgin; mobilde aç/kapa), üst çubuk (sayfa başlığı, kullanıcı, çıkış).
- Ana sayfa = Genel bakış: üstte özet sayılar (domain, posta kutusu, kuyruk [süper], DNS sorunu), altında domain tablosu (kutu sayısı, kullanım, sağlık rozeti nokta + yazı).
- Tutarlı bileşenler her sayfada: kart, tablo, form alanı, buton (birincil/ikincil/tehlikeli), rozet, uyarı bandı, boş durum.
- Giriş, 2FA ve /me sayfaları aynı dilde (giriş: ortada tek kart; /me: sade menü).

## Kapsam dışı / anti-hedefler
- Gradient, glow, gradient yazı, emoji etiket, aşırı gölge, mor tonlar.
- Özellik/akış değişikliği yok; formlar, alan adları, rotalar, yetki kuralları aynı kalır (testler geçmeye devam eder).
- Dış kaynak yok (CSP `default-src 'self'`): ikonlar satır içi SVG/sprite, font sistem fontu (ya da panele gömülü), inline script/style yok.

## Yaklaşım
Seçilen: mevcut Go şablonlarını koruyup ortak iskeleti (`layout.html`) ve CSS'i baştan yazmak; sayfalara yalnızca sınıf/sarmalayıcı eklemek. Alternatifler (SPA, CSS framework) elendi: build adımı ve bağımlılık getirir, CSP ile çakışır, "hafif" hedefine ters.

## Uygulayıcıya kalanlar
Renk/boşluk değerleri, ikon çizimleri, bileşen sınıf adları, mobil kırılım noktaları, özet sayılarının hesaplanma biçimi (mevcut store/agent çağrıları; agent yoksa "—").
