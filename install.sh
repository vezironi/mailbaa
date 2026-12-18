#!/bin/sh
# mailbaa installer for Debian/Ubuntu. Run from the repository directory:
#
#   sudo sh install.sh
#
# Steps: OS check; Docker (installed only after you confirm, with Docker's
# official convenience script); hostname, ACME e-mail and public IP; .env
# (mode 0600, kept when it already exists); free ports 25/80/443 (when 80
# or 443 is taken by a web server, proxy mode is offered: the panel then
# sits behind it on 127.0.0.1:8080 and an nginx example is printed);
# outbound port 25 test (warning only); memory/swap hint; images built one
# at a time, then docker compose up -d; panel
# health; the first super admin; the panel address and next steps.
# Root is needed for installing Docker and, usually, for using it.
set -eu

die() {
	printf 'hata: %s\n' "$*" >&2
	exit 1
}
info() { printf '%s\n' "$*"; }
warn() { printf 'UYARI: %s\n' "$*" >&2; }

cd "$(dirname -- "$0")"
[ -f docker-compose.yml ] || die "docker-compose.yml bulunamadı; install.sh'i mailbaa deposunun içinden çalıştırın"

# Terminal echo comes back however the script ends (Ctrl-C during a
# password prompt included).
STTY_OFF=0
restore_tty() {
	if [ "$STTY_OFF" = 1 ]; then
		stty echo 2>/dev/null || true
		STTY_OFF=0
	fi
}
trap restore_tty EXIT
trap 'restore_tty; exit 130' INT TERM

# read_line: one line into REPLY; end of input stops the installer (no
# endless prompt loops when stdin is closed).
read_line() {
	REPLY=""
	IFS= read -r REPLY || [ -n "$REPLY" ] || die "girdi bitti; kurulum durduruldu"
}

# ask PROMPT DEFAULT: reads a line into REPLY (DEFAULT when empty).
ask() {
	if [ -n "$2" ]; then
		printf '%s [%s]: ' "$1" "$2"
	else
		printf '%s: ' "$1"
	fi
	read_line
	[ -n "$REPLY" ] || REPLY=$2
}

# yes_no PROMPT: true for y/e (yes/evet); default no.
yes_no() {
	printf '%s [e/H]: ' "$1"
	read_line
	case "$REPLY" in
	e | E | evet | Evet | y | Y | yes | Yes) return 0 ;;
	*) return 1 ;;
	esac
}

# read_secret PROMPT: reads a line without echo into REPLY.
read_secret() {
	printf '%s' "$1"
	if [ -t 0 ]; then
		STTY_OFF=1
		stty -echo
		read_line
		restore_tty
		printf '\n'
	else
		read_line
	fi
}

# valid_hostname NAME: letters, digits, dots and dashes; at least one dot;
# labels neither empty nor starting/ending with a dash.
valid_hostname() {
	case "$1" in
	"" | *[!a-z0-9.-]* | .* | *. | *..* | -* | *- | *.-* | *-.*) return 1 ;;
	*.*) return 0 ;;
	*) return 1 ;;
	esac
}

# valid_email ADDR: one @, something on both sides, a dot in the domain, no
# spaces or quotes (Let's Encrypt checks it properly).
valid_email() {
	case "$1" in
	*[[:space:]]* | *\"* | *\'* | *@*@*) return 1 ;;
	?*@?*.?*) return 0 ;;
	*) return 1 ;;
	esac
}

# --- 1. Operating system -----------------------------------------------------
[ -r /etc/os-release ] || die "/etc/os-release yok; yalnızca Debian ve Ubuntu destekleniyor"
# shellcheck disable=SC1091
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
*" debian "* | *" ubuntu "*) info "İşletim sistemi: ${PRETTY_NAME:-$ID}" ;;
*) die "desteklenmeyen işletim sistemi (${PRETTY_NAME:-${ID:-?}}); yalnızca Debian ve Ubuntu destekleniyor" ;;
esac

# --- 2. Docker ----------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
	info "Docker kurulu değil. Docker'ın resmi kurulum betiği şu komutla çalıştırılabilir (root gerekir):"
	info "  curl -fsSL https://get.docker.com | sh"
	if yes_no "Bu komut şimdi çalıştırılsın mı?"; then
		[ "$(id -u)" = 0 ] || die "Docker kurulumu root ister; install.sh'i sudo ile yeniden çalıştırın"
		command -v curl >/dev/null 2>&1 || die "curl yok: apt-get install -y curl"
		curl -fsSL https://get.docker.com | sh
	else
		die "Docker olmadan kurulum yapılamaz; Docker'ı kurup install.sh'i yeniden çalıştırın"
	fi
fi
docker compose version >/dev/null 2>&1 || die "docker compose (v2) bulunamadı; Docker'ı güncelleyin (docker-compose-plugin)"
docker info >/dev/null 2>&1 || die "Docker'a erişilemiyor; root olarak ya da docker grubundaki bir kullanıcıyla çalıştırın"

# --- 3. Settings (.env) ----------------------------------------------------------
write_env=1
if [ -f .env ]; then
	info ".env zaten var; mevcut ayarlar korunuyor."
	write_env=0
	if ! yes_no "Kuruluma mevcut .env ile devam edilsin mi? (Hayır: çıkılır, .env değişmez)"; then
		info "Çıkılıyor; .env değiştirilmedi."
		exit 0
	fi
fi

if [ "$write_env" = 1 ]; then
	default_host=$(hostname -f 2>/dev/null || hostname)
	while :; do
		ask "Posta sunucusunun adı (ör. mail.ornek.com)" "$default_host"
		host=$(printf '%s' "$REPLY" | tr '[:upper:]' '[:lower:]')
		if valid_hostname "$host"; then
			break
		fi
		warn "tam bir alan adı girin: yalnızca harf, rakam, nokta ve tire (ör. mail.ornek.com)"
	done
	while :; do
		ask "Let's Encrypt bildirimleri için e-posta (boş bırakılabilir)" ""
		acme_email=$REPLY
		if [ -z "$acme_email" ] || valid_email "$acme_email"; then
			break
		fi
		warn "geçerli bir e-posta adresi girin (ör. siz@ornek.com) ya da boş bırakın"
	done
	detected_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
	ask "Sunucunun genel IP adresi" "$detected_ip"
	public_ip=$REPLY
	[ -n "$public_ip" ] || warn "genel IP boş; panelde Ayarlar sayfasından girebilirsiniz"
	umask 077
	{
		printf '# mailbaa settings (install.sh). Keep this file private.\n'
		printf 'MAILBAA_HOSTNAME=%s\n' "$host"
		printf 'MAILBAA_ACME=true\n'
		printf 'MAILBAA_ACME_EMAIL=%s\n' "$acme_email"
		printf 'MAILBAA_PUBLIC_IP=%s\n' "$public_ip"
	} >.env.tmp
	chmod 600 .env.tmp
	mv .env.tmp .env
	umask 022
	info ".env yazıldı (izinler 0600)."
else
	host=$(sed -n 's/^MAILBAA_HOSTNAME=//p' .env | head -n 1)
	[ -n "$host" ] || die ".env içinde MAILBAA_HOSTNAME yok"
	chmod 600 .env
fi

# --- 4. Ports and outbound SMTP ----------------------------------------------------
# proxy=1: the panel runs behind the host's web server (docker-compose.proxy.yml).
proxy=0

# port_busy PORT: something listens on TCP PORT.
port_busy() {
	ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
}

# enable_proxy: proxy mode settings into .env (kept 0600).
enable_proxy() {
	docker compose -f docker-compose.yml -f docker-compose.proxy.yml config -q >/dev/null 2>&1 ||
		die "docker compose docker-compose.proxy.yml'yi okuyamadı (ports: !override için Docker Compose 2.24.4 veya yenisi gerekir); Docker'ı güncelleyin"
	sed -i '/^MAILBAA_PROXY=/d; /^COMPOSE_FILE=/d' .env
	{
		printf 'MAILBAA_PROXY=true\n'
		printf 'COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml\n'
	} >>.env
	chmod 600 .env
	proxy=1
	info "Proxy modu açıldı (.env: MAILBAA_PROXY=true, COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml)."
}

# Proxy mode needs both lines; re-assert COMPOSE_FILE when only
# MAILBAA_PROXY=true is there (e.g. .env edited by hand).
if grep -q '^MAILBAA_PROXY=true$' .env; then
	if grep -q '^COMPOSE_FILE=.*docker-compose.proxy.yml' .env; then
		proxy=1
	else
		warn ".env'de MAILBAA_PROXY=true var ama COMPOSE_FILE satırı eksik; ekleniyor"
		enable_proxy
	fi
fi

running=$(docker compose ps --status running -q 2>/dev/null || true)
if [ -z "$running" ] && command -v ss >/dev/null 2>&1; then
	port_busy 25 && die "port 25 başka bir program tarafından kullanılıyor (ss -ltnp ile bakın; ör. exim4, postfix durdurulmalı)"
	web_busy=""
	for p in 80 443; do
		if port_busy "$p"; then
			web_busy="$web_busy $p"
		fi
	done
	if [ -n "$web_busy" ] && [ "$proxy" = 0 ]; then
		info "Şu portlar başka bir program tarafından kullanılıyor:$web_busy (ss -ltnp ile bakın; ör. nginx, apache2)."
		info "Proxy modu: panel 80/443'ü kullanmaz; yalnızca bu sunucunun 127.0.0.1:8080 adresinde dinler, mevcut web"
		info "sunucunuz (ör. nginx) $host adresini ona iletir. Postfix/Dovecot sertifikası Cloudflare DNS doğrulamasıyla"
		info "alınır ya da elle konur."
		if yes_no "Proxy modu açılsın mı? (Hayır: kurulum durur; o portları boşaltıp yeniden çalıştırın)"; then
			enable_proxy
		else
			die "port 80/443 dolu:$web_busy; web sunucusunu durdurun ya da proxy modunu seçin"
		fi
	fi
	if [ "$proxy" = 1 ]; then
		port_busy 8080 && die "proxy modu 127.0.0.1:8080'i kullanır ama port 8080 dolu (ss -ltnp ile bakın)"
		info "Port 25 ve 8080 boş (proxy modu: 80/443 web sunucunuzda)."
	else
		info "Port 25, 80 ve 443 boş."
	fi
elif [ -z "$running" ]; then
	warn "ss bulunamadı (iproute2); 25/80/443 portlarının boş olduğu kontrol edilemedi"
fi

out25=1
if command -v nc >/dev/null 2>&1; then
	nc -z -w5 gmail-smtp-in.l.google.com 25 >/dev/null 2>&1 || out25=0
elif command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then
	timeout 5 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' >/dev/null 2>&1 || out25=0
else
	out25=2
fi
case "$out25" in
1) info "Dışarıya port 25 açık." ;;
0) warn "dışarıya port 25 bağlantısı kurulamadı; sağlayıcınız engelliyor olabilir. Gönderim için engeli kaldırtın ya da panelden bir relay (dış SMTP) ayarlayın." ;;
*) warn "giden port 25 test edilemedi (nc veya bash yok)." ;;
esac

# --- 5. Start ------------------------------------------------------------------
# The first build (Go, Debian packages) needs more memory than a 1 GB VPS
# has without swap.
mem_kb=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo 2>/dev/null || true)
swap_kb=$(awk '/^SwapTotal:/ { print $2 }' /proc/meminfo 2>/dev/null || true)
if [ -n "$mem_kb" ] && [ "$mem_kb" -lt 1572864 ] && [ "${swap_kb:-0}" -eq 0 ]; then
	warn "bu sunucuda $((mem_kb / 1024)) MiB RAM var ve swap yok; ilk derleme bellek yetmediği için yarıda kalabilir. Önce swap açın, örneğin:"
	info "  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile"
	info "  echo '/swapfile none swap sw 0 0' >> /etc/fstab"
	if ! yes_no "Swap olmadan devam edilsin mi?"; then
		info "Çıkılıyor; swap açtıktan sonra install.sh'i yeniden çalıştırın (.env korunur)."
		exit 0
	fi
fi

info "Konteyner imajları tek tek derleniyor (ilk seferde birkaç dakika sürebilir)..."
# One image at a time: parallel builds run a small VPS out of memory.
for svc in $(docker compose config --services); do
	info "İmaj derleniyor: $svc"
	docker compose build "$svc" || die "$svc imajı derlenemedi (bellek yetmediyse swap açıp yeniden deneyin)"
done
info "Konteynerler başlatılıyor..."
docker compose up -d

info "Panelin hazır olması bekleniyor..."
i=0
until docker compose exec -T panel mailbaa health >/dev/null 2>&1; do
	i=$((i + 2))
	if [ "$i" -ge 180 ]; then
		docker compose logs --no-color --tail 30 panel >&2 || true
		die "panel 180 saniye içinde hazır olmadı (kayıtlar yukarıda)"
	fi
	sleep 2
done
info "Panel çalışıyor."

# --- 6. First admin ----------------------------------------------------------------
# A re-run (existing .env) usually has its admin already: ask first.
if [ "$write_env" = 1 ] || yes_no "Yeni bir süper yönetici oluşturulsun mu? (Zaten varsa Hayır deyin)"; then
	while :; do
		ask "İlk yöneticinin kullanıcı adı" "admin"
		admin_user=$REPLY
		read_secret "Şifre (en az 10 karakter): "
		pw1=$REPLY
		read_secret "Şifre (tekrar): "
		if [ "$pw1" != "$REPLY" ]; then
			warn "şifreler aynı değil"
			continue
		fi
		if printf '%s\n' "$pw1" | docker compose exec -T panel mailbaa admin create -username "$admin_user" -password-stdin -role super; then
			break
		fi
		warn "yönetici oluşturulamadı; tekrar deneyin"
	done
	pw1=""
fi

# --- 7. Done ---------------------------------------------------------------------------
info ""
info "Kurulum tamam."
info "  Panel:   https://$host/"
info "  Sürüm:   $(git describe --tags --always --dirty 2>/dev/null || printf 'unknown')"
info ""
info "Sonraki adımlar:"
info "  1. DNS: $host için A (ve varsa AAAA) kaydı bu sunucuya yönlenmeli; sertifika bundan sonra alınır."
info "  2. Panelde domain ekleyin; DNS sihirbazı MX/SPF/DKIM/DMARC kayıtlarını gösterir (Cloudflare ile otomatik)."
info "  3. Sağlayıcınızın panelinden PTR (ters DNS) kaydını $host yapın."
info "  4. Yedek: scripts/mailbaa backup (tam) ve panelde Ayarlar > Yedek ayarları (günlük)."
info "  5. İki adımlı doğrulamayı panelde Hesabım sayfasından açın."
if [ "$proxy" = 1 ]; then
	# The nginx variables ($host, $scheme, ...) are escaped: only $host of
	# this script (the mail hostname) is filled in.
	cat <<EOF

Proxy modu: web sunucunuz https://$host/ adresini panele (127.0.0.1:8080) iletmeli.
Örnek nginx ayarı (ör. /etc/nginx/sites-available/mailbaa; sertifika yollarını kendi
sertifikanıza göre düzeltin, ör. certbot certonly --nginx -d $host):

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name $host;
    ssl_certificate     /etc/letsencrypt/live/$host/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$host/privkey.pem;
    client_max_body_size 10m;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
server {
    listen 80;
    listen [::]:80;
    server_name $host;
    return 301 https://\$host\$request_uri;
}
# Posta programlarının otomatik ayarı: her domain için autoconfig.<domain> ve
# autodiscover.<domain> (ORNEK.COM yerine domainlerinizi yazın). Thunderbird düz
# HTTP'yi de dener: 80'de yalnızca otomatik ayar yollarını iletin, gerisini HTTPS'e
# yönlendirin. HTTPS için bu adları içeren bir sertifikayla (ör. certbot) yukarıdaki
# 443 bloğunu çoğaltın; proxy modunda bu sertifikalar web sunucunuzun işidir.
server {
    listen 80;
    listen [::]:80;
    server_name autoconfig.ORNEK.COM autodiscover.ORNEK.COM;
    location = /mail/config-v1.1.xml {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
    location ^~ /.well-known/autoconfig/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
    location / {
        return 301 https://\$host\$request_uri;
    }
}

Sonra: nginx -t && systemctl reload nginx

Postfix/Dovecot sertifikası: panelde Ayarlar > Sertifika (proxy modu) bölümünden bir
Cloudflare token'ı seçin (Let's Encrypt DNS-01, otomatik yenilenir) ya da web
sunucunuzun sertifikasını kopyalayın (her yenilemeden sonra tekrarlayın):
  docker compose cp -L /etc/letsencrypt/live/$host/fullchain.pem panel:/data/certs/fullchain.pem
  docker compose cp -L /etc/letsencrypt/live/$host/privkey.pem panel:/data/certs/privkey.pem
  docker compose restart panel
EOF
fi
