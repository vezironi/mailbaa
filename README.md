# ⚠️IN DEVELOPMENT⚠️

# mailbaa

A lightweight mail server you run on your own machine: an admin panel +
Postfix + Dovecot + Rspamd, all with Docker Compose.

The panel's interface is in Turkish. This document gives button and page names
as they appear on screen, with the English meaning in parentheses.

## Requirements

- A Linux VPS (virtual server); `install.sh` is for Debian and Ubuntu
- Docker and Docker Compose v2 (if missing, `install.sh` installs them with your consent)
- Port 25 open (some providers block it by default; ask their support to open it)
- A DNS A record for the server name, for example `mail.example.com` → the server's IP address
- At least 1 GB of RAM. Images are built on the server; on a VPS with 1 GB of RAM
  the first build needs **swap** (e.g. 2 GB). If RAM is below 1.5 GB and there is
  no swap, `install.sh` warns you and shows the commands to enable it. Images are
  built one at a time so that memory suffices (`install.sh` and
  `scripts/mailbaa update`).

## Quick start

On a Debian or Ubuntu server, in the project folder after cloning the repository:

```sh
sudo sh install.sh
```

The install script:

- if Docker is missing, shows Docker's official install command
  (`curl -fsSL https://get.docker.com | sh`) and runs it **with your consent**;
- asks for the server name, the Let's Encrypt email and the public IP address (the
  IP is guessed from the server's default route) and writes the `.env` file
  (permissions `0600`). If the script is run again, the existing `.env` is kept;
- checks that ports 25, 80 and 443 are free and that outbound connections on port 25
  work (if outbound 25 is blocked it only warns); if 80 or 443 is used by another
  web server, it suggests [proxy mode](#proxy-mode-behind-nginx);
- builds the images one at a time (`docker compose build <service>`), starts the
  stack with `docker compose up -d`, waits for the panel to become ready, creates
  the first super admin (the password is not shown on screen) and prints the
  panel's address.

Then:

1. Open `https://mail.example.com` in your browser and log in as the `admin` user.
2. On the **Ayarlar** (Settings) page, check the server's public IP address and add the
   A/AAAA records for the server name (see [DNS records for the server name](#dns-records-for-the-server-name-aaaaa) below).
3. Add a domain in the panel and create its records with the **DNS sihirbazı** (DNS wizard)
   on the domain page (automatically with Cloudflare, or by hand).
4. In your VPS provider's control panel, set the PTR (reverse DNS) record for the server IP to `mail.example.com`.
   Without a PTR, the mail you send will often land in spam.
5. Confirm that DNS is correct with **Kontrol et** (Check) on the domain page.

The certificate is obtained automatically from Let's Encrypt; until then a
temporary self-signed certificate is used. For this, ports 80 and 443 must be
reachable from the internet. If a web server on the machine already uses these
ports, see [Proxy mode](#proxy-mode-behind-nginx).

### Manual installation

Without `install.sh`: create a `.env` file in the project folder (Docker Compose
reads it by itself; all variables are in the
[Environment variables](#environment-variables) table):

```sh
MAILBAA_HOSTNAME=mail.example.com
MAILBAA_PUBLIC_IP=203.0.113.10
MAILBAA_ACME_EMAIL=you@example.com
```

Then start the stack and create the first super admin (replace `PASSWORD` with
your own password):

```sh
docker compose up -d --build
printf '%s\n' 'PASSWORD' | docker compose exec -T panel mailbaa admin create -username admin -password-stdin -role super
```

If there is no admin yet, the panel also writes this command to its logs at
startup (`docker compose logs panel`).

## Server command: `scripts/mailbaa`

For tasks after installation, use the `scripts/mailbaa` script in the project
folder (as a user with access to Docker, usually with `sudo`):

| Command | What it does |
|---|---|
| `scripts/mailbaa install` | Runs `install.sh`. |
| `scripts/mailbaa update` | First takes a full backup (the newest 3 backups stay in `./backups`, older ones are deleted), then runs `git pull --ff-only`, builds the images one at a time and runs `docker compose up -d`; database migrations are applied when the panel starts. Stops if the working tree has uncommitted changes. Prints the version (`git describe`) at the end. |
| `scripts/mailbaa backup [--with-queue] [--keep N]` | Full backup (below). `--keep N`: once the backup succeeds, the newest N archives stay in `./backups`. |
| `scripts/mailbaa restore <file>` | Restores a backup (below). |
| `scripts/mailbaa status` | Version, containers, panel status, last backup, free disk space. |
| `scripts/mailbaa admin create <user> [--role super\|domain] [--domains 1,2]` | Creates an admin; asks for the password twice. |
| `scripts/mailbaa admin reset-2fa <user>` | Removes an admin's 2FA (below: [2FA recovery](#2fa-recovery)). |
| `scripts/mailbaa logs [service...] [-f]` | Container logs (last 200 lines). |

The `-p PROJECT` and `-f COMPOSE_FILE` options (before the command) are passed on
to `docker compose`; relative `-f` paths are relative to the project folder.

### Upgrading from Plan 2

`scripts/mailbaa` and full backups arrived with Plan 3. In an older (Plan 2)
installation, the running panel has no `backup-db`/`health` commands and there are
no `mb-backup` and `mb-agent` volumes; `scripts/mailbaa update`/`backup` detects
this and prints the first-upgrade steps without attempting a backup. The first
upgrade is done by hand, once:

```sh
git pull --ff-only
docker compose up -d --build
scripts/mailbaa backup
```

For later updates, `scripts/mailbaa update` is enough. If the panel image that
`restore` uses as a helper has no `integrity-check` command (an old image),
`restore` rebuilds the image from this folder; this is not reported as "the
database is corrupt".

## DNS records for the server name (A/AAAA)

The server name (`MAILBAA_HOSTNAME`) must point to the server's public IP address.

- Provide the public IP with `MAILBAA_PUBLIC_IP` (IPv4 and, if available, IPv6,
  separated by a comma or space) **or** enter and save it on the **Ayarlar**
  (Settings) page in the panel. The value saved in Settings takes precedence over
  the environment variable.
- The **Sunucu adının DNS kayıtları (A/AAAA)** (DNS records for the server name)
  section on the same page can add these records to Cloudflare (preview → apply) or
  show them for you to enter by hand.

## Cloudflare API token

If your domains are on Cloudflare, the panel can add the DNS records for you.

1. In the Cloudflare dashboard, go to **My Profile → API Tokens → Create Token**.
2. Choose the **Edit zone DNS** template.
3. Under **Zone Resources**, select only the zones (domains) you need.
4. Copy the generated token and add it on the **Cloudflare** page in the panel's top
   menu (**Doğrula ve kaydet**, Verify and save).

The token is stored encrypted and is never shown again; only its last 4 characters
are visible. Each admin can use only the tokens they added themselves.

## The DNS wizard for a domain

The **DNS sihirbazı** (DNS wizard) on the domain page prepares these records: MX,
SPF, DKIM, DMARC, the `autoconfig`/`autodiscover` CNAMEs and the SRV records (the
same for domain aliases).

1. **1. Yol: Cloudflare ile otomatik** (Option 1: automatic with Cloudflare): choose
   a token and press **Önizle** (Preview). The preview shows what will happen to each
   record: *Eklenecek* (will be added), *Güncellenecek* (will be updated),
   *Zaten doğru* (already correct) or *Çakışma* (conflict).
2. Rows marked *Güncellenecek* have a checkbox; clear it if you do not want your
   existing record to be changed.
3. For conflicts (for example another MX or a different SPF record), you choose what
   to do. The default is **Dokunma** (Leave alone).
4. Press **Uygula** (Apply). No record is deleted; records that are not ours are left
   alone unless you choose otherwise. The DNS check runs by itself after applying.

**2. Yol: Elle** (Option 2: by hand): if you do not use Cloudflare, the same page
shows the records in zone file format; create them at your DNS provider. The DNS
table on the domain page lists the same records.

## DNS check

The **Kontrol et** (Check) button on the domain page queries the records over the
internet and checks whether they are correct for this server. The result also
appears as a badge in the domain list. If no public IP has been entered, save it in
Settings first.

## Automatic setup of mail clients

- **Thunderbird** configures itself through `autoconfig.<domain>`, and **Outlook**
  through `autodiscover.<domain>` and the `_autodiscover._tcp.<domain>` SRV record.
- For **iPhone, iPad and Mac**, each mailbox row on the domain page has an
  **Apple profili** (Apple profile) link. The profile contains no password; it is
  asked for during installation.

For this to work:

- the `autoconfig.<domain>` and `autodiscover.<domain>` CNAME records must point to
  the server name (the DNS wizard adds them);
- Let's Encrypt must be on (`MAILBAA_ACME=true`, the default) and ports 80/443 must be
  reachable from the internet. The panel obtains the certificate for these names
  itself once they point to the server: one minute after startup, then every 12
  hours, and immediately when a domain is added or the wizard writes a record.

## Rotating the DKIM key

In the DKIM section of the domain page:

1. **DKIM anahtarını yenile** (Rotate DKIM key): a new key is prepared but not yet used for signing.
2. Publish the new TXT record: the **DNS sihirbazı** (DNS wizard) can add it, or enter
   it by hand. Do not delete the existing DKIM record.
3. Once the record is visible in DNS, press **Aktifleştir** (Activate). The panel does
   not activate the key if it cannot see the record in DNS; DNS caches can delay this by
   up to 30 minutes.
4. After at least 7 days, the old key's record is listed under **Eski DKIM kayıtları**
   (Old DKIM records); you can delete it with **Eski kaydı Cloudflare'den sil** (Delete
   the old record from Cloudflare) or by hand.

If a domain has no DKIM key (for example because of an error when it was created),
the same section shows a **DKIM anahtarı oluştur** (Create DKIM key) button.

## Two-factor authentication (2FA)

Every admin can turn on TOTP-based two-factor authentication from **Hesabım → 2FA
ayarları** (My account → 2FA settings) in the top menu. Scan the QR code with an
authenticator app (Aegis, Google Authenticator, 1Password, etc.) and confirm with
the code the app shows. Then save the 10 recovery codes you are given: they are
shown only once, and each can be used once.

- At login, a 6-digit code (or a recovery code) is asked for after the password. This
  step is limited to 5 minutes and 5 attempts.
- Turning 2FA off or generating new recovery codes requires the password **and** a
  current code. On these pages, the operation is locked for 15 minutes after 5 wrong
  codes.
- A super admin can make 2FA mandatory for all admins under **Ayarlar → Güvenlik**
  (Settings → Security). An admin who has not set up 2FA then sees only the setup page
  after logging in. If another admin loses both their phone and recovery codes, a super
  admin can reset that admin's 2FA on the **Yöneticiler** (Admins) page.

### 2FA recovery

If the only super admin loses both their phone and recovery codes, they cannot get
into the panel; remove 2FA from the server:

```sh
scripts/mailbaa admin reset-2fa admin
# or: docker compose exec panel mailbaa admin reset-2fa -username admin
```

The command deletes the admin's TOTP secret, recovery codes and unfinished 2FA
logins, and prints a warning: from then on the account logs in with the password
alone. Log in and turn 2FA back on **immediately**. Because anyone with access to the
server can run this command, 2FA protects against a stolen panel password, not
against server access.

## API

Create a key under **Hesabım → API anahtarları** (My account → API keys); it starts
with `mb_`. The key is shown only when it is created; the database stores only its
SHA-256 hash.

A key works with the permissions of the admin who owns it. A domain admin's key sees
only that admin's own domains; any other domain returns `404`. Requests are
authenticated only by the `Authorization: Bearer <key>` header. The panel session
cookie is not accepted by the API.

```sh
KEY=mb_0123456789abcdef0123456789abcdef
curl -H "Authorization: Bearer $KEY" https://mail.example.com/api/v1/domains
curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"local_part":"ali","password":"A-Long-Password1","display_name":"Ali","quota_mib":1024}' \
  https://mail.example.com/api/v1/domains/1/mailboxes
```

| Endpoint | Description |
|---|---|
| `GET /api/v1/domains` | Accessible domains |
| `GET /api/v1/domains/{id}/mailboxes` | The domain's mailboxes |
| `POST /api/v1/domains/{id}/mailboxes` | `{local_part, password, display_name, quota_mib}` → `201` |
| `DELETE /api/v1/mailboxes/{id}` | Deletes the mailbox and its Maildir → `204` |
| `POST /api/v1/domains/{id}/aliases` | `{source_local, goto: [...]}` (empty `source_local`: catch-all) → `201` |
| `DELETE /api/v1/aliases/{id}` | Deletes the alias → `204` |

Errors are returned as `{"error":"<code>"}`:

| Status | Code |
|---|---|
| `400` | `bad_request` |
| `401` | `unauthorized` |
| `403` | `2fa_required` (2FA is mandatory and the key's owner has no 2FA) |
| `404` | `not_found` |
| `409` | `exists` |
| `422` | Validation error; for example `password_too_short`, `invalid_address` |
| `429` | `rate_limited` (10 invalid keys in 15 minutes from the same IP) |

## Brute-force protection

The panel is Dovecot's authentication policy server (internal port 8081, not exposed).
IMAP, ManageSieve and SMTP authentication (Postfix authenticates through Dovecot)
all go through this check.

- 10 failed mail logins in 10 minutes from one address block that address for 30
  minutes. The duration doubles each time the block recurs (up to 24 hours). The same
  wrong password for the same account (e.g. a phone that keeps trying an old password)
  is counted once. Dovecot's internal errors and expired/disabled accounts are not
  counted.
- An address blocked for mail logins cannot log in to the panel either. For panel
  logins, 10 failed attempts in 15 minutes bring a 15-minute block (doubling on
  recurrence).
- The Docker gateway, internal service addresses and the allowlist on the **Güvenlik**
  (Security) page are never blocked, only slowed down by 2 seconds.
- If the panel is down, mail logins keep working (without this protection in the
  meantime).

**Gateway warning.** Connections that arrive through Docker's userland proxy (IPv6
clients reaching published ports, hairpin NAT, rootless Docker) appear to Dovecot as
coming from the gateway's address (`172.31.250.1`). This address cannot be blocked;
instead, an **account** that receives 10 different wrong passwords in 10 minutes
through the gateway is blocked for logins through the gateway. This appears as a
warning on the **Güvenlik** (Security) page. To see real client addresses, enable IPv6
on the compose network, or set `"userland-proxy": false` in the Docker configuration
(`/etc/docker/daemon.json`) and restart Docker.

The same applies to panel logins: `/login` attempts from the gateway are counted per
**admin account** (10 different wrong passwords in 15 minutes → 15 minutes, doubling
on recurrence), and `/me` attempts per **mail account**. `/me` attempts share a counter
with mail logins: an account blocked on the mail side through the gateway cannot log in
to `/me` either, and someone trying wrong passwords on `/me` also locks mail login. An
attempt is reserved before the password is checked, so requests sent at the same time
cannot exceed the threshold. These account blocks affect only logins from the gateway:
the same account can log in from a real address. Because API keys are random and long,
they are only slowed down on the gateway.

**Removing a block.** A super admin can see and remove blocks on the **Güvenlik**
(Security) page. If your own address is blocked and you cannot get into the panel, run
on the server:

```sh
docker compose exec panel mailbaa guard list
docker compose exec panel mailbaa guard unblock 203.0.113.7   # address (IPv6: /64)
docker compose exec panel mailbaa guard unblock ali@example.com  # gateway account block (mail, /me or admin name)
docker compose exec panel mailbaa guard unblock all
```

## Hourly sending limit

The **saatlik gönderim limiti** (hourly sending limit, 0 = unlimited) in the domain
settings is the number of recipients each mail account in that domain can send to within
the last hour. At the end of every message arriving on ports 587 and 465, Postfix asks
the panel's policy server (internal port 10031, not exposed; it answers only Postfix's
fixed address). When the limit is exceeded, the message is turned away with
`451 4.7.1 Saatlik gönderim limiti aşıldı` ("Hourly sending limit exceeded"); the client
tries again later. The counters survive a panel restart. While the panel is down,
Postfix lets mail through without a limit (mail does not stop).

## Spam

Every incoming message is scored by Rspamd:

- Mail scoring **6 or more** is placed in the recipient's **Junk** folder on every
  domain (Rspamd adds an `X-Spam: Yes` header, and Dovecot moves the message to Junk).
- What happens to mail scoring **15 or more** is decided by the **spam eylemi** (spam
  action) in the domain settings (domain admins can change it too):
  - **Reddet** (Reject, the default): the message is refused with `554` during SMTP.
  - **Junk klasörüne taşı** (Move to the Junk folder): the message is not rejected and
    goes to Junk as well. If even one of a message's recipients is in such a domain, the
    message is not rejected at all and goes to the Junk folder for all recipients.
- The GTUBE test pattern is rejected on every domain (Rspamd catches it before looking
  at the domain setting).

A change to the spam action takes effect in about a minute: Rspamd fetches the settings
from the panel every 30 seconds and keeps the last copy on its own disk (that copy is
used after a restart and while the panel is down). Only on first installation, during
the few seconds before Rspamd first fetches the settings from the panel, do all domains
reject mail scoring 15 or more.

Users can train the filter themselves: moving a message to the Junk folder teaches it as
**spam**, and moving it from Junk to another folder (except Trash) teaches it as **not
spam**. Rspamd's controller port (11334) is not exposed and accepts only training
requests from Dovecot's fixed address.

**Forwarding.** A mailbox can forward to at most 5 addresses (both on the admin page and
in `/me`; keeping a copy in the mailbox itself does not count). If more are needed, an
admin creates an alias. Forwarding sends every message that the domain's spam rules let
through to the mailbox: messages bound for Junk (scoring 6 or more) are forwarded too,
and on a domain whose spam action is **Junk klasörüne taşı** (Move to the Junk folder),
so are messages scoring 15 or more. This can affect your server's outside reputation.
Forwarded mail gets no additional spam filtering.

## Relay (external SMTP server)

With **Ayarlar → Relay ayarları** (Settings → Relay settings, super admin only) you can
send outgoing mail through an SMTP server such as Amazon SES or Mailgun: server name,
port (25, 465 or 587), username and password. The connection is always encrypted (465
direct TLS, 25/587 STARTTLS). The password is stored encrypted in the panel database and
is not shown on the page again; if you leave it empty when editing, the old one is kept.
Postfix is reconfigured as soon as you save. If you enter the provider's SPF domain
(e.g. `amazonses.com`) in the **SPF include** field, then while the relay is on the DNS
wizard adds it to the SPF record as an `include:` and the DNS check looks for it.

## Environment variables

Set these in the `.env` file or on the command line.

| Variable | Default | Description |
|---|---|---|
| `MAILBAA_HOSTNAME` | (required) | Server name, e.g. `mail.example.com`. The MX records and the certificate use this name. |
| `MAILBAA_ACME` | `true` | Whether to obtain a Let's Encrypt certificate. Use `false` for a local trial (self-signed certificate only). |
| `MAILBAA_ACME_EMAIL` | empty | Contact email for the Let's Encrypt account (optional). |
| `MAILBAA_PUBLIC_IP` | empty | The server's public IP address(es), separated by a comma or space. Used until a value is saved on the Settings page. |
| `MAILBAA_DNS_SERVER` | empty | DNS server to use for the DNS check, DKIM activation and autoconfiguration certificates, e.g. `1.1.1.1` or `1.1.1.1:53`. If empty, the system's DNS is used. |
| `MAILBAA_SUBNET` | `172.31.250.0/24` | Subnet of the internal compose network (/24). Fixed addresses: Dovecot `.10`, panel `.20`, Postfix `.30`, Rspamd `.40`. If you change it, set `MAILBAA_IP_PREFIX` to match the same network. |
| `MAILBAA_IP_PREFIX` | `172.31.250` | The first three octets of `MAILBAA_SUBNET` (the fixed addresses are derived from it). |
| `MAILBAA_PROXY` | `false` | Proxy mode (the panel is behind a web server). Not enough on its own: `COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml` is needed too; `install.sh` writes both. |
| `MAILBAA_TRUSTED_PROXY` | compose gateway (`<MAILBAA_IP_PREFIX>.1/32`) | Addresses whose `X-Forwarded-For` header is trusted in proxy mode (CIDR, comma-separated). |

The panel reaches the internal agent in the Postfix and Dovecot containers
(`mailbaa-agent`, port 8700, not exposed) with `/data/agent/token`, generated on first
startup. This file is readable only by the panel user and root (`0600`); the
Postfix/Dovecot processes cannot read it.

## Proxy mode (behind nginx)

If a web server on the machine (nginx, Caddy, Apache) uses 80/443, the panel can run
behind it. When `install.sh` finds these ports in use, it suggests proxy mode and writes
the following to `.env`:

```sh
MAILBAA_PROXY=true
COMPOSE_FILE=docker-compose.yml:docker-compose.proxy.yml
```

In this mode:

- The panel does not use 80/443; inside the container it listens on `:8080` over plain
  HTTP, and on the server this port is published only on `127.0.0.1:8080`
  (`docker-compose.proxy.yml`; Docker Compose 2.24.4+ for `ports: !override`). The
  Postfix and Dovecot ports (25, 465, 587, 143, 993) do not change.
- `X-Forwarded-For` is considered only if it comes from a trusted proxy
  (`MAILBAA_TRUSTED_PROXY`, by default the compose gateway `<MAILBAA_IP_PREFIX>.1/32`:
  nginx on the server reaches the published port from this address). The client is the
  rightmost untrusted address in the chain; a malformed header is ignored. Brute-force
  protection and the logs see this address. A header coming from any other address is
  ignored.
- Session cookies are still `Secure`: access the panel only through the external site,
  over `https://`.
- Let's Encrypt HTTP validation (port 80) is not performed.
- If the web server received a request over plain HTTP (`X-Forwarded-Proto: http`), the
  panel answers only Thunderbird's autoconfiguration paths; login, the panel and the API
  are redirected to `https://<server name>` (308).
- A malformed `X-Forwarded-For` (a value that is not an IP in the client's position) does
  not fall back to the trusted proxy's address: these requests are counted under the
  shared address `100::` (`100::/64`, `invalid-xff` in the log) and are blocked together
  when the threshold is exceeded. Requests without the header are counted under the
  proxy's address; the panel logs a warning about this once.
- Because the trusted address is the compose gateway, every process running on the server
  itself (connecting to `127.0.0.1:8080`) is considered trusted and can send
  `X-Forwarded-For`. Keep this in mind if there are users on the server you do not trust.
- Docker 28 or newer is recommended so that ports published on `127.0.0.1` are reachable
  only from the server (in older versions, machines on the same network could reach such
  a port through direct routing).

`install.sh` prints a sample nginx configuration at the end. In essence:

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
# Thunderbird also tries plain HTTP: on 80, forward only the autoconfiguration paths.
server {
    listen 80;
    server_name autoconfig.example.com autodiscover.example.com;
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

In proxy mode, HTTPS for the `autoconfig.`/`autodiscover.` names (including the
certificate) is your web server's job: the panel does not obtain certificates for these
names; duplicate the 443 block with a certificate that covers them.

Add `X-Forwarded-For` with `$proxy_add_x_forwarded_for` (`$remote_addr`, which
overwrites it, also works); if there is another proxy between nginx and the panel, add
it to `MAILBAA_TRUSTED_PROXY`.

**Cloudflare proxy (orange cloud).** The server name (`MAILBAA_HOSTNAME`) must always
stay **DNS only** (grey cloud): MX records point to this name, IMAP/SMTP clients connect
with it, and Cloudflare's proxy does not carry the mail ports (25, 465, 587, 143, 993).
If you still want the panel behind Cloudflare, use a separate name (e.g.
`panel.example.com`); this setup is **not supported** and works only if the outer nginx
serves that name too (with its own certificate). The SSL/TLS mode in Cloudflare must be
**Full (strict)**, **not Flexible**: with Flexible, Cloudflare connects to nginx over
plain HTTP, the panel redirects these requests to `https://`, and an endless redirect
loop results (the traffic between Cloudflare and the server is also unencrypted).

If such a separate panel name is behind Cloudflare, the address nginx sees is
Cloudflare's. Restore the real client in nginx (list all of Cloudflare's current IP
ranges):

```nginx
# inside http { ... }
set_real_ip_from 173.245.48.0/20;   # ... Cloudflare's other IPv4/IPv6 ranges
set_real_ip_from 2400:cb00::/32;
real_ip_header CF-Connecting-IP;
```

This way `$proxy_add_x_forwarded_for` adds the real client.

### Postfix/Dovecot certificate (proxy mode)

The mail servers keep using `/data/certs/fullchain.pem` and `privkey.pem`. In proxy mode
this certificate comes in one of two ways:

1. **Cloudflare DNS-01 (recommended).** Under Ayarlar > *Sertifika (proxy modu)*
   (Settings > Certificate (proxy mode)), choose one of your own Cloudflare tokens (the
   token needs the `Zone:DNS:Edit` permission). The panel obtains and renews a
   certificate for the server name from Let's Encrypt with DNS-01. During this, **only**
   `_acme-challenge.<name>` TXT records are added in Cloudflare, and they are deleted
   after validation; no other record is touched. The token is used only as long as its
   owner is an active super admin, and it is never written to the logs. A token chosen by
   another super admin stays even if you save with "Hiçbiri" (None); to remove it, tick
   "Diğer yöneticinin token'ını kaldır" (Remove the other admin's token).
2. **By hand.** If no token is selected, the certificate files are put in place by hand;
   e.g. the certificate from certbot on the server:

   ```sh
   docker compose cp -L /etc/letsencrypt/live/mail.example.com/fullchain.pem panel:/data/certs/fullchain.pem
   docker compose cp -L /etc/letsencrypt/live/mail.example.com/privkey.pem panel:/data/certs/privkey.pem
   docker compose restart panel   # fixes permissions; Postfix/Dovecot load the new certificate
   ```

   Repeat these steps whenever certbot renews the certificate (e.g. in certbot's
   `--deploy-hook`).

If neither is present, a self-signed certificate is used so that the mail servers can
start; in that case the panel shows super admins a prominent warning on the home page
and in Settings.

## Operations

The panel's pages for day-to-day operation (super admin only unless stated otherwise):

| Page | What is there |
|---|---|
| `/queue` | Postfix's mail queue: sender, recipients, size, reason for waiting. **Kuyruğu işle** (Process queue) retries everything; the buttons on a row delete or requeue a single message. |
| `/logs` | The last lines of the Postfix or Dovecot log (at most 2000), with plain-text search. |
| `/resources` | Mailbox count, allocated and used quota per domain; the panel's memory usage and version. |
| `/security` | Brute-force protection blocks (addresses, or accounts through the gateway) and the allowlist; removing blocks (above: [Brute-force protection](#brute-force-protection)). |
| `/account` | For every admin: changing the password, **two-factor authentication** (`/account/2fa`, recovery codes) and **API keys** (create and delete; a key is shown only once, when it is created). |
| `/me` | For mailbox users (not admins): they log in with their own address and password and manage their password, forwarding (at most 5 addresses) and auto-reply. |

On the server, inside the panel container:

```sh
docker compose exec panel mailbaa guard list                 # active blocks
docker compose exec panel mailbaa guard unblock <address|account|all>
docker compose exec panel mailbaa health                     # is the panel ready (exit code)
scripts/mailbaa admin reset-2fa <user>                       # 2FA recovery
```

## Data and backups

Data lives in Docker volumes:

| Volume | Contents |
|---|---|
| `mb-panel` | The panel's own database (admins, sessions, settings, **DKIM private keys**, encrypted Cloudflare tokens and relay password) and `secret.key` (the key that encrypts them). |
| `mb-db` | The mail database: domains, mailboxes, aliases. |
| `mb-vmail` | The mail itself. |
| `mb-dkim` | Copies of the DKIM keys that Rspamd reads when signing (the panel rewrites them from `mb-panel` at startup). |
| `mb-certs` | TLS certificates. |
| `mb-agent` | Internal agent token, brute-force protection tokens, relay configuration (`relay/relay.json`), Dovecot master user password. |
| `mb-backup` | The panel's scheduled backups and intermediate copies for `scripts/mailbaa backup` (mounted only by the panel). |
| `mb-postfix`, `mb-redis`, `mb-rspamd` | Mail queue and temporary/learned data. |

### Full backup (on the server)

```sh
scripts/mailbaa backup                # ./backups/mailbaa-<UTC time>.tar.gz (0600)
scripts/mailbaa backup --with-queue   # includes the mail queue (mb-postfix)
scripts/mailbaa backup --keep 7       # then the newest 7 archives stay in ./backups
```

For backups taken by hand, no archive is deleted unless `--keep` is given; backups taken
by `scripts/mailbaa update` leave the newest 3 archives. Deletion happens only after the
backup has been written successfully, and touches only `./backups/mailbaa-*.tar.gz`
files. Before the backup, the script measures the size of the volumes (`du`); if the disk
holding `./backups` does not have about twice that much free space, it stops without
writing anything.

For a nightly backup, add this to root's crontab (`sudo crontab -e`), replacing the
project folder with your own path:

```sh
30 3 * * * cd /opt/mailbaa && scripts/mailbaa backup --keep 7 >>/var/log/mailbaa-backup.log 2>&1
```

It can be taken while the stack is running. The databases come not from the live files
but from consistent snapshots the panel takes with `VACUUM INTO` (`mailbaa backup-db`).
The archive contains these plus `mb-panel` (`secret.key`), `mb-dkim`, `mb-certs`,
`mb-agent` and `mb-vmail`, along with a `manifest` (version, time, server name, volumes)
and a SHA-256 hash of each part (`SHA256SUMS`). The archive contains `secret.key` and all
mail: copy it to a safe place outside the server and keep it secret there too.

Not in the backup: `mb-redis` (Rspamd's Bayes training data and greylist) and `mb-rspamd`
(Rspamd's cache and its copy of the spam settings fetched from the panel), nor the mail
queue (unless `--with-queue` is given). After moving to a new server and restoring, the
spam filter forgets what it has learned and learns again as users move mail to Junk; the
spam settings are fetched from the panel again.

### Restore

```sh
scripts/mailbaa restore backups/mailbaa-20261218T030000Z.tar.gz
```

The script first verifies the archive and the hashes, then asks you to type the server
name to confirm. It then stops the stack, deletes the contents of the volumes that are in
the archive and replaces them with those from the backup (volumes not in the archive stay
as they are), puts the database snapshots in place and restarts the **whole** stack
(Dovecot reads the master password only at startup), then waits for the panel to come up.
To move to a new server: clone the repository, write `.env` (or install with
`install.sh`), copy the archive and run `restore`.

`secret.key` and the panel database belong together: at startup the panel uses the key to
decrypt a check value in the database (`key_check`); if they come from different backups
it **does not start**, and its logs show the error
`secret.key bu panel.db ile eşleşmiyor` ("secret.key does not match this panel.db").
Restore both from the same backup.

### Scheduled backup (from the panel)

**Ayarlar → Yedek ayarları** (Settings → Backup settings, super admin): daily backup, hour
(server time, **UTC**) and the number of backups to keep (default 7; extras are deleted,
oldest first). Every day the panel writes a snapshot of both databases, `secret.key`, the
DKIM keys and the `mb-agent` files to a single archive (the `mb-backup` volume,
`/data/backups/scheduled`). The page shows the time and result of the last run; **Şimdi
yedekle** (Back up now) takes one without waiting. If the panel is down at that hour, the
backup is taken at the next startup.

This backup **does not contain mail (Maildir)**; for mail, use `scripts/mailbaa backup` on
the server (e.g. nightly with cron). Scheduled backups sit on the same server's disk; copy
them elsewhere:

```sh
docker compose cp panel:/data/backups/scheduled ./scheduled-backups
```

These archives are also restored with `scripts/mailbaa restore` (only the databases, keys,
DKIM and agent files; mail stays as it is).

If you have a development installation from before the database was split in two, delete
and recreate the volumes (all data is deleted):

```sh
docker compose down -v
```

## Container images (CI)

`.github/workflows/images.yml`: on `v*` tags (and when run manually), it first runs `go vet`
and `go test`, then builds the panel, postfix, dovecot, rspamd and unbound images for
`linux/amd64` and `linux/arm64`. On tags, it pushes them to GHCR as
`ghcr.io/<owner>/mailbaa-<service>` with version tags (`v1.2.3` → `v1.2.3`, `1.2.3`, `1.2`,
`latest`); a manual run only builds.

## Known limitations

- Mailbox users log in at `https://<server>/me` with their own address and password and
  manage their password, forwarding and auto-reply (with a date range, at most one reply
  per sender per day). They cannot write their own Sieve filters: the ManageSieve port
  (4190) is not exposed; the panel writes the user's `mailbaa` script with Dovecot's
  master user (only from the panel's address and only for ManageSieve). Auto-replies leave
  through Postfix's internal port `10025` (usable only by Dovecot) and are signed with
  DKIM.
- The mail of a deleted mailbox does not disappear at once: Dovecot's internal agent moves
  the Maildir to the `.trash` folder inside `mb-vmail` and deletes it permanently after 7
  days. If the same address is created again, it starts with an empty mailbox; the old mail
  can be recovered by hand on the server for 7 days (`/var/vmail/.trash`, Dovecot
  container). If the agent cannot be reached at that moment, the mailbox is still deleted,
  the mail stays in its old place and the panel shows a warning; in that case, remove that
  folder on the server before creating the same address again.
