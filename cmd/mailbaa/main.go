package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"

	"mailbaa/internal/agent"
	"mailbaa/internal/db"
	"mailbaa/internal/dkim"
	"mailbaa/internal/dnscheck"
	"mailbaa/internal/guard"
	"mailbaa/internal/policy"
	"mailbaa/internal/secret"
	"mailbaa/internal/sieve"
	"mailbaa/internal/store"
	"mailbaa/internal/tlscert"
	"mailbaa/internal/web"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

const usage = "usage: mailbaa <serve|migrate|admin create|admin reset-2fa|backup-db|health|guard list|guard unblock <ip|login|all>> [flags]"

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return 2
	}
	switch args[0] {
	case "migrate":
		return runMigrate(args[1:], stdout)
	case "admin":
		switch {
		case len(args) >= 2 && args[1] == "create":
			return runAdminCreate(args[2:], stdin, stdout)
		case len(args) >= 2 && args[1] == "reset-2fa":
			return runAdminReset2FA(args[2:], stdout)
		}
		fmt.Fprintln(stdout, "usage: mailbaa admin create -db <path> -panel-db <path> -username <u> -password-stdin -role super|domain [-domains 1,3]")
		fmt.Fprintln(stdout, "       mailbaa admin reset-2fa -db <path> -panel-db <path> -username <u>")
		return 2
	case "backup-db":
		return runBackupDB(args[1:], stdout)
	case "health":
		return runHealth(args[1:], stdout)
	case "integrity-check":
		// Hidden: used by scripts/mailbaa restore.
		return runIntegrityCheck(args[1:], stdout)
	case "serve":
		return runServe(args[1:], stdout)
	case "guard":
		return runGuard(args[1:], stdout)
	case "agent-ping":
		// Hidden: used by the e2e test (the panel image has no curl).
		return runAgentPing(args[1:], stdout)
	default:
		fmt.Fprintf(stdout, "unknown command %q\n", args[0])
		return 2
	}
}

const (
	defaultDB        = "/data/db/mailbaa.db"
	defaultPanelDB   = "/data/panel/panel.db"
	defaultSecretKey = "/data/panel/secret.key"
	defaultAgentTok  = "/data/agent/token"
	defaultIPPrefix  = "172.31.250"
	// Next to the agent token (same volume, same 0600 panel-owned files):
	// the Dovecot entrypoint (root) copies them into a root-only include.
	policyNonceFile = "policy_nonce" // auth_policy_hash_nonce
	policyTokenFile = "policy_token" // Authorization: Bearer for /auth-policy
	// Dovecot master password (ManageSieve for /me): sealed in the panel
	// DB (setting dovecotMasterSetting), copied to the agent volume for the
	// Dovecot entrypoint (root), which turns it into a root:dovecot 0640
	// passwd-file hash restricted to the panel's address and protocol sieve.
	dovecotMasterFile    = "dovecot-master"
	dovecotMasterSetting = "dovecot_master_enc"
	dovecotMasterUser    = "mailbaa-panel"
)

// ensureDovecotMaster returns the Dovecot master password, creating it
// (32 random bytes, hex) on first start. The panel DB holds it sealed with
// the secret key; path (0600, panel user) is rewritten whenever it differs.
// A stored value the secret key cannot open is an error: the panel DB and
// secret.key do not belong together.
func ensureDovecotMaster(st *store.Store, key []byte, path string) (string, error) {
	var pw string
	sealed, err := st.GetSetting(dovecotMasterSetting)
	switch {
	case err == nil:
		b, err := secret.Open(key, sealed)
		if err != nil {
			return "", fmt.Errorf("%s: cannot open the stored password (does secret.key belong to this panel.db?): %w", dovecotMasterSetting, err)
		}
		pw = string(b)
	case errors.Is(err, store.ErrNotFound):
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		pw = hex.EncodeToString(b)
		sealed, err := secret.Seal(key, []byte(pw))
		if err != nil {
			return "", err
		}
		if err := st.SetSetting(dovecotMasterSetting, sealed); err != nil {
			return "", err
		}
	default:
		return "", err
	}
	if cur, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(cur)) == pw {
		return pw, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dovecot-master-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(pw + "\n"); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return pw, nil
}

// openStore opens and migrates the mail DB and the panel-only DB. The panel
// DB's directory is created owner-only (0700) when missing. The returned func
// closes both.
func openStore(mailPath, panelPath string) (*store.Store, func(), error) {
	if strings.TrimSpace(panelPath) == "" {
		return nil, nil, errors.New("-panel-db is required")
	}
	if err := os.MkdirAll(filepath.Dir(panelPath), 0o700); err != nil {
		return nil, nil, err
	}
	mail, err := db.Open(mailPath)
	if err != nil {
		return nil, nil, err
	}
	if err := db.Migrate(mail); err != nil {
		mail.Close()
		return nil, nil, fmt.Errorf("mail DB: %w", err)
	}
	panel, err := db.OpenPanel(panelPath)
	if err != nil {
		mail.Close()
		return nil, nil, err
	}
	if err := db.MigratePanel(panel); err != nil {
		mail.Close()
		panel.Close()
		return nil, nil, fmt.Errorf("panel DB: %w", err)
	}
	return store.New(mail, panel), func() { mail.Close(); panel.Close() }, nil
}

func runMigrate(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", defaultDB, "mail database path (shared with Postfix/Dovecot)")
	panelPath := fs.String("panel-db", defaultPanelDB, "panel-only database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, closeDBs, err := openStore(*path, *panelPath)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	closeDBs()
	fmt.Fprintln(stdout, "migrations applied")
	return 0
}

func runAdminCreate(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("admin create", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", defaultDB, "mail database path (shared with Postfix/Dovecot)")
	panelPath := fs.String("panel-db", defaultPanelDB, "panel-only database path")
	username := fs.String("username", "", "admin username")
	pwStdin := fs.Bool("password-stdin", false, "read the password from the first line of stdin")
	role := fs.String("role", "super", "super or domain")
	domains := fs.String("domains", "", "comma-separated domain ids (role domain)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *username == "" || !*pwStdin {
		fmt.Fprintln(stdout, "error: -username and -password-stdin are required")
		return 2
	}
	var ids []int64
	for _, f := range strings.Split(*domains, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		id, err := strconv.ParseInt(f, 10, 64)
		if err != nil || id <= 0 {
			fmt.Fprintf(stdout, "error: invalid domain id %q\n", f)
			return 2
		}
		ids = append(ids, id)
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stdout, "error: reading password:", err)
		return 1
	}
	password := strings.TrimRight(line, "\r\n")
	st, closeDBs, err := openStore(*path, *panelPath)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer closeDBs()
	a, err := st.CreateAdmin(*username, password, *role, ids)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "admin created: id=%d username=%s role=%s\n", a.ID, a.Username, a.Role)
	return 0
}

// firstAdminHint is the documented way to create the first super admin.
const firstAdminHint = `printf '%s\n' 'PASSWORD' | docker compose exec -T panel mailbaa admin create -username admin -password-stdin -role super`

type serveConfig struct {
	DBPath, PanelDBPath string
	DKIMDir, CertsDir   string
	SecretKeyPath       string
	// AgentTokenPath is the shared mailbaa-agent token, created when
	// missing; empty skips it.
	AgentTokenPath      string
	HTTPAddr, HTTPSAddr string
	Hostname            string
	ACME, ACMEStaging   bool
	ACMEEmail           string
	// OnDomainsChanged is passed to web.Config (not a flag): runServe
	// points it at the extra certificate manager's Nudge.
	OnDomainsChanged func()
	// SetInternal, when set, receives the internal listener's handler
	// (rspamd settings map; Dovecot auth policy only when the agent token
	// directory, and so the policy token, is configured); not a flag.
	SetInternal func(http.Handler)
	// SetGuard, when set, receives the guard (runServe runs its flusher).
	SetGuard func(*guard.Guard)
	// SetPolicy, when set, receives the send limiter and the Postfix
	// address allowed to ask it (runServe serves it on -policy).
	SetPolicy func(*policy.Limiter, netip.Addr)
	// BackupDir is the panel's backup volume (/data/backups): scheduled
	// backups go to its "scheduled" subdirectory; empty = off.
	BackupDir string
	// Proxy: the panel runs behind a reverse proxy (plain HTTP on one
	// listener; certificate via Cloudflare DNS-01 or placed by hand).
	Proxy bool
	// OnCertTokenChanged is passed to web.ProxyConfig (not a flag):
	// serve points it at the ACME managers' Nudge.
	OnCertTokenChanged func()
	// SetCertToken, when set, receives the source of the Cloudflare token
	// for the proxy-mode DNS-01 certificate (web.ProxyCertToken); not a flag.
	SetCertToken func(func() (string, error))
}

// scheduledDir is where the scheduled backups go ("" when off).
func scheduledDir(backupDir string) string {
	if strings.TrimSpace(backupDir) == "" {
		return ""
	}
	return filepath.Join(backupDir, "scheduled")
}

// agentDir is the agent volume (the token's directory; "" when off).
func agentDir(tokenPath string) string {
	if tokenPath == "" {
		return ""
	}
	return filepath.Dir(tokenPath)
}

// keyCheckSetting holds Seal(keyCheckPlain): proof that secret.key and
// panel.db belong together (both come back from the same backup).
const (
	keyCheckSetting = "key_check"
	keyCheckPlain   = "mailbaa-key-check"
)

// errKeyMismatch is the startup refusal when secret.key cannot open the
// panel DB's key check (Turkish for the admin, English for the logs).
var errKeyMismatch = errors.New("secret.key bu panel.db ile eşleşmiyor: panel başlatılmadı. Aynı yedekten gelen secret.key ve panel.db'yi birlikte geri yükleyin " +
	"(secret.key does not match panel.db: key_check cannot be opened; restore the secret.key that belongs to this panel.db)")

// ensureKeyCheck verifies key against the stored key check, creating it
// when absent (first start, or a panel DB from before the check existed).
func ensureKeyCheck(st *store.Store, key []byte) error {
	sealed, err := st.GetSetting(keyCheckSetting)
	switch {
	case err == nil:
		b, err := secret.Open(key, sealed)
		if err != nil || string(b) != keyCheckPlain {
			return errKeyMismatch
		}
		return nil
	case errors.Is(err, store.ErrNotFound):
		v, err := secret.Seal(key, []byte(keyCheckPlain))
		if err != nil {
			return err
		}
		return st.SetSetting(keyCheckSetting, v)
	default:
		return err
	}
}

// ipPrefix is MAILBAA_IP_PREFIX (first three octets of the compose
// network), defaulting to the compose default.
func ipPrefix() string {
	if v := strings.TrimSpace(os.Getenv("MAILBAA_IP_PREFIX")); v != "" {
		return v
	}
	return defaultIPPrefix
}

// prepare runs migrations, records the hostname, writes the DKIM files,
// ensures a (self-signed fallback) certificate exists and builds the panel
// handler. When no admin exists yet it writes the command that creates the
// first super admin to out. The returned func releases both databases.
func prepare(cfg serveConfig, out io.Writer) (http.Handler, *store.Store, func(), error) {
	if strings.TrimSpace(cfg.Hostname) == "" {
		return nil, nil, nil, errors.New("-hostname is required")
	}
	if strings.TrimSpace(cfg.CertsDir) == "" {
		return nil, nil, nil, errors.New("-certs-dir is required")
	}
	if err := os.MkdirAll(cfg.DKIMDir, 0o750); err != nil {
		return nil, nil, nil, err
	}
	if _, err := tlscert.EnsureSelfSigned(cfg.CertsDir, strings.TrimSpace(cfg.Hostname), time.Now()); err != nil {
		return nil, nil, nil, fmt.Errorf("self-signed certificate: %w", err)
	}
	if strings.TrimSpace(cfg.SecretKeyPath) == "" {
		return nil, nil, nil, errors.New("-secret-key is required")
	}
	secretKey, err := secret.LoadOrCreateKey(cfg.SecretKeyPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("secret key: %w", err)
	}
	if strings.TrimSpace(cfg.BackupDir) != "" {
		if err := os.MkdirAll(cfg.BackupDir, 0o700); err != nil {
			return nil, nil, nil, fmt.Errorf("backup directory: %w", err)
		}
	}
	prefix := ipPrefix()
	exempt, err := guard.ServiceExempt(prefix)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("MAILBAA_IP_PREFIX: %w", err)
	}
	var policyTok string
	if cfg.AgentTokenPath != "" {
		logf := func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }
		if err := agent.EnsureToken(cfg.AgentTokenPath, logf); err != nil {
			return nil, nil, nil, fmt.Errorf("agent token: %w", err)
		}
		dir := filepath.Dir(cfg.AgentTokenPath)
		for _, name := range []string{policyNonceFile, policyTokenFile} {
			if err := agent.EnsureToken(filepath.Join(dir, name), logf); err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		if policyTok, err = agent.ReadToken(filepath.Join(dir, policyTokenFile)); err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", policyTokenFile, err)
		}
	}
	st, closeDBs, err := openStore(cfg.DBPath, cfg.PanelDBPath)
	if err != nil {
		return nil, nil, nil, err
	}
	fail := func(err error) (http.Handler, *store.Store, func(), error) {
		closeDBs()
		return nil, nil, nil, err
	}
	if err := ensureKeyCheck(st, secretKey); err != nil {
		return fail(err)
	}
	if err := st.SetSetting("hostname", strings.TrimSpace(cfg.Hostname)); err != nil {
		return fail(err)
	}
	if err := dkim.WriteFiles(cfg.DKIMDir, st); err != nil {
		return fail(err)
	}
	var admins int
	if err := st.PanelDB.QueryRow(`SELECT count(*) FROM admins`).Scan(&admins); err != nil {
		return fail(err)
	}
	if admins == 0 {
		fmt.Fprintln(out, "no admin account yet; create the first super admin with:")
		io.WriteString(out, "  "+firstAdminHint+"\n")
	}
	if base := strings.TrimSpace(os.Getenv("MAILBAA_CF_API_BASE")); base != "" {
		// Test-only override: stored Cloudflare tokens are sent to this URL.
		fmt.Fprintf(out, "WARNING: MAILBAA_CF_API_BASE is set; Cloudflare API calls (and the stored API tokens) go to %s instead of api.cloudflare.com. Unset it outside tests.\n", base)
	}
	var agents web.Agents
	var relayFile string
	var sieveOpen web.SieveOpener
	if cfg.AgentTokenPath != "" {
		pw, err := ensureDovecotMaster(st, secretKey, filepath.Join(filepath.Dir(cfg.AgentTokenPath), dovecotMasterFile))
		if err != nil {
			return fail(fmt.Errorf("dovecot master password: %w", err))
		}
		// The panel logs in to Dovecot's ManageSieve as <user>*mailbaa-panel;
		// the server certificate must be the panel's own (pinned).
		d := &sieve.Dialer{Addr: "dovecot:4190", CertFile: filepath.Join(cfg.CertsDir, "fullchain.pem"),
			MasterUser: dovecotMasterUser, MasterPassword: pw, Separator: "*", Timeout: 10 * time.Second}
		sieveOpen = func(ctx context.Context, user string) (web.SieveConn, error) { return d.Open(ctx, user) }
	}
	if cfg.AgentTokenPath != "" {
		// Read by the Postfix agent (root); see agent.ApplyRelay.
		relayFile = filepath.Join(filepath.Dir(cfg.AgentTokenPath), "relay", "relay.json")
		if tok, err := agent.ReadToken(cfg.AgentTokenPath); err != nil {
			fmt.Fprintf(out, "WARNING: agent token unreadable, queue/logs/Maildir removal disabled: %v\n", err)
		} else {
			agents = web.Agents{Postfix: agent.NewClient("http://postfix:8700", tok), Dovecot: agent.NewClient("http://dovecot:8700", tok)}
		}
	}
	// The gateway and the service addresses are never blocked (Docker's
	// userland proxy shows every proxied client as the gateway).
	gateway := exempt[0].Addr() // ServiceExempt lists the gateway first
	g, err := guard.New(guard.Options{Store: guard.NewSQLStore(st.PanelDB), Exempt: exempt, Gateway: gateway,
		Logf: func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }})
	if err != nil {
		fmt.Fprintf(out, "WARNING: %v; starting without stored blocks\n", err)
	}
	h := web.New(web.Config{DB: st.DB, PanelDB: st.PanelDB, DKIMDir: cfg.DKIMDir, SecretKey: secretKey, SecureCookies: true,
		DefaultPublicIP:  os.Getenv("MAILBAA_PUBLIC_IP"),
		Resolver:         dnscheck.NewResolver(os.Getenv("MAILBAA_DNS_SERVER")),
		OnDomainsChanged: cfg.OnDomainsChanged, Agents: agents, Guard: g, RelayFile: relayFile, Sieve: sieveOpen,
		Backup: web.BackupConfig{Dir: scheduledDir(cfg.BackupDir), SecretKeyFile: cfg.SecretKeyPath, AgentDir: agentDir(cfg.AgentTokenPath)},
		Proxy:  web.ProxyConfig{Enabled: cfg.Proxy, CertsDir: cfg.CertsDir, OnCertTokenChanged: cfg.OnCertTokenChanged}})
	if cfg.SetCertToken != nil {
		cfg.SetCertToken(func() (string, error) { return web.ProxyCertToken(st, secretKey) })
	}
	if cfg.SetGuard != nil {
		cfg.SetGuard(g)
	}
	if cfg.SetPolicy != nil {
		logf := func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) }
		lim, err := policy.NewLimiter(policy.Options{Limit: policy.DomainLimit(st.DB), Store: policy.NewSQLStore(st.PanelDB), Logf: logf})
		if err != nil {
			fmt.Fprintf(out, "WARNING: %v; send limits start from zero\n", err)
		}
		cfg.SetPolicy(lim, netip.MustParseAddr(prefix+".30")) // postfix; validated by ServiceExempt
	}
	if cfg.SetInternal != nil {
		// Addresses validated by ServiceExempt.
		mux := http.NewServeMux()
		mux.Handle("/rspamd/settings", web.RspamdSettingsHandler(st, netip.MustParseAddr(prefix+".40")))
		if policyTok != "" {
			mux.Handle("/", web.PolicyHandler(g, netip.MustParseAddr(prefix+".10"), policyTok, nil))
		}
		cfg.SetInternal(mux)
	}
	return h, st, closeDBs, nil
}

// httpAutoconfigPaths are the only panel paths answered over plain HTTP:
// Thunderbird falls back to http://autoconfig.<domain>/... when HTTPS fails.
// Autodiscover and the Apple profile stay HTTPS-only.
var httpAutoconfigPaths = map[string]bool{
	"/mail/config-v1.1.xml":                        true,
	"/.well-known/autoconfig/mail/config-v1.1.xml": true,
}

// newHTTPRedirectHandler serves the plain-HTTP port: ACME HTTP-01 challenges
// go to challenge (when non-nil), GET/HEAD of the Thunderbird autoconfig
// paths to autoconfig (when non-nil), everything else is redirected with 308
// to HTTPS on the configured hostname. Neither the Host header nor the
// request-target's authority part is reflected into the redirect: only the
// path (defaulting to "/") and query are kept, so opaque targets such as
// "http:@evil.com/x" cannot change the destination host.
func newHTTPRedirectHandler(hostname string, challenge, autoconfig http.Handler) http.Handler {
	hostname = strings.TrimSpace(hostname)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if challenge != nil && strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			challenge.ServeHTTP(w, r)
			return
		}
		if autoconfig != nil && r.URL.Opaque == "" && httpAutoconfigPaths[r.URL.Path] &&
			(r.Method == http.MethodGet || r.Method == http.MethodHead) {
			autoconfig.ServeHTTP(w, r)
			return
		}
		path := r.URL.EscapedPath()
		if r.URL.Opaque != "" || !strings.HasPrefix(path, "/") {
			path = "/"
		}
		target := "https://" + hostname + path
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

// newExtraManager builds the certificate manager for autoconfig.<d> and
// autodiscover.<d> of every hosted domain, sharing mgr's ACME account and
// challenge handler.
func newExtraManager(certsDir string, st *store.Store, mgr *tlscert.Manager, r dnscheck.Resolver, logf func(string, ...any)) *tlscert.ExtraManager {
	return &tlscert.ExtraManager{
		Dir:     filepath.Join(certsDir, tlscert.ExtraDirName),
		Domains: st.HostedDomains,
		PublicIPs: func() ([]string, error) {
			v4, v6, err := web.PublicIPs(st, os.Getenv("MAILBAA_PUBLIC_IP"))
			if err != nil {
				return nil, err
			}
			var out []string
			for _, ip := range []string{v4, v6} {
				if ip != "" {
					out = append(out, ip)
				}
			}
			return out, nil
		},
		Resolver: r,
		ACME:     mgr,
		Logf:     logf,
	}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// dnsProviderFunc builds the proxy-mode DNS-01 provider for each ACME
// order from the chosen Cloudflare token (token is web.ProxyCertToken). No
// usable token chosen is tlscert.ErrNoDNSProvider (the manual files stay).
func dnsProviderFunc(token func() (string, error), newProvider func(token string) (challenge.Provider, error)) func() (challenge.Provider, error) {
	return func() (challenge.Provider, error) {
		if token == nil {
			return nil, tlscert.ErrNoDNSProvider
		}
		tok, err := token()
		if errors.Is(err, web.ErrNoProxyCertToken) {
			return nil, fmt.Errorf("%w: %v", tlscert.ErrNoDNSProvider, err)
		}
		if err != nil {
			return nil, err
		}
		return newProvider(tok)
	}
}

// newCloudflareProvider is lego's Cloudflare DNS provider configured with
// token only (no credentials from the environment, nothing logged). During
// an order it creates and removes the _acme-challenge TXT record and
// touches nothing else.
func newCloudflareProvider(token string) (challenge.Provider, error) {
	cfg := cloudflare.NewDefaultConfig()
	cfg.AuthToken = token
	cfg.AuthEmail, cfg.AuthKey, cfg.ZoneToken = "", "", ""
	p, err := cloudflare.NewDNSProviderConfig(cfg)
	if err != nil {
		// Never wrap: the message could quote the configuration.
		return nil, errors.New("cloudflare DNS-01 provider: invalid configuration")
	}
	return p, nil
}

const defaultProxyListen = "127.0.0.1:8080"

func runServe(args []string, stdout io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, args, stdout, nil)
}

// serve runs the panel until parent is cancelled. ready, when set, receives
// the bound listener addresses by name (http and https, or proxy; internal;
// policy) once every listener is bound (tests).
func serve(parent context.Context, args []string, stdout io.Writer, ready func(map[string]string)) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var cfg serveConfig
	fs.StringVar(&cfg.DBPath, "db", defaultDB, "mail database path (shared with Postfix/Dovecot)")
	fs.StringVar(&cfg.PanelDBPath, "panel-db", defaultPanelDB, "panel-only database path")
	fs.StringVar(&cfg.SecretKeyPath, "secret-key", defaultSecretKey, "AES-256 key file for stored API tokens (created on first start)")
	fs.StringVar(&cfg.AgentTokenPath, "agent-token", defaultAgentTok, "mailbaa-agent bearer token file (created on first start; empty = none)")
	fs.StringVar(&cfg.DKIMDir, "dkim-dir", "/data/dkim", "DKIM key directory")
	fs.StringVar(&cfg.CertsDir, "certs-dir", "/data/certs", "certificate directory (fullchain.pem, privkey.pem)")
	fs.StringVar(&cfg.BackupDir, "backup-dir", "", "backup volume (scheduled backups go to <dir>/scheduled); empty = off")
	fs.StringVar(&cfg.HTTPAddr, "http", ":80", "HTTP listen address (ACME challenges + redirect to HTTPS); unused with -proxy")
	fs.StringVar(&cfg.HTTPSAddr, "https", ":443", "HTTPS listen address (panel); unused with -proxy")
	internalAddr := fs.String("internal", ":8081", "internal listen address (Dovecot auth policy, rspamd settings map; never publish it); empty = off")
	policyAddr := fs.String("policy", ":10031", "Postfix policy (send limit) listen address; answers only Postfix's fixed address; never publish it; empty = off")
	fs.StringVar(&cfg.Hostname, "hostname", "", "mail server hostname (required)")
	fs.BoolVar(&cfg.ACME, "acme", true, "obtain and renew a Let's Encrypt certificate (HTTP-01; with -proxy DNS-01 with the Cloudflare token chosen in Settings)")
	fs.StringVar(&cfg.ACMEEmail, "acme-email", "", "ACME account contact email (optional)")
	fs.BoolVar(&cfg.ACMEStaging, "acme-staging", false, "use the Let's Encrypt staging directory")
	fs.BoolVar(&cfg.Proxy, "proxy", false, "proxy mode: serve the panel over plain HTTP on -listen behind a reverse proxy (no :80/:443)")
	listen := fs.String("listen", "", "proxy mode listen address (default "+defaultProxyListen+")")
	trustedFlag := fs.String("trusted-proxy", "", "proxy mode: CIDRs whose X-Forwarded-For is believed (default: the compose gateway <MAILBAA_IP_PREFIX>.1/32)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var trusted []netip.Prefix
	if cfg.Proxy {
		if *listen == "" {
			*listen = defaultProxyListen
		}
		v := *trustedFlag
		if strings.TrimSpace(v) == "" {
			// The host's reverse proxy reaches the published port through
			// the compose network gateway.
			v = ipPrefix() + ".1/32"
		}
		var err error
		if trusted, err = web.ParseTrustedProxies(v); err != nil {
			fmt.Fprintln(stdout, "error: -trusted-proxy:", err)
			return 2
		}
	}
	// extra and mgr are set below (they need the store) before any request
	// is served; both Nudges are safe on nil.
	var extra *tlscert.ExtraManager
	var mgr *tlscert.Manager
	cfg.OnDomainsChanged = func() { extra.Nudge() }
	cfg.OnCertTokenChanged = func() { mgr.Nudge() }
	var certTok func() (string, error)
	cfg.SetCertToken = func(f func() (string, error)) { certTok = f }
	var internalH http.Handler
	cfg.SetInternal = func(h http.Handler) { internalH = h }
	var g *guard.Guard
	cfg.SetGuard = func(x *guard.Guard) { g = x }
	var lim *policy.Limiter
	var postfixAddr netip.Addr
	cfg.SetPolicy = func(l *policy.Limiter, a netip.Addr) { lim, postfixAddr = l, a }
	h, st, closeDB, err := prepare(cfg, stdout)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer closeDB()
	hostname := strings.TrimSpace(cfg.Hostname)

	logf := func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) }
	var challenge http.Handler
	if cfg.ACME {
		mgr = &tlscert.Manager{
			Dir: cfg.CertsDir, Hostname: hostname, Email: cfg.ACMEEmail, Staging: cfg.ACMEStaging,
			Logf: logf,
		}
		if cfg.Proxy {
			// Port 80 belongs to the reverse proxy: DNS-01 only, no challenge
			// handler. No autoconfig/autodiscover certificates either: the
			// panel serves no TLS here; those names are the proxy's job.
			mgr.DNSProvider = dnsProviderFunc(certTok, newCloudflareProvider)
		} else {
			challenge = mgr.ChallengeHandler()
			extra = newExtraManager(cfg.CertsDir, st, mgr, dnscheck.NewResolver(os.Getenv("MAILBAA_DNS_SERVER")), logf)
		}
	}

	// Bind every port before serving so bind errors surface immediately and
	// :80 is reachable before the first ACME order starts.
	type listener struct {
		name   string
		srv    *http.Server
		ln     net.Listener
		useTLS bool
	}
	var lns []listener
	closeAll := func() {
		for _, l := range lns {
			l.ln.Close()
		}
	}
	bind := func(name, addr string, srv *http.Server, useTLS bool) bool {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			fmt.Fprintln(stdout, "error:", err)
			return false
		}
		lns = append(lns, listener{name, srv, ln, useTLS})
		return true
	}
	if cfg.Proxy {
		// Plain HTTP for the reverse proxy, which terminates TLS. What the
		// proxy received over plain HTTP (X-Forwarded-Proto: http) gets the
		// same treatment as our own :80: the Thunderbird autoconfig paths,
		// otherwise a redirect to https://<hostname>.
		ph := web.ProxyHeaders(h, web.ProxyOptions{Trusted: trusted, Logf: logf,
			Plain: newHTTPRedirectHandler(hostname, nil, web.AutoconfigHandler(st))})
		if !bind("proxy", *listen, newServer(ph), false) {
			return 1
		}
	} else {
		httpSrv := newServer(newHTTPRedirectHandler(hostname, challenge, web.AutoconfigHandler(st)))
		httpsSrv := newServer(h)
		certSrc := tlscert.NewCertSource(cfg.CertsDir)
		if extra != nil {
			extra.Source = certSrc
		}
		httpsSrv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certSrc.GetCertificate,
		}
		if !bind("http", cfg.HTTPAddr, httpSrv, false) || !bind("https", cfg.HTTPSAddr, httpsSrv, true) {
			return 1
		}
	}
	if *internalAddr != "" && internalH != nil {
		if !bind("internal", *internalAddr, newServer(internalH), false) {
			return 1
		}
	} else {
		fmt.Fprintln(stdout, "WARNING: internal listener off; Dovecot auth policy (brute-force protection for mail logins) and the per-domain spam action unavailable")
	}

	var policySrv *policy.Server
	var policyLn net.Listener
	if *policyAddr != "" && lim != nil {
		if policyLn, err = net.Listen("tcp", *policyAddr); err != nil {
			closeAll()
			fmt.Fprintln(stdout, "error:", err)
			return 1
		}
		policySrv = &policy.Server{Limiter: lim, Allowed: func(a netip.Addr) bool { return a == postfixAddr }, Logf: logf}
	} else {
		fmt.Fprintln(stdout, "WARNING: policy listener off; hourly send limits are not enforced")
	}

	ctx, stop := context.WithCancel(parent)
	defer stop()
	errc := make(chan error, len(lns)+1)
	bound := map[string]string{}
	for _, l := range lns {
		bound[l.name] = l.ln.Addr().String()
		if l.useTLS {
			go func() { errc <- l.srv.ServeTLS(l.ln, "", "") }()
		} else {
			go func() { errc <- l.srv.Serve(l.ln) }()
		}
	}
	if _, ok := bound["internal"]; ok {
		fmt.Fprintf(stdout, "internal listener on %s (auth policy, rspamd settings)\n", *internalAddr)
	}
	limDone, limStop := make(chan struct{}), make(chan struct{})
	if policySrv != nil {
		bound["policy"] = policyLn.Addr().String()
		go func() { errc <- policySrv.Serve(policyLn) }()
		fmt.Fprintf(stdout, "policy listener on %s (send limit; only %s)\n", *policyAddr, postfixAddr)
		// Counters reach the panel DB once a minute, and once more at
		// shutdown after the policy server stopped answering.
		go func() { lim.Run(limStop); close(limDone) }()
	} else {
		close(limDone)
	}
	if cfg.Proxy {
		fmt.Fprintf(stdout, "panel listening on %s (proxy mode, plain HTTP; X-Forwarded-For trusted from %s)\n", bound["proxy"], web.FormatPrefixes(trusted))
		if !cfg.ACME {
			fmt.Fprintf(stdout, "WARNING: proxy mode with ACME off: Postfix/Dovecot use the certificate files in %s as they are\n", cfg.CertsDir)
		}
	} else {
		fmt.Fprintf(stdout, "panel listening on %s (https), %s (http)\n", cfg.HTTPSAddr, cfg.HTTPAddr)
	}
	if ready != nil {
		ready(bound)
	}
	if mgr != nil {
		go mgr.Run(ctx)
	}
	if ws, ok := h.(*web.Server); ok {
		go syncRelay(ctx, ws, logf)
		// Daily scheduled backups (settings on /settings/backup).
		go ws.RunBackupScheduler(ctx)
	}
	// Failure counts reach the panel DB once a minute (blocks at once).
	guardDone := make(chan struct{})
	go func() { g.Run(ctx); close(guardDone) }()
	if extra != nil {
		// Give the main certificate's first order a head start; orders are
		// serialized by the Manager anyway.
		go func() {
			t := time.NewTimer(time.Minute)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			extra.Run(ctx)
		}()
	}

	code := 0
	select {
	case err := <-errc:
		fmt.Fprintln(stdout, "error:", err)
		code = 1
	case <-ctx.Done():
	}
	stop() // also stops the ACME renewal loop
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	shutErr := make(chan error, len(lns))
	for _, l := range lns {
		go func() { shutErr <- l.srv.Shutdown(shutCtx) }()
	}
	for range lns {
		if err := <-shutErr; err != nil {
			fmt.Fprintln(stdout, "error: shutdown:", err)
			code = 1
		}
	}
	if policySrv != nil {
		policySrv.Close() // no request may count after the final flush
	}
	close(limStop)
	<-guardDone // final flush of the failure counts
	<-limDone   // final flush of the send counters
	return code
}

// syncRelay makes Postfix match the relay settings in the panel DB (after a
// restore the agent volume's relay.json may be older). Best effort: the
// Postfix agent may start after the panel, so it is retried for a while.
func syncRelay(ctx context.Context, ws *web.Server, logf func(string, ...any)) {
	for i := 0; i < 12; i++ {
		err := ws.SyncRelay(ctx)
		if err == nil {
			return
		}
		if i == 0 || i == 11 {
			logf("relay: syncing Postfix with the stored settings: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// runGuard is the brute-force guard CLI: `mailbaa guard list` and
// `mailbaa guard unblock <ip|login|all>`. It talks to the running panel's
// internal listener on loopback with the auth policy token, so in Docker:
// docker compose exec panel mailbaa guard unblock 203.0.113.7
func runGuard(args []string, stdout io.Writer) int {
	const guardUsage = "usage: mailbaa guard list | mailbaa guard unblock <ip|login|all> [-url http://127.0.0.1:8081] [-token-file /data/agent/policy_token]"
	if len(args) == 0 || (args[0] != "list" && args[0] != "unblock") {
		fmt.Fprintln(stdout, guardUsage)
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("guard "+sub, flag.ContinueOnError)
	fs.SetOutput(stdout)
	base := fs.String("url", "http://127.0.0.1:8081", "panel internal listener")
	tokenFile := fs.String("token-file", filepath.Join(filepath.Dir(defaultAgentTok), policyTokenFile), "auth policy token file")
	rest := args[1:]
	var target string
	if sub == "unblock" {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			fmt.Fprintln(stdout, guardUsage)
			return 2
		}
		target, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stdout, guardUsage)
		return 2
	}
	tok, err := agent.ReadToken(*tokenFile)
	if err != nil {
		fmt.Fprintln(stdout, "error: token:", err)
		return 1
	}
	var req *http.Request
	if sub == "list" {
		req, err = http.NewRequest("GET", strings.TrimRight(*base, "/")+"/internal/guard/list", nil)
	} else {
		req, err = http.NewRequest("POST", strings.TrimRight(*base, "/")+"/internal/guard/unblock",
			strings.NewReader(url.Values{"target": {target}}.Encode()))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintln(stdout, "error: panel not reachable:", err)
		return 1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stdout, "error: panel answered %d: %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	if sub == "unblock" {
		var out struct{ Removed int }
		if err := json.Unmarshal(body, &out); err != nil {
			fmt.Fprintln(stdout, "error: bad answer:", err)
			return 1
		}
		fmt.Fprintf(stdout, "unblocked %s (%d records removed)\n", target, out.Removed)
		return 0
	}
	var rows []struct {
		Bucket, IP      string
		Until           time.Time
		Failures, Level int
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		fmt.Fprintln(stdout, "error: bad answer:", err)
		return 1
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "no active blocks")
		return 0
	}
	for _, r := range rows {
		fmt.Fprintf(stdout, "%-8s %-40s until %s  failures=%d level=%d\n", r.Bucket, r.IP, r.Until.UTC().Format(time.RFC3339), r.Failures, r.Level)
	}
	return 0
}

// runAgentPing sends one GET to a mailbaa-agent (/queue for postfix,
// /quota for dovecot, or -path) and prints the HTTP status code, then with
// -body the response body. It exits 0 when the
// agent answered (whatever the status), 1 when it could not be reached.
func runAgentPing(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("agent-ping", flag.ContinueOnError)
	fs.SetOutput(stdout)
	role := fs.String("role", "", "postfix or dovecot")
	base := fs.String("url", "", "agent base URL (default http://<role>:8700)")
	tokenFile := fs.String("token-file", defaultAgentTok, "agent token file")
	noToken := fs.Bool("no-token", false, "send no Authorization header")
	pathFlag := fs.String("path", "", "request path and query (default /queue or /quota)")
	showBody := fs.Bool("body", false, "print the response body after the status")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := map[string]string{"postfix": "/queue", "dovecot": "/quota"}[*role]
	if path == "" {
		fmt.Fprintln(stdout, "error: -role must be postfix or dovecot")
		return 2
	}
	if *pathFlag != "" {
		if !strings.HasPrefix(*pathFlag, "/") {
			fmt.Fprintln(stdout, "error: -path must start with /")
			return 2
		}
		path = *pathFlag
	}
	if *base == "" {
		*base = "http://" + *role + ":8700"
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(*base, "/")+path, nil)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 2
	}
	if !*noToken {
		tok, err := agent.ReadToken(*tokenFile)
		if err != nil {
			fmt.Fprintln(stdout, "error:", err)
			return 1
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: agent.ClientTimeout}).Do(req)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer resp.Body.Close()
	fmt.Fprintln(stdout, resp.StatusCode)
	if *showBody {
		io.Copy(stdout, io.LimitReader(resp.Body, 1<<20))
	}
	return 0
}
