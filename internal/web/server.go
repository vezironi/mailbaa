// Package web is the admin panel HTTP layer: sessions, CSRF, templates and
// handlers. Feature handlers live in handlers_*.go files and register their
// routes in (*Server).routes.
package web

import (
	"bytes"
	"database/sql"
	"embed"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"mailbaa/internal/authz"
	"mailbaa/internal/cloudflare"
	"mailbaa/internal/dnscheck"
	"mailbaa/internal/guard"
	"mailbaa/internal/i18n"
	"mailbaa/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Config configures the panel.
type Config struct {
	DB            *sql.DB // shared mail DB (domains, mailboxes, aliases)
	PanelDB       *sql.DB // panel-only DB (admins, sessions, settings, secrets)
	DKIMDir       string
	SecretKey     []byte // AES-256 key sealing stored API tokens
	SecureCookies bool
	Now           func() time.Time // defaults to time.Now
	// NewCF builds a DNS provider client for an API token; defaults to the
	// Cloudflare client. Tests inject a fake.
	NewCF func(token string) dnsProvider
	// Log receives one line per applied DNS change; defaults to stdout.
	Log io.Writer
	// DefaultPublicIP is the server's public IP(s) (MAILBAA_PUBLIC_IP), used
	// while the public_ipv4/public_ipv6 settings were never saved.
	DefaultPublicIP string
	// Resolver and Dialer are used by the DNS health check; they default to
	// the system resolver and a plain net.Dialer.
	Resolver dnscheck.Resolver
	Dialer   dnscheck.Dialer
	// OnDomainsChanged, when set, is called after a change that can make
	// new autoconfig/autodiscover names resolvable: a domain created or
	// re-activated, a domain alias created, a DNS wizard apply that wrote
	// at least one record. It must not block (the certificate manager's
	// Nudge).
	OnDomainsChanged func()
	// Agents are the mailbaa-agent clients (queue, logs, quota, Maildir
	// removal); a nil agent makes its pages show "unavailable".
	Agents Agents
	// Guard is the brute-force guard shared with the Dovecot auth policy
	// endpoint (PolicyHandler); nil builds one on PanelDB with no exempt
	// addresses. The stored allowlist (setting guard_allowlist) is loaded
	// into it by New.
	Guard *guard.Guard
	// RelayFile is where the relay settings are written for the Postfix
	// agent (/data/agent/relay/relay.json); empty = not written.
	RelayFile string
	// Sleep delays answers to exempt clients over the failure threshold;
	// defaults to time.Sleep (tests record instead).
	Sleep func(time.Duration)
	// Sieve opens ManageSieve sessions for the self-service vacation
	// auto-reply (/me); nil shows it as unavailable.
	Sieve SieveOpener
	// Backup configures the scheduled local backups (handlers_backup.go).
	Backup BackupConfig
	// Proxy is set in proxy mode (proxy.go).
	Proxy ProxyConfig
}

// Server is the panel HTTP handler.
type Server struct {
	cfg   Config
	store *store.Store
	now   func() time.Time
	root  *http.ServeMux // public routes; everything else falls through to app
	app   *http.ServeMux // routes that require a session (and CSRF on unsafe methods)
	tmpl  map[string]*template.Template
	// guard counts failed logins (bucket "login"), API key lookups ("api")
	// and, via Dovecot, mail logins ("mail") per client.
	guard *guard.Guard
	sleep func(time.Duration)

	applyMu  sync.Mutex
	applying map[string]bool // DNS apply in progress, by target key
	// checkMinBudget is the time an apply must have left to run the
	// domain check after it (tests raise it to force the skip).
	checkMinBudget time.Duration
	logMu          sync.Mutex
	backupMu       sync.Mutex // one backup archive at a time
}

// New builds the panel handler. It panics if the embedded templates are
// invalid (a build-time defect, not a runtime condition).
func New(cfg Config) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewCF == nil {
		cfg.NewCF = func(token string) dnsProvider { return cloudflare.New(token) }
	}
	if cfg.Log == nil {
		cfg.Log = os.Stdout
	}
	if cfg.Resolver == nil {
		cfg.Resolver = dnscheck.NewResolver("")
	}
	if cfg.Dialer == nil {
		cfg.Dialer = &net.Dialer{}
	}
	if cfg.Sleep == nil {
		cfg.Sleep = time.Sleep
	}
	if cfg.Guard == nil {
		g, err := guard.New(guard.Options{Store: guard.NewSQLStore(cfg.PanelDB)})
		if err != nil {
			log.Printf("web: %v", err)
		}
		cfg.Guard = g
	}
	s := &Server{
		cfg:      cfg,
		store:    store.New(cfg.DB, cfg.PanelDB),
		now:      cfg.Now,
		root:     http.NewServeMux(),
		app:      http.NewServeMux(),
		guard:    cfg.Guard,
		sleep:    cfg.Sleep,
		applying: map[string]bool{},

		checkMinBudget: 15 * time.Second,
	}
	s.tmpl = mustParseTemplates()
	s.loadAllowlist()
	s.routes()
	return s
}

// routes registers every route. Public routes go on s.root; authenticated
// ones on s.app (session + CSRF are enforced by the wrapper for all of them).
func (s *Server) routes() {
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	s.root.HandleFunc("GET /login", s.handleLoginForm)
	s.root.HandleFunc("POST /login", s.handleLogin)
	// Second login step for admins with 2FA (handlers_2fa.go); the half
	// session is not a session, so these are public routes.
	s.root.HandleFunc("GET /login/2fa", s.handleLogin2FAForm)
	s.root.HandleFunc("POST /login/2fa", s.handleLogin2FA)
	// JSON API: bearer API keys only, no cookies, no CSRF (api.go).
	api := s.apiRoutes()
	s.root.Handle("/api/v1/", api)
	s.root.Handle("/api/v1", api)
	s.root.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	// Client auto-configuration (handlers_autoconfig.go); the handler itself
	// answers 405 for wrong methods.
	ac := AutoconfigHandler(s.store)
	for _, p := range autoconfigPaths {
		s.root.Handle(p, ac)
	}
	// Self-service for mailbox users: own login, own session kind and
	// cookie (handlers_me.go).
	s.meRoutes()
	s.root.Handle("/", s.withSession(s.enforce2FA(s.requireCSRF(s.app))))

	s.app.HandleFunc("POST /logout", s.handleLogout)

	// Domains, mailboxes, aliases (handlers_*.go). Every handler checks the
	// principal's domain scope itself; see handlers_common.go.
	s.app.HandleFunc("GET /{$}", s.handleOverview)
	s.app.HandleFunc("GET /domains", s.handleDomains)
	s.app.HandleFunc("GET /domains/new", s.handleDomainNew)
	s.app.HandleFunc("POST /domains", s.handleDomainCreate)
	s.app.HandleFunc("GET /domains/{id}", s.handleDomain)
	s.app.HandleFunc("POST /domains/{id}", s.handleDomainUpdate)
	s.app.HandleFunc("POST /domains/{id}/delete", s.handleDomainDelete)
	// DKIM key rotation (handlers_dkim.go).
	s.app.HandleFunc("POST /domains/{id}/dkim/create", s.handleDKIMCreate)
	s.app.HandleFunc("POST /domains/{id}/dkim/rotate", s.handleDKIMRotate)
	s.app.HandleFunc("POST /domains/{id}/dkim/activate", s.handleDKIMActivate)
	s.app.HandleFunc("POST /domains/{id}/dkim/cleanup", s.handleDKIMCleanup)
	s.app.HandleFunc("POST /domains/{id}/mailboxes", s.handleMailboxCreate)
	s.app.HandleFunc("GET /mailboxes/{id}", s.handleMailbox)
	s.app.HandleFunc("POST /mailboxes/{id}", s.handleMailboxUpdate)
	s.app.HandleFunc("POST /mailboxes/{id}/password", s.handleMailboxPassword)
	s.app.HandleFunc("POST /mailboxes/{id}/forwarding", s.handleMailboxForwarding)
	s.app.HandleFunc("POST /mailboxes/{id}/delete", s.handleMailboxDelete)
	s.app.HandleFunc("POST /domains/{id}/aliases", s.handleAliasCreate)
	s.app.HandleFunc("POST /aliases/{id}/delete", s.handleAliasDelete)
	s.app.HandleFunc("POST /domains/{id}/domain-aliases", s.handleDomainAliasCreate)
	s.app.HandleFunc("POST /domain-aliases/{id}/delete", s.handleDomainAliasDelete)
	s.app.HandleFunc("GET /admins", s.handleAdmins)
	s.app.HandleFunc("POST /admins", s.handleAdminCreate)
	s.app.HandleFunc("POST /admins/{id}", s.handleAdminUpdate)
	s.app.HandleFunc("POST /admins/{id}/password", s.handleAdminPassword)
	s.app.HandleFunc("POST /admins/{id}/delete", s.handleAdminDelete)
	s.app.HandleFunc("POST /admins/{id}/2fa/reset", s.handleAdmin2FAReset)

	// Own account: password, 2FA, API keys (handlers_apikeys.go,
	// handlers_2fa.go).
	s.app.HandleFunc("GET /account", s.handleAccount)
	s.app.HandleFunc("POST /account/password", s.handleAccountPassword)
	s.app.HandleFunc("GET /account/2fa", s.handleAccount2FA)
	s.app.HandleFunc("POST /account/2fa/enable", s.handleAccount2FAEnable)
	s.app.HandleFunc("POST /account/2fa/disable", s.handleAccount2FADisable)
	s.app.HandleFunc("POST /account/2fa/recovery", s.handleAccount2FARecovery)
	s.app.HandleFunc("POST /account/apikeys", s.handleAPIKeyCreate)
	s.app.HandleFunc("POST /account/apikeys/{id}/delete", s.handleAPIKeyDelete)

	// Cloudflare tokens and the DNS wizard (handlers_cftokens.go,
	// handlers_dns.go, handlers_settings.go).
	s.app.HandleFunc("GET /cloudflare/tokens", s.handleCFTokens)
	s.app.HandleFunc("POST /cloudflare/tokens", s.handleCFTokenCreate)
	s.app.HandleFunc("POST /cloudflare/tokens/{id}/delete", s.handleCFTokenDelete)
	s.app.HandleFunc("GET /domains/{id}/dns", s.handleDomainDNS)
	s.app.HandleFunc("POST /domains/{id}/dns/preview", s.handleDomainDNSPreview)
	s.app.HandleFunc("POST /domains/{id}/dns/apply", s.handleDomainDNSApply)
	s.app.HandleFunc("POST /domains/{id}/dns/check", s.handleDomainDNSCheck)
	s.app.HandleFunc("GET /settings", s.handleSettings)
	s.app.HandleFunc("POST /settings", s.handleSettingsSave)
	s.app.HandleFunc("POST /settings/2fa", s.handleSettings2FA)
	s.app.HandleFunc("POST /settings/dns/preview", s.handleServerDNSPreview)
	s.app.HandleFunc("POST /settings/dns/apply", s.handleServerDNSApply)
	s.app.HandleFunc("POST /settings/dns/check", s.handleServerDNSCheck)
	// Proxy mode: Cloudflare token for the DNS-01 certificate (proxy.go).
	s.app.HandleFunc("POST /settings/proxy-cert", s.handleProxyCert)
	// Smarthost relay (handlers_relay.go).
	s.app.HandleFunc("GET /settings/relay", s.handleRelay)
	s.app.HandleFunc("POST /settings/relay", s.handleRelaySave)
	// Scheduled local backups (handlers_backup.go).
	s.app.HandleFunc("GET /settings/backup", s.handleBackup)
	s.app.HandleFunc("POST /settings/backup", s.handleBackupSave)
	s.app.HandleFunc("POST /settings/backup/run", s.handleBackupRun)

	// Mail queue, logs and resources, super admins only (handlers_ops.go).
	s.app.HandleFunc("GET /queue", s.handleQueue)
	s.app.HandleFunc("POST /queue/flush", s.handleQueueFlush)
	s.app.HandleFunc("POST /queue/{id}/delete", s.handleQueueDelete)
	s.app.HandleFunc("POST /queue/{id}/requeue", s.handleQueueRequeue)
	s.app.HandleFunc("GET /logs", s.handleLogs)
	s.app.HandleFunc("GET /resources", s.handleResources)

	// Brute-force guard: blocks and allowlist, super admins only
	// (handlers_guard.go).
	s.app.HandleFunc("GET /security", s.handleSecurity)
	s.app.HandleFunc("POST /security/unblock", s.handleSecurityUnblock)
	s.app.HandleFunc("POST /security/allowlist", s.handleSecurityAllowlist)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
	s.root.ServeHTTP(w, r)
}

func mustParseTemplates() map[string]*template.Template {
	funcs := template.FuncMap{"t": i18n.T, "mib": mib, "uaddr": uaddr, "size": humanSize,
		"kib": func(b int64) int64 { return (b + 1023) >> 10 }}
	pages, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		panic(err)
	}
	out := map[string]*template.Template{}
	for _, p := range pages {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "templates/"), ".html")
		if name == "layout" {
			continue
		}
		t := template.Must(template.New(name).Funcs(funcs).ParseFS(templateFS, "templates/layout.html", p))
		out[name] = t
	}
	return out
}

// pageData is the value every template receives. Handler-specific data is
// in .Data; templates translate with {{t .Lang "key"}}.
type pageData struct {
	Lang      string
	CSRF      string
	LoggedIn  bool
	Username  string
	Principal authz.Principal
	// Me is the mailbox address of a self-service (/me) session.
	Me string
	// CertWarn is the i18n key of the proxy-mode certificate warning (super
	// admins only), "" when there is none.
	CertWarn string
	// Nav is the key of the active menu item (navKey), "" for pages
	// outside the menu (login).
	Nav  string
	Data any
}

// navByTemplate maps a template name to its menu item; navKey applies the
// few path-dependent exceptions.
var navByTemplate = map[string]string{
	"overview": "overview", "domains": "domains", "domain": "domains", "domain_new": "domains", "mailbox": "domains",
	"dns": "domains", "dns_preview": "domains", "dns_result": "domains",
	"queue": "queue", "logs": "logs", "resources": "resources", "security": "security",
	"admins": "admins", "cftokens": "cloudflare",
	"settings": "settings", "relay": "settings", "backup": "backup",
	"account": "account", "account_2fa": "account", "me": "me",
}

// navKey is the active menu item for template name rendered at path: the
// home page is the overview, and the DNS wizard run from Settings (server
// records) belongs to Settings.
func navKey(name, path string) string {
	switch {
	case path == "/":
		return "overview"
	case strings.HasPrefix(path, "/settings"):
		if name == "backup" {
			return "backup"
		}
		return "settings"
	}
	return navByTemplate[name]
}

// langFrom returns the UI language for the request (only "tr" for now).
func langFrom(r *http.Request) string { return i18n.Default }

// domainsChanged runs Config.OnDomainsChanged when it is set.
func (s *Server) domainsChanged() {
	if s.cfg.OnDomainsChanged != nil {
		s.cfg.OnDomainsChanged()
	}
}

// render executes templates/<name>.html inside the layout with status.
// Lang, CSRF token and the session's principal are injected automatically.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	t, ok := s.tmpl[name]
	if !ok {
		log.Printf("web: unknown template %q", name)
		s.httpError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	pd := pageData{Lang: langFrom(r), CSRF: csrfToken(r), Nav: navKey(name, r.URL.Path), Data: data}
	if sc := sessionFrom(r); sc != nil {
		pd.LoggedIn = true
		pd.Username = sc.admin.Username
		pd.Principal = sc.principal
		// The overview shows the warning in its own alerts card.
		if pd.Principal.IsSuper() && strings.HasPrefix(r.URL.Path, "/settings") {
			pd.CertWarn = s.proxyCertWarning()
		}
	}
	if mc := meFrom(r); mc != nil {
		pd.Me = mc.mailbox.Address
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", pd); err != nil {
		log.Printf("web: render %s: %v", name, err)
		s.httpError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// httpError writes a translated plain-text error.
func (s *Server) httpError(w http.ResponseWriter, r *http.Request, status int, key string) {
	http.Error(w, i18n.T(langFrom(r), key), status)
}

// serverError logs err and responds 500.
func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("web: %s %s: %v", r.Method, r.URL.Path, err)
	s.httpError(w, r, http.StatusInternalServerError, "error.internal")
}
