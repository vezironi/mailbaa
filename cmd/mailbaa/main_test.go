package main

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/db"
	"mailbaa/internal/guard"
	"mailbaa/internal/store"
	"mailbaa/internal/web"
)

// openTestStore opens both databases (already migrated by the CLI).
func openTestStore(t *testing.T, mailPath, panelPath string) *store.Store {
	t.Helper()
	d, err := db.Open(mailPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	p, err := db.OpenPanel(panelPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return store.New(d, p)
}

func TestRunMigrate(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	p, pp := filepath.Join(dir, "m.db"), filepath.Join(dir, "panel", "p.db")
	if code := run([]string{"migrate", "-db", p, "-panel-db", pp}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	st := openTestStore(t, p, pp)
	var n int
	if err := st.DB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='domains'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("mail DB not migrated: %d %v", n, err)
	}
	if err := st.PanelDB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='admins'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("panel DB not migrated: %d %v", n, err)
	}
	if code := run([]string{"bogus"}, strings.NewReader(""), &out); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestCLICreateAdmin(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	p, pp := filepath.Join(dir, "a.db"), filepath.Join(dir, "p.db")
	code := run([]string{"admin", "create", "-db", p, "-panel-db", pp, "-username", "Root", "-password-stdin", "-role", "super"},
		strings.NewReader("password123\r\n"), &out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if _, err := openTestStore(t, p, pp).CheckAdminLogin("root", "password123"); err != nil {
		t.Fatal(err)
	}
	// Duplicate and short password fail.
	if code := run([]string{"admin", "create", "-db", p, "-panel-db", pp, "-username", "root", "-password-stdin", "-role", "super"},
		strings.NewReader("password123\n"), &out); code == 0 {
		t.Fatal("duplicate accepted")
	}
	if code := run([]string{"admin", "create", "-db", p, "-panel-db", pp, "-username", "x", "-password-stdin", "-role", "super"},
		strings.NewReader("short\n"), &out); code == 0 {
		t.Fatal("short password accepted")
	}
}

func TestCLICreateDomainAdminWithDomains(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	p, pp := filepath.Join(dir, "a.db"), filepath.Join(dir, "p.db")
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	dom, err := st.CreateDomain(store.Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	code := run([]string{"admin", "create", "-db", p, "-panel-db", pp, "-username", "da", "-password-stdin", "-role", "domain", "-domains", strconv.FormatInt(dom.ID, 10)},
		strings.NewReader("password123\n"), &out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	a, err := openTestStore(t, p, pp).GetAdminByUsername("da")
	if err != nil || len(a.DomainIDs) != 1 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestPrepareServe(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	h, _, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if h == nil {
		t.Fatal("nil handler")
	}
	if v, _ := openTestStore(t, cfg.DBPath, cfg.PanelDBPath).GetSetting("hostname"); v != "mail.example.com" {
		t.Fatalf("hostname = %q", v)
	}
	if _, err := os.Stat(cfg.DKIMDir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		if _, err := os.Stat(filepath.Join(cfg.CertsDir, name)); err != nil {
			t.Fatalf("self-signed %s not created: %v", name, err)
		}
	}
	if _, _, _, err := prepare(serveConfig{DBPath: cfg.DBPath, PanelDBPath: cfg.PanelDBPath, SecretKeyPath: cfg.SecretKeyPath, DKIMDir: cfg.DKIMDir}, io.Discard); err == nil {
		t.Fatal("empty hostname accepted")
	}
}

func TestPrepareFirstAdminHint(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	const hint = "printf '%s\\n' 'PASSWORD' | docker compose exec -T panel mailbaa admin create -username admin -password-stdin -role super"
	var out bytes.Buffer
	_, _, closeFn, err := prepare(cfg, &out)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if !strings.Contains(out.String(), hint) {
		t.Fatalf("no first-admin hint on empty DB:\n%s", out.String())
	}

	var created bytes.Buffer
	if code := run([]string{"admin", "create", "-db", cfg.DBPath, "-panel-db", cfg.PanelDBPath, "-username", "admin", "-password-stdin", "-role", "super"},
		strings.NewReader("password123\n"), &created); code != 0 {
		t.Fatalf("admin create: %d %s", code, created.String())
	}
	out.Reset()
	_, _, closeFn, err = prepare(cfg, &out)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if strings.Contains(out.String(), "admin create") {
		t.Fatalf("hint printed although an admin exists:\n%s", out.String())
	}
}

func TestHTTPRedirectHandler(t *testing.T) {
	var gotPath string
	challenge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Write([]byte("keyauth"))
	})
	h := newHTTPRedirectHandler("mail.example.com", challenge, nil)

	req := httptest.NewRequest(http.MethodGet, "http://evil.com/path?x=1", nil)
	req.Host = "evil.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://mail.example.com/path?x=1" {
		t.Fatalf("Location = %q", loc)
	}

	req = httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if gotPath != "/.well-known/acme-challenge/tok123" || rec.Code != http.StatusOK || rec.Body.String() != "keyauth" {
		t.Fatalf("challenge not routed: path=%q code=%d body=%q", gotPath, rec.Code, rec.Body.String())
	}

	// Opaque request-targets must not be able to change the redirect host.
	for raw, want := range map[string]string{
		"GET http:@evil.com/x HTTP/1.1\r\nHost: evil.com\r\n\r\n":   "https://mail.example.com/",
		"GET http:.evil.com/x HTTP/1.1\r\nHost: evil.com\r\n\r\n":   "https://mail.example.com/",
		"GET http:@evil.com?q=1 HTTP/1.1\r\nHost: evil.com\r\n\r\n": "https://mail.example.com/?q=1",
	} {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if loc := rec.Header().Get("Location"); rec.Code != http.StatusPermanentRedirect || loc != want {
			t.Errorf("%q: got %d %q, want 308 %q", raw, rec.Code, loc, want)
		}
	}

	// No challenge handler (ACME disabled): challenge path is redirected too.
	h = newHTTPRedirectHandler("mail.example.com", nil, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil))
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("nil challenge: status = %d, want 308", rec.Code)
	}
}

func TestHTTP80ServesAutoconfigOnly(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	_, st, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if _, err := st.CreateDomain(store.Domain{Name: "ornek.com", Active: true}); err != nil {
		t.Fatal(err)
	}
	h := newHTTPRedirectHandler("mail.example.com", nil, web.AutoconfigHandler(st))

	for _, path := range []string{"/mail/config-v1.1.xml?emailaddress=a@ornek.com", "/.well-known/autoconfig/mail/config-v1.1.xml"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "autoconfig.ornek.com"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<hostname>mail.example.com</hostname>") {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Body.String())
		}
	}
	// Unknown domain over HTTP: the same 404, no redirect.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=a@yok.com", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown domain: %d", rec.Code)
	}
	// Everything else, including autodiscover and the Apple profile, is
	// HTTPS only.
	for _, c := range []struct{ method, path string }{
		{"GET", "/login"},
		{"GET", "/mobileconfig?email=a@ornek.com"},
		{"POST", "/autodiscover/autodiscover.xml"},
		{"POST", "/mail/config-v1.1.xml"},
		{"GET", "/mail/config-v1.1.xml/x"},
		{"GET", "/.well-known/autoconfig/other"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != http.StatusPermanentRedirect {
			t.Errorf("%s %s: %d, want 308", c.method, c.path, rec.Code)
		}
	}
}

func TestPrepareWarnsOnCFAPIBaseOverride(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	t.Setenv("MAILBAA_CF_API_BASE", "")
	var out bytes.Buffer
	_, _, closeFn, err := prepare(cfg, &out)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if strings.Contains(out.String(), "MAILBAA_CF_API_BASE") {
		t.Fatalf("warning without override:\n%s", out.String())
	}
	t.Setenv("MAILBAA_CF_API_BASE", "http://cfmock:8080/client/v4")
	out.Reset()
	_, _, closeFn, err = prepare(cfg, &out)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if !strings.Contains(out.String(), "WARNING: MAILBAA_CF_API_BASE is set") || !strings.Contains(out.String(), "http://cfmock:8080/client/v4") {
		t.Fatalf("no override warning:\n%s", out.String())
	}
}

func TestPrepareCreatesAgentToken(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com",
		AgentTokenPath: filepath.Join(dir, "agent", "token")}
	_, _, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	b, err := os.ReadFile(cfg.AgentTokenPath)
	if err != nil {
		t.Fatalf("agent token not created: %v", err)
	}
	if tok := strings.TrimSpace(string(b)); len(tok) != 64 {
		t.Fatalf("token %q", tok)
	}
	_, _, closeFn, err = prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if b2, _ := os.ReadFile(cfg.AgentTokenPath); string(b2) != string(b) {
		t.Fatal("token regenerated on second start")
	}
}

func TestPrepareAuthPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MAILBAA_IP_PREFIX", "10.88.7")
	var internal http.Handler
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com",
		AgentTokenPath: filepath.Join(dir, "agent", "token"), SetInternal: func(h http.Handler) { internal = h }}
	_, _, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	var toks []string
	for _, name := range []string{"policy_nonce", "policy_token"} {
		b, err := os.ReadFile(filepath.Join(dir, "agent", name))
		if err != nil {
			t.Fatalf("%s not created: %v", name, err)
		}
		toks = append(toks, strings.TrimSpace(string(b)))
		if len(toks[len(toks)-1]) != 64 {
			t.Fatalf("%s = %q", name, b)
		}
	}
	if toks[0] == toks[1] {
		t.Fatal("nonce and token are the same value")
	}
	if internal == nil {
		t.Fatal("no internal handler")
	}
	post := func(from, auth string) int {
		req := httptest.NewRequest("POST", "/auth-policy?command=allow", strings.NewReader(`{"remote":"192.0.2.1"}`))
		req.RemoteAddr = from
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		internal.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := post("10.88.7.10:1000", "Bearer "+toks[1]); c != 200 {
		t.Fatalf("dovecot with token: %d", c)
	}
	if c := post("10.88.7.10:1000", "Bearer "+toks[0]); c != 401 {
		t.Fatalf("nonce as token: %d", c)
	}
	if c := post("10.88.7.20:1000", "Bearer "+toks[1]); c != 403 {
		t.Fatalf("other source: %d", c)
	}
	// The rspamd settings map: rspamd's fixed address only, no token.
	get := func(from string) int {
		req := httptest.NewRequest("GET", "/rspamd/settings", nil)
		req.RemoteAddr = from
		rec := httptest.NewRecorder()
		internal.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := get("10.88.7.40:1000"); c != 200 {
		t.Fatalf("rspamd settings from rspamd: %d", c)
	}
	if c := get("10.88.7.10:1000"); c != 403 {
		t.Fatalf("rspamd settings from dovecot: %d", c)
	}
	t.Setenv("MAILBAA_IP_PREFIX", "10.88")
	if _, _, _, err := prepare(cfg, io.Discard); err == nil {
		t.Fatal("bad MAILBAA_IP_PREFIX accepted")
	}
}

func TestGuardCLI(t *testing.T) {
	g, err := guard.New(guard.Options{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 10; i++ {
		g.Fail(guard.Mail, "203.0.113.7", now)
	}
	tok := strings.Repeat("ab", 32)
	srv := httptest.NewServer(web.PolicyHandler(g, netip.MustParseAddr("172.31.250.10"), tok, nil))
	defer srv.Close()
	dir := t.TempDir()
	tf := filepath.Join(dir, "policy_token")
	os.WriteFile(tf, []byte(tok+"\n"), 0o600)
	cli := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := run(append([]string{"guard"}, args...), nil, &out)
		return code, out.String()
	}
	if code, out := cli("list", "-url", srv.URL, "-token-file", tf); code != 0 || !strings.Contains(out, "203.0.113.7") || !strings.Contains(out, "mail") {
		t.Fatalf("list: %d %q", code, out)
	}
	if code, out := cli("unblock", "203.0.113.7", "-url", srv.URL, "-token-file", tf); code != 0 || !strings.Contains(out, "1 records removed") {
		t.Fatalf("unblock: %d %q", code, out)
	}
	if g.Check(guard.Mail, "203.0.113.7", now).Blocked {
		t.Fatal("still blocked")
	}
	if code, out := cli("list", "-url", srv.URL, "-token-file", tf); code != 0 || !strings.Contains(out, "no active blocks") {
		t.Fatalf("list after: %d %q", code, out)
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte(strings.Repeat("cd", 32)), 0o600)
	if code, out := cli("unblock", "all", "-url", srv.URL, "-token-file", bad); code != 1 || !strings.Contains(out, "401") {
		t.Fatalf("wrong token: %d %q", code, out)
	}
	for _, args := range [][]string{{}, {"nope"}, {"unblock"}, {"unblock", "-url", "x"}} {
		if code, _ := cli(args...); code != 2 {
			t.Errorf("guard %v: code %d, want 2", args, code)
		}
	}
}

func TestAgentPing(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	tok := strings.Repeat("ab", 32)
	os.WriteFile(tokFile, []byte(tok+"\n"), 0o640)
	var gotAuth, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		if gotAuth != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("[]"))
	}))
	defer ts.Close()
	var out bytes.Buffer
	if code := run([]string{"agent-ping", "-role", "postfix", "-url", ts.URL, "-token-file", tokFile}, nil, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if strings.TrimSpace(out.String()) != "200" || gotPath != "/queue" {
		t.Fatalf("out %q path %q", out.String(), gotPath)
	}
	out.Reset()
	if code := run([]string{"agent-ping", "-role", "dovecot", "-url", ts.URL, "-no-token"}, nil, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if strings.TrimSpace(out.String()) != "401" || gotAuth != "" || gotPath != "/quota" {
		t.Fatalf("no-token: out %q auth %q path %q", out.String(), gotAuth, gotPath)
	}
	out.Reset()
	if code := run([]string{"agent-ping", "-role", "postfix", "-url", ts.URL, "-token-file", tokFile, "-path", "/logs?lines=5", "-body"}, nil, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if out.String() != "200\n[]" || gotPath != "/logs" {
		t.Fatalf("-path -body: out %q path %q", out.String(), gotPath)
	}
	out.Reset()
	if code := run([]string{"agent-ping", "-role", "postfix", "-path", "logs"}, nil, &out); code != 2 {
		t.Fatalf("relative -path code %d", code)
	}
	out.Reset()
	if code := run([]string{"agent-ping", "-role", "rspamd"}, nil, &out); code != 2 {
		t.Fatalf("bad role code %d", code)
	}
	out.Reset()
	if code := run([]string{"agent-ping", "-role", "postfix", "-url", "http://127.0.0.1:1", "-no-token"}, nil, &out); code != 1 {
		t.Fatalf("unreachable code %d: %s", code, out.String())
	}
}

// The Dovecot master password lives sealed in the panel DB; the file in
// the agent volume is derived from it (0600) and rewritten if it drifts.
func TestPrepareDovecotMaster(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com",
		AgentTokenPath: filepath.Join(dir, "agent", "token")}
	_, st, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := st.GetSetting(dovecotMasterSetting)
	closeFn()
	if err != nil || sealed == "" {
		t.Fatalf("master password not stored: %v", err)
	}
	path := filepath.Join(dir, "agent", dovecotMasterFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pw := strings.TrimSpace(string(b))
	if len(pw) != 64 || strings.Trim(pw, "0123456789abcdef") != "" {
		t.Fatalf("master password %q", pw)
	}
	if strings.Contains(sealed, pw) {
		t.Fatal("master password stored in clear")
	}
	if fi, _ := os.Stat(path); fi != nil && runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	// Drift (file edited or lost): rewritten from the DB, same password.
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, closeFn, err = prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if b2, _ := os.ReadFile(path); strings.TrimSpace(string(b2)) != pw {
		t.Fatalf("file not restored from the DB: %q", b2)
	}
}
