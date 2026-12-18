package web

import (
	"bytes"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"mailbaa/internal/db"
	"mailbaa/internal/i18n"
	"mailbaa/internal/store"
)

// testClock is a mutable clock injected via Config.Now.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	db    *sql.DB // mail DB
	pdb   *sql.DB // panel DB
	st    *store.Store
	h     http.Handler
	clock *testClock
	dkim  string // DKIM output directory
}

func newEnv(t *testing.T) *env { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith is newEnv with a hook to adjust the panel Config before New.
func newEnvWith(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	dir := t.TempDir()
	d, err := db.Open(filepath.Join(dir, "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	p, err := db.OpenPanel(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if err := db.MigratePanel(p); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, p)
	if _, err := st.CreateAdmin("admin", "password123", "super", nil); err != nil {
		t.Fatal(err)
	}
	clk := &testClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	dkimDir := t.TempDir()
	// No real DNS or network: every lookup is NXDOMAIN, every dial fails.
	cfg := Config{DB: d, PanelDB: p, DKIMDir: dkimDir, Now: clk.Now, Resolver: &fakeDNS{}, Dialer: noDial{},
		SecretKey: bytes.Repeat([]byte{7}, 32)}
	if mod != nil {
		mod(&cfg)
	}
	h := New(cfg)
	return &env{t: t, db: d, pdb: p, st: st, h: h, clock: clk, dkim: dkimDir}
}

func (e *env) do(req *http.Request) *http.Response {
	if req.RemoteAddr == "" || req.RemoteAddr == "192.0.2.1:1234" {
		req.RemoteAddr = "203.0.113.7:5555"
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Result()
}

func body(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func cookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func formCSRF(t *testing.T, html string) string {
	t.Helper()
	m := csrfRe.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("no csrf field in page:\n%s", html)
	}
	return m[1]
}

// loginForm fetches GET /login and returns the pre-session CSRF cookie and token.
func (e *env) loginForm() (*http.Cookie, string) {
	res := e.do(httptest.NewRequest("GET", "/login", nil))
	if res.StatusCode != 200 {
		e.t.Fatalf("GET /login status %d", res.StatusCode)
	}
	c := cookie(res, loginCSRFCookie)
	if c == nil {
		e.t.Fatal("no login csrf cookie")
	}
	return c, formCSRF(e.t, body(e.t, res))
}

func (e *env) postLogin(user, pass, ip string) *http.Response {
	c, tok := e.loginForm()
	f := url.Values{"username": {user}, "password": {pass}, "csrf": {tok}}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	if ip != "" {
		req.RemoteAddr = ip
	}
	return e.do(req)
}

// login performs a successful login and returns the session cookie.
func (e *env) login() *http.Cookie {
	res := e.postLogin("admin", "password123", "")
	if res.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("login status %d: %s", res.StatusCode, body(e.t, res))
	}
	c := cookie(res, sessionCookie)
	if c == nil {
		e.t.Fatal("no session cookie")
	}
	return c
}

func (e *env) get(path string, c *http.Cookie) *http.Response {
	req := httptest.NewRequest("GET", path, nil)
	if c != nil {
		req.AddCookie(c)
	}
	return e.do(req)
}

func TestLoginSuccessSetsCookie(t *testing.T) {
	e := newEnv(t)
	res := e.postLogin("admin", "password123", "")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("status %d loc %q", res.StatusCode, res.Header.Get("Location"))
	}
	c := cookie(res, sessionCookie)
	if c == nil || c.Value == "" {
		t.Fatal("no session cookie")
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 12*3600 {
		t.Fatalf("cookie attrs %+v", c)
	}
	// DB stores sha256 of the token, never the token itself.
	var n int
	if err := e.pdb.QueryRow(`SELECT count(*) FROM sessions WHERE token_hash=?`, c.Value).Scan(&n); err != nil || n != 0 {
		t.Fatalf("raw token stored: %d %v", n, err)
	}
	if err := e.pdb.QueryRow(`SELECT count(*) FROM sessions WHERE token_hash=?`, hashToken(c.Value)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("hashed token not stored: %d %v", n, err)
	}
	res = e.get("/", c)
	if res.StatusCode != 200 {
		t.Fatalf("GET / with session: %d", res.StatusCode)
	}
	if !strings.Contains(body(t, res), "admin") {
		t.Fatal("username not shown")
	}
	if res.Header.Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("security headers %v", res.Header)
	}
}

func TestLoginSecureCookieFlag(t *testing.T) {
	e := newEnv(t)
	e.h = New(Config{DB: e.db, PanelDB: e.pdb, SecureCookies: true, Now: e.clock.Now})
	c := e.login()
	if !c.Secure {
		t.Fatal("cookie not Secure")
	}
}

func TestLoginWrongPassword(t *testing.T) {
	e := newEnv(t)
	res := e.postLogin("admin", "wrong-password", "")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if cookie(res, sessionCookie) != nil {
		t.Fatal("session cookie set on failure")
	}
	if b := body(t, res); !strings.Contains(b, i18n.T("tr", "login.error")) {
		t.Fatalf("no error message:\n%s", b)
	}
}

func TestLoginWithoutCSRF403(t *testing.T) {
	e := newEnv(t)
	f := url.Values{"username": {"admin"}, "password": {"password123"}}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := e.do(req); res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestProtectedRedirects(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/", "/domains"} {
		res := e.get(p, nil)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
			t.Fatalf("%s: status %d loc %q", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// A bogus cookie is treated as no session.
	res := e.get("/", &http.Cookie{Name: sessionCookie, Value: "bogus"})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("bogus cookie: %d", res.StatusCode)
	}
}

func TestPostWithoutCSRF403(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	req := httptest.NewRequest("POST", "/logout", nil)
	req.AddCookie(c)
	if res := e.do(req); res.StatusCode != http.StatusForbidden {
		t.Fatalf("no token: %d", res.StatusCode)
	}
	req = httptest.NewRequest("POST", "/logout", strings.NewReader("csrf=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	if res := e.do(req); res.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong token: %d", res.StatusCode)
	}
	// Session still valid after rejected POSTs.
	if res := e.get("/", c); res.StatusCode != 200 {
		t.Fatalf("session lost: %d", res.StatusCode)
	}
}

func TestCSRFHeaderAccepted(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	tok := formCSRF(t, body(t, e.get("/", c)))
	req := httptest.NewRequest("POST", "/logout", nil)
	req.Header.Set("X-CSRF-Token", tok)
	req.AddCookie(c)
	if res := e.do(req); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestLogoutInvalidatesSession(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	tok := formCSRF(t, body(t, e.get("/", c)))
	req := httptest.NewRequest("POST", "/logout", strings.NewReader("csrf="+url.QueryEscape(tok)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	res := e.do(req)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("logout status %d", res.StatusCode)
	}
	if cl := cookie(res, sessionCookie); cl == nil || cl.MaxAge >= 0 {
		t.Fatalf("cookie not cleared: %+v", cl)
	}
	if res := e.get("/", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("old cookie still works: %d", res.StatusCode)
	}
}

func TestSessionExpires(t *testing.T) {
	e := newEnv(t)
	c := e.login()
	e.clock.Add(12*time.Hour + time.Second)
	if res := e.get("/", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expired session accepted: %d", res.StatusCode)
	}
	var n int
	e.pdb.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n)
	if n != 0 {
		t.Fatalf("expired session not deleted: %d", n)
	}
}

func TestDeactivatedAdminLoggedOut(t *testing.T) {
	e := newEnv(t)
	if _, err := e.st.CreateAdmin("other", "password123", "super", nil); err != nil {
		t.Fatal(err)
	}
	c := e.login()
	a, _ := e.st.GetAdminByUsername("admin")
	a.Active = false
	if err := e.st.UpdateAdmin(a); err != nil {
		t.Fatal(err)
	}
	if res := e.get("/", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("inactive admin accepted: %d", res.StatusCode)
	}
	var n int
	e.pdb.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n)
	if n != 0 {
		t.Fatalf("session of inactive admin not deleted: %d", n)
	}
}

func TestPrincipalReloadedPerRequest(t *testing.T) {
	e := newEnv(t)
	d, err := e.st.CreateDomain(store.Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateAdmin("dom", "password123", "domain", nil); err != nil {
		t.Fatal(err)
	}
	res := e.postLogin("dom", "password123", "")
	c := cookie(res, sessionCookie)
	if c == nil {
		t.Fatal("login failed")
	}
	a, _ := e.st.GetAdminByUsername("dom")
	a.DomainIDs = []int64{d.ID}
	if err := e.st.UpdateAdmin(a); err != nil {
		t.Fatal(err)
	}
	s := e.h.(*Server)
	var got bool
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c)
	s.withSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		got = ok && p.CanManageDomain(d.ID)
	})).ServeHTTP(httptest.NewRecorder(), req)
	if !got {
		t.Fatal("principal not refreshed with new domain")
	}
}

func TestLoginRegeneratesSession(t *testing.T) {
	e := newEnv(t)
	old := e.login()
	c, tok := e.loginForm()
	f := url.Values{"username": {"admin"}, "password": {"password123"}, "csrf": {tok}}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	req.AddCookie(old)
	res := e.do(req)
	nc := cookie(res, sessionCookie)
	if nc == nil || nc.Value == old.Value {
		t.Fatal("session not regenerated")
	}
	if res := e.get("/", old); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("previous session still valid: %d", res.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	ip := "198.51.100.9:4000"
	for i := 1; i <= 10; i++ {
		if res := e.postLogin("admin", "wrong", ip); res.StatusCode != 200 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res := e.postLogin("admin", "password123", ip); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("11th attempt: %d", res.StatusCode)
	}
	// Other IPs are unaffected.
	if res := e.postLogin("admin", "password123", "198.51.100.10:4000"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("other ip: %d", res.StatusCode)
	}
	// Window expires after 15 minutes.
	e.clock.Add(15*time.Minute + time.Second)
	if res := e.postLogin("admin", "password123", ip); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("after window: %d", res.StatusCode)
	}
}

func TestStaticServed(t *testing.T) {
	e := newEnv(t)
	res := e.get("/static/htmx.min.js", nil)
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestI18nFallback(t *testing.T) {
	if got := i18n.T("tr", "no.such.key"); got != "no.such.key" {
		t.Fatalf("missing key: %q", got)
	}
	tr := i18n.T("tr", "login.title")
	if tr == "login.title" || tr == "" {
		t.Fatalf("tr key missing: %q", tr)
	}
	if got := i18n.T("en", "login.title"); got != tr {
		t.Fatalf("unknown lang should fall back to tr: %q", got)
	}
	if got := i18n.T("tr", "layout.signed_in_as", "ali"); !strings.Contains(got, "ali") || strings.Contains(got, "%") {
		t.Fatalf("args: %q", got)
	}
}

func TestLoginRateLimitConcurrent(t *testing.T) {
	e := newEnv(t)
	c, tok := e.loginForm()
	ip := "198.51.100.20:4000"
	const n = 30
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := url.Values{"username": {"admin"}, "password": {"wrong"}, "csrf": {tok}}
			req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(c)
			req.RemoteAddr = ip
			codes <- e.do(req).StatusCode
		}()
	}
	wg.Wait()
	close(codes)
	ok, limited := 0, 0
	for code := range codes {
		switch code {
		case 200:
			ok++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if ok > 10 || ok+limited != n {
		t.Fatalf("200=%d 429=%d, want at most 10 failures processed", ok, limited)
	}
}

func TestSuccessfulLoginDoesNotConsumeBudget(t *testing.T) {
	e := newEnv(t)
	ip := "198.51.100.30:4000"
	for i := 0; i < 9; i++ {
		e.postLogin("admin", "wrong", ip)
	}
	for i := 0; i < 3; i++ {
		if res := e.postLogin("admin", "password123", ip); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("success %d: %d", i, res.StatusCode)
		}
	}
	if res := e.postLogin("admin", "wrong", ip); res.StatusCode != 200 {
		t.Fatalf("10th failure: %d", res.StatusCode)
	}
	if res := e.postLogin("admin", "password123", ip); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after 10 failures: %d", res.StatusCode)
	}
}
