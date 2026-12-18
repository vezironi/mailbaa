package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mailbaa/internal/sieve"
	"mailbaa/internal/store"
)

// fakeSieve is an in-memory ManageSieve server keyed by user.
type fakeSieve struct {
	mu      sync.Mutex
	opened  []string // users the panel logged in as
	scripts map[string]map[string]string
	active  map[string]string
	down    bool
}

func newFakeSieve() *fakeSieve {
	return &fakeSieve{scripts: map[string]map[string]string{}, active: map[string]string{}}
}

func (f *fakeSieve) open(_ context.Context, user string) (SieveConn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, user)
	if f.down {
		return nil, errors.New("connection refused")
	}
	if f.scripts[user] == nil {
		f.scripts[user] = map[string]string{}
	}
	return &fakeSieveConn{f: f, user: user}, nil
}

func (f *fakeSieve) users() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.opened...)
}

type fakeSieveConn struct {
	f    *fakeSieve
	user string
}

func (c *fakeSieveConn) ListScripts() ([]sieve.Script, error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	var out []sieve.Script
	for n := range c.f.scripts[c.user] {
		out = append(out, sieve.Script{Name: n, Active: c.f.active[c.user] == n})
	}
	return out, nil
}

func (c *fakeSieveConn) GetScript(name string) (string, error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	s, ok := c.f.scripts[c.user][name]
	if !ok {
		return "", sieve.ErrNonexistent
	}
	return s, nil
}

func (c *fakeSieveConn) PutScript(name, content string) error {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	c.f.scripts[c.user][name] = content
	return nil
}

func (c *fakeSieveConn) SetActive(name string) error {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if _, ok := c.f.scripts[c.user][name]; name != "" && !ok {
		return sieve.ErrNonexistent
	}
	c.f.active[c.user] = name
	return nil
}

func (c *fakeSieveConn) Close() error { return nil }

type meEnv struct {
	*env
	sv        *fakeSieve
	ali, veli store.Mailbox
	aliPW     string
	domainID  int64
}

func newMeEnv(t *testing.T) *meEnv {
	t.Helper()
	sv := newFakeSieve()
	e := newEnvWith(t, func(c *Config) { c.Sieve = sv.open })
	d, err := e.st.CreateDomain(store.Domain{Name: "ornek.test", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	ali, err := e.st.CreateMailbox(d.ID, "ali", "ali-pass-123", "Ali", 0)
	if err != nil {
		t.Fatal(err)
	}
	veli, err := e.st.CreateMailbox(d.ID, "veli", "veli-pass-123", "Veli", 0)
	if err != nil {
		t.Fatal(err)
	}
	return &meEnv{env: e, sv: sv, ali: ali, veli: veli, aliPW: "ali-pass-123", domainID: d.ID}
}

func (e *meEnv) postMeLogin(addr, pass string) *http.Response {
	res := e.do(httptest.NewRequest("GET", "/me/login", nil))
	if res.StatusCode != 200 {
		e.t.Fatalf("GET /me/login: %d", res.StatusCode)
	}
	c := cookie(res, meLoginCSRFCookie)
	if c == nil {
		e.t.Fatal("no /me login csrf cookie")
	}
	tok := formCSRF(e.t, body(e.t, res))
	f := url.Values{"address": {addr}, "password": {pass}, "csrf": {tok}}
	req := httptest.NewRequest("POST", "/me/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	return e.do(req)
}

func (e *meEnv) meLogin(addr, pass string) *http.Cookie {
	e.t.Helper()
	res := e.postMeLogin(addr, pass)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/me" {
		e.t.Fatalf("/me login %s: %d %s", addr, res.StatusCode, body(e.t, res))
	}
	c := cookie(res, meCookie)
	if c == nil || c.Value == "" {
		e.t.Fatal("no mb_me cookie")
	}
	return c
}

// mePage GETs /me and returns the body and the session's CSRF token.
func (e *meEnv) mePage(c *http.Cookie) (string, string) {
	e.t.Helper()
	res := e.get("/me", c)
	if res.StatusCode != 200 {
		e.t.Fatalf("GET /me: %d", res.StatusCode)
	}
	b := body(e.t, res)
	return b, formCSRF(e.t, b)
}

func (e *meEnv) mePost(c *http.Cookie, path string, f url.Values) *http.Response {
	req := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	return e.do(req)
}

func TestMeLoginMailboxOnly(t *testing.T) {
	e := newMeEnv(t)
	// Admin credentials do not open /me.
	for _, u := range []string{"admin", "admin@ornek.test"} {
		res := e.postMeLogin(u, "password123")
		if res.StatusCode != 200 || cookie(res, meCookie) != nil {
			t.Fatalf("/me login with admin credentials (%s): %d", u, res.StatusCode)
		}
	}
	// Mailbox credentials do not open the admin login.
	res := e.postLogin("ali@ornek.test", e.aliPW, "")
	if res.StatusCode != 200 || cookie(res, sessionCookie) != nil {
		t.Fatalf("admin login with mailbox credentials: %d", res.StatusCode)
	}

	c := e.meLogin("ALI@Ornek.TEST", e.aliPW)
	if c.Path != "/me" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("mb_me attrs %+v", c)
	}
	if b, _ := e.mePage(c); !strings.Contains(b, "ali@ornek.test") {
		t.Fatal("address not on /me")
	}
	var kind string
	if err := e.pdb.QueryRow(`SELECT kind FROM sessions WHERE token_hash=?`, hashToken(c.Value)).Scan(&kind); err != nil || kind != "mailbox" {
		t.Fatalf("session kind %q %v", kind, err)
	}

	// The mailbox token opens no admin route, under either cookie name.
	asAdmin := &http.Cookie{Name: sessionCookie, Value: c.Value}
	for _, p := range []string{"/", "/domains/" + strconv.FormatInt(e.domainID, 10), "/mailboxes/" + strconv.FormatInt(e.ali.ID, 10), "/admins", "/account", "/settings"} {
		for _, ck := range []*http.Cookie{c, asAdmin} {
			res := e.get(p, ck)
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
				t.Fatalf("%s with %s=<mailbox token>: %d %q", p, ck.Name, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
	// Nor the API.
	req := httptest.NewRequest("GET", "/api/v1/domains", nil)
	req.Header.Set("Authorization", "Bearer "+c.Value)
	req.AddCookie(c)
	req.AddCookie(asAdmin)
	if res := e.do(req); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("API with mailbox token: %d", res.StatusCode)
	}

	// An admin session does not open /me, under either cookie name.
	ac := e.login()
	for _, ck := range []*http.Cookie{ac, {Name: meCookie, Value: ac.Value}} {
		res := e.get("/me", ck)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/me/login" {
			t.Fatalf("/me with admin token in %s: %d %q", ck.Name, res.StatusCode, res.Header.Get("Location"))
		}
	}

	// Deactivated mailbox: the session ends and login is refused.
	m := e.ali
	m.Active = false
	if err := e.st.UpdateMailbox(m); err != nil {
		t.Fatal(err)
	}
	if res := e.get("/me", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("/me of an inactive mailbox: %d", res.StatusCode)
	}
	if res := e.postMeLogin("ali@ornek.test", e.aliPW); cookie(res, meCookie) != nil {
		t.Fatal("inactive mailbox logged in")
	}
	// Inactive domain: same.
	d, _ := e.st.GetDomain(e.domainID)
	d.Active = false
	if err := e.st.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	if res := e.postMeLogin("veli@ornek.test", "veli-pass-123"); cookie(res, meCookie) != nil {
		t.Fatal("mailbox of an inactive domain logged in")
	}
}

func TestMeLoginGuarded(t *testing.T) {
	e := newMeEnv(t)
	for i := 0; i < 30; i++ {
		res := e.postMeLogin("ali@ornek.test", "wrong-"+strconv.Itoa(i))
		if res.StatusCode == http.StatusTooManyRequests {
			// Blocked: the right password is refused too.
			if res := e.postMeLogin("ali@ornek.test", e.aliPW); res.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("correct password after the block: %d", res.StatusCode)
			}
			return
		}
	}
	t.Fatal("30 wrong /me logins were never limited")
}

func TestMePasswordRequiresOld(t *testing.T) {
	e := newMeEnv(t)
	c := e.meLogin("ali@ornek.test", e.aliPW)
	other := e.meLogin("ali@ornek.test", e.aliPW)
	_, csrf := e.mePage(c)

	res := e.mePost(c, "/me/password", url.Values{"csrf": {csrf}, "old_password": {"wrong-old"}, "password": {"new-pass-456"}, "password2": {"new-pass-456"}})
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("wrong old password: %d", res.StatusCode)
	}
	res = e.mePost(c, "/me/password", url.Values{"csrf": {csrf}, "password": {"new-pass-456"}, "password2": {"new-pass-456"}})
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("no old password: %d", res.StatusCode)
	}
	res = e.mePost(c, "/me/password", url.Values{"csrf": {csrf}, "old_password": {e.aliPW}, "password": {"new-pass-456"}, "password2": {"new-pass-789"}})
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("mismatch: %d", res.StatusCode)
	}
	res = e.mePost(c, "/me/password", url.Values{"csrf": {csrf}, "old_password": {e.aliPW}, "password": {"short"}, "password2": {"short"}})
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("short: %d", res.StatusCode)
	}
	if _, err := e.st.CheckMailboxLogin("ali@ornek.test", e.aliPW); err != nil {
		t.Fatalf("password changed by a refused request: %v", err)
	}
	res = e.mePost(c, "/me/password", url.Values{"csrf": {csrf}, "old_password": {e.aliPW}, "password": {"new-pass-456"}, "password2": {"new-pass-456"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/me?saved=password" {
		t.Fatalf("change: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := e.st.CheckMailboxLogin("ali@ornek.test", "new-pass-456"); err != nil {
		t.Fatalf("new password: %v", err)
	}
	// This session stays, the other one ended.
	if res := e.get("/me", c); res.StatusCode != 200 {
		t.Fatalf("own session after change: %d", res.StatusCode)
	}
	if res := e.get("/me", other); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("other session after change: %d", res.StatusCode)
	}
	// CSRF is required.
	res = e.mePost(c, "/me/password", url.Values{"old_password": {"new-pass-456"}, "password": {"x-pass-0000"}, "password2": {"x-pass-0000"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("without csrf: %d", res.StatusCode)
	}
}

func TestMeCannotTouchOtherMailbox(t *testing.T) {
	e := newMeEnv(t)
	c := e.meLogin("ali@ornek.test", e.aliPW)
	_, csrf := e.mePage(c)
	vid := strconv.FormatInt(e.veli.ID, 10)
	// Smuggled ids/addresses are ignored: only the session's mailbox.
	res := e.mePost(c, "/me/forwarding", url.Values{"csrf": {csrf}, "targets": {"dis@uzak.test"},
		"id": {vid}, "mailbox_id": {vid}, "address": {"veli@ornek.test"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("forwarding: %d %s", res.StatusCode, body(t, res))
	}
	res = e.mePost(c, "/me/vacation?id="+vid, url.Values{"csrf": {csrf}, "enabled": {"on"}, "subject": {"Tatil"}, "body": {"Yoktum."},
		"id": {vid}, "user": {"veli@ornek.test"}, "address": {"veli@ornek.test"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("vacation: %d %s", res.StatusCode, body(t, res))
	}
	aliases, err := e.st.ListAliases(e.domainID)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range aliases {
		if a.Source != "ali@ornek.test" {
			t.Fatalf("alias for another address: %+v", a)
		}
	}
	for _, u := range e.sv.users() {
		if u != "ali@ornek.test" {
			t.Fatalf("ManageSieve opened as %q", u)
		}
	}
	if len(e.sv.scripts["veli@ornek.test"]) != 0 {
		t.Fatal("veli's scripts touched")
	}
	// The admin mailbox page is not reachable with the mailbox session.
	if res := e.get("/mailboxes/"+vid, c); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("admin mailbox page with a mailbox session: %d", res.StatusCode)
	}
	req := httptest.NewRequest("POST", "/mailboxes/"+vid+"/forwarding", strings.NewReader(url.Values{"csrf": {csrf}, "targets": {"x@y.test"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.Value})
	if res := e.do(req); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("admin forwarding POST with a mailbox session: %d", res.StatusCode)
	}
}

func TestMeVacation(t *testing.T) {
	e := newMeEnv(t)
	// ali has an own script and an alias pointing at him.
	if _, err := e.st.CreateAlias(e.domainID, "info@ornek.test", []string{"ali@ornek.test"}); err != nil {
		t.Fatal(err)
	}
	e.sv.scripts["ali@ornek.test"] = map[string]string{"own": "keep;"}
	e.sv.active["ali@ornek.test"] = "own"
	c := e.meLogin("ali@ornek.test", e.aliPW)
	b, csrf := e.mePage(c)
	if !strings.Contains(b, "own") {
		t.Fatal("other active script not mentioned")
	}
	form := url.Values{"csrf": {csrf}, "enabled": {"on"}, "subject": {"İzindeyim"}, "body": {"Merhaba,\n.\nDönünce yazarım."},
		"start": {"2026-12-20"}, "end": {"2026-12-31"}}
	// Enabling would deactivate "own": confirmation first.
	res := e.mePost(c, "/me/vacation", form)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("without confirm: %d", res.StatusCode)
	}
	if _, ok := e.sv.scripts["ali@ornek.test"][sieve.ScriptName]; ok || e.sv.active["ali@ornek.test"] != "own" {
		t.Fatal("script written without confirmation")
	}
	form.Set("confirm", "1")
	if res := e.mePost(c, "/me/vacation", form); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("with confirm: %d %s", res.StatusCode, body(t, res))
	}
	sc := e.sv.scripts["ali@ornek.test"][sieve.ScriptName]
	if e.sv.active["ali@ornek.test"] != sieve.ScriptName || e.sv.scripts["ali@ornek.test"]["own"] != "keep;" {
		t.Fatal("mailbaa not active or own script changed")
	}
	for _, want := range []string{`:from "ali@ornek.test"`, `:addresses ["ali@ornek.test", "info@ornek.test"]`, `"2026-12-31"`, "\r\n..\r\n"} {
		if !strings.Contains(sc, want) {
			t.Fatalf("script lacks %q:\n%s", want, sc)
		}
	}
	b, _ = e.mePage(c)
	if !strings.Contains(b, "İzindeyim") || !strings.Contains(b, `value="2026-12-20"`) {
		t.Fatalf("saved state not shown:\n%s", b)
	}
	// Bad input never reaches ManageSieve.
	bad := url.Values{"csrf": {csrf}, "enabled": {"on"}, "subject": {"x"}, "body": {"y"}, "start": {"2026-12-31"}, "end": {"2026-12-01"}}
	if res := e.mePost(c, "/me/vacation", bad); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("end before start: %d", res.StatusCode)
	}
	// Off: the previous script is active again; the text is kept.
	if res := e.mePost(c, "/me/vacation", url.Values{"csrf": {csrf}, "subject": {"İzindeyim"}, "body": {"Merhaba"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("off: %d", res.StatusCode)
	}
	if e.sv.active["ali@ornek.test"] != "own" {
		t.Fatalf("active after off: %q", e.sv.active["ali@ornek.test"])
	}
	if v, ok := sieve.ParseVacation(e.sv.scripts["ali@ornek.test"][sieve.ScriptName]); !ok || v.Enabled || v.Subject != "İzindeyim" {
		t.Fatalf("off script %+v %v", v, ok)
	}
	// ManageSieve down: the page still opens, the section says so.
	e.sv.down = true
	b, _ = e.mePage(c)
	if !strings.Contains(b, "Otomatik yanıt hizmetine şu anda ulaşılamıyor") {
		t.Fatal("no unavailable notice")
	}
	if res := e.mePost(c, "/me/vacation", form); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("vacation with ManageSieve down: %d", res.StatusCode)
	}
}

func TestMeSessionEndsWithMailbox(t *testing.T) {
	e := newMeEnv(t)
	c := e.meLogin("veli@ornek.test", "veli-pass-123")
	if err := e.st.DeleteMailbox(e.veli.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	e.pdb.QueryRow(`SELECT count(*) FROM sessions WHERE kind='mailbox'`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d mailbox sessions left after delete", n)
	}
	if res := e.get("/me", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("/me after delete: %d", res.StatusCode)
	}
	// Admin password reset ends the user's sessions too.
	c = e.meLogin("ali@ornek.test", e.aliPW)
	if err := e.st.SetMailboxPassword(e.ali.ID, "reset-pass-1"); err != nil {
		t.Fatal(err)
	}
	if res := e.get("/me", c); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("/me after admin reset: %d", res.StatusCode)
	}
}
