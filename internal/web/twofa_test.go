package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/i18n"
	"mailbaa/internal/totp"
)

var (
	secretRe   = regexp.MustCompile(`id="totp-secret">([A-Z2-7]+)<`)
	recoveryRe = regexp.MustCompile(`[A-Z2-7]{5}-[A-Z2-7]{5}`)
)

// enable2FA runs the setup flow for the logged-in session and returns the
// secret and the recovery codes shown once.
func (e *env) enable2FA(s session) ([]byte, []string) {
	e.t.Helper()
	page := expectStatus(e.t, e.get("/account/2fa", s.c), 200, "GET /account/2fa")
	m := secretRe.FindStringSubmatch(page)
	if m == nil {
		e.t.Fatalf("no secret on setup page:\n%s", page)
	}
	if !strings.Contains(page, "<svg") || !strings.Contains(page, "otpauth://totp/mailbaa:") {
		e.t.Fatalf("setup page lacks QR or URI:\n%s", page)
	}
	secret, err := totp.DecodeSecret(m[1])
	if err != nil {
		e.t.Fatal(err)
	}
	// A wrong code does not enable 2FA.
	expectStatus(e.t, e.post(s, "/account/2fa/enable", url.Values{"code": {"000000"}}), 422, "wrong confirm code")
	res := e.post(s, "/account/2fa/enable", url.Values{"code": {totp.Code(secret, e.clock.Now())}})
	page = expectStatus(e.t, res, 200, "enable 2FA")
	codes := recoveryRe.FindAllString(page, -1)
	if len(codes) != 10 {
		e.t.Fatalf("want 10 recovery codes, got %d:\n%s", len(codes), page)
	}
	return secret, codes
}

// passwordStep posts the login form and returns the half-session cookie.
func (e *env) passwordStep(user string) (*http.Cookie, *http.Cookie) {
	e.t.Helper()
	lc, tok := e.loginForm()
	f := url.Values{"username": {user}, "password": {"password123"}, "csrf": {tok}}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(lc)
	res := e.do(req)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login/2fa" {
		e.t.Fatalf("password step: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if cookie(res, sessionCookie) != nil && cookie(res, sessionCookie).MaxAge >= 0 {
		e.t.Fatal("full session issued before the second factor")
	}
	half := cookie(res, twoFACookie)
	if half == nil || half.MaxAge != 300 || !half.HttpOnly {
		e.t.Fatalf("half-session cookie %+v", half)
	}
	return half, lc
}

// secondStep posts a code to /login/2fa.
func (e *env) secondStep(half, lc *http.Cookie, code string) *http.Response {
	e.t.Helper()
	req := httptest.NewRequest("GET", "/login/2fa", nil)
	req.AddCookie(half)
	req.AddCookie(lc)
	page := e.do(req)
	html := expectStatus(e.t, page, 200, "GET /login/2fa")
	f := url.Values{"code": {code}, "csrf": {formCSRF(e.t, html)}}
	req = httptest.NewRequest("POST", "/login/2fa", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(half)
	req.AddCookie(lc)
	return e.do(req)
}

func TestLoginRequiresSecondStep(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	secret, _ := e.enable2FA(s)
	e.clock.Add(time.Minute)

	half, lc := e.passwordStep("admin")
	res := e.secondStep(half, lc, "123456")
	if res.StatusCode != 200 || cookie(res, sessionCookie) != nil {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	res = e.secondStep(half, lc, totp.Code(secret, e.clock.Now()))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("good code: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	c := cookie(res, sessionCookie)
	if c == nil || c.Value == "" {
		t.Fatal("no session after the second step")
	}
	expectStatus(t, e.get("/", c), 200, "GET / with full session")
	// The half session is gone: reusing it goes back to /login.
	req := httptest.NewRequest("GET", "/login/2fa", nil)
	req.AddCookie(half)
	if res := e.do(req); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("used half session: %d", res.StatusCode)
	}
	// The same code cannot log in again (replay).
	half, lc = e.passwordStep("admin")
	if res := e.secondStep(half, lc, totp.Code(secret, e.clock.Now())); cookie(res, sessionCookie) != nil {
		t.Fatal("replayed code accepted")
	}
}

func TestHalfSessionAttemptsAndExpiry(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	secret, _ := e.enable2FA(s)
	e.clock.Add(time.Minute)
	half, lc := e.passwordStep("admin")
	for i := 0; i < 5; i++ {
		e.secondStep(half, lc, "000000")
	}
	req := httptest.NewRequest("GET", "/login/2fa", nil)
	req.AddCookie(half)
	if res := e.do(req); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("half session survived 5 failures: %d", res.StatusCode)
	}
	// Expiry after 5 minutes.
	half, lc = e.passwordStep("admin")
	e.clock.Add(5*time.Minute + time.Second)
	req = httptest.NewRequest("GET", "/login/2fa", nil)
	req.AddCookie(half)
	if res := e.do(req); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expired half session accepted: %d", res.StatusCode)
	}
	_ = secret
	_ = lc
}

func TestHalfSessionCannotReachApp(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	e.enable2FA(s)
	half, _ := e.passwordStep("admin")
	for _, p := range []string{"/", "/account", "/account/2fa", "/admins", "/settings"} {
		req := httptest.NewRequest("GET", p, nil)
		req.AddCookie(half)
		// Even sent as the session cookie, the half-session token is no session.
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: half.Value})
		res := e.do(req)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
			t.Fatalf("GET %s with half session: %d %q", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// API too.
	req := httptest.NewRequest("GET", "/api/v1/domains", nil)
	req.AddCookie(half)
	if res := e.do(req); res.StatusCode != 401 {
		t.Fatalf("API with half session: %d", res.StatusCode)
	}
}

func TestRecoveryCodeSingleUse(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	_, codes := e.enable2FA(s)

	half, lc := e.passwordStep("admin")
	res := e.secondStep(half, lc, strings.ToLower(codes[0]))
	if res.StatusCode != http.StatusSeeOther || cookie(res, sessionCookie) == nil {
		t.Fatalf("recovery code login: %d", res.StatusCode)
	}
	half, lc = e.passwordStep("admin")
	if res := e.secondStep(half, lc, codes[0]); cookie(res, sessionCookie) != nil {
		t.Fatal("recovery code used twice")
	}
	if res := e.secondStep(half, lc, codes[1]); cookie(res, sessionCookie) == nil {
		t.Fatal("second recovery code rejected")
	}
}

func TestRegenerateRecoveryCodesInvalidatesOld(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	secret, codes := e.enable2FA(s)
	e.clock.Add(time.Minute)
	page := expectStatus(t, e.post(s, "/account/2fa/recovery", url.Values{"password": {"password123"}, "code": {totp.Code(secret, e.clock.Now())}}), 200, "regenerate")
	fresh := recoveryRe.FindAllString(page, -1)
	if len(fresh) != 10 {
		t.Fatalf("fresh codes: %d", len(fresh))
	}
	half, lc := e.passwordStep("admin")
	if res := e.secondStep(half, lc, codes[0]); cookie(res, sessionCookie) != nil {
		t.Fatal("old recovery code accepted after regenerate")
	}
	if res := e.secondStep(half, lc, fresh[0]); cookie(res, sessionCookie) == nil {
		t.Fatal("new recovery code rejected")
	}
}

func TestDisable2FARequiresPasswordAndCode(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	secret, _ := e.enable2FA(s)
	e.clock.Add(time.Minute)
	code := totp.Code(secret, e.clock.Now())
	expectStatus(t, e.post(s, "/account/2fa/disable", url.Values{"password": {"wrong-pass"}, "code": {code}}), 422, "wrong password")
	expectStatus(t, e.post(s, "/account/2fa/disable", url.Values{"password": {"password123"}, "code": {"000000"}}), 422, "wrong code")
	res := e.post(s, "/account/2fa/disable", url.Values{"password": {"password123"}, "code": {code}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable: %d %s", res.StatusCode, body(t, res))
	}
	// Plain password login again.
	if res := e.postLogin("admin", "password123", ""); cookie(res, sessionCookie) == nil {
		t.Fatal("login without second step after disable failed")
	}
}

func TestEnforced2FARedirectsToSetup(t *testing.T) {
	e := newScoped(t)
	su := e.loginAs("admin")
	// Domain admins cannot change the setting.
	da := e.loginAs("dadmin")
	expectStatus(t, e.post(da, "/settings/2fa", url.Values{"require_2fa": {"1"}}), 403, "domain admin toggle")
	res := e.post(su, "/settings/2fa", url.Values{"require_2fa": {"1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("toggle: %d %s", res.StatusCode, body(t, res))
	}
	for _, p := range []string{"/", "/account", "/admins", "/domains/1"} {
		res := e.get(p, da.c)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account/2fa" {
			t.Fatalf("GET %s: %d %q", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	expectStatus(t, e.post(da, "/domains/1/mailboxes", url.Values{"local_part": {"x"}}), 303, "POST app route")
	expectStatus(t, e.get("/account/2fa", da.c), 200, "setup page reachable")
	expectStatus(t, e.get("/static/app.css", da.c), 200, "static reachable")
	if res := e.post(da, "/logout", nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// After setup the app opens.
	da = e.loginAs2("dadmin")
	e.enable2FA(da)
	expectStatus(t, e.get("/", da.c), 200, "app after setup")
}

// loginAs2 logs in when 2FA may be enforced: the first page may be the
// setup page, which still carries the CSRF token.
func (e *env) loginAs2(user string) session {
	e.t.Helper()
	res := e.postLogin(user, "password123", "")
	c := cookie(res, sessionCookie)
	if c == nil {
		e.t.Fatalf("login %s: %d", user, res.StatusCode)
	}
	page := expectStatus(e.t, e.get("/account/2fa", c), 200, "setup page")
	return session{c: c, csrf: formCSRF(e.t, page)}
}

func TestAccountPasswordChange(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	other := e.login() // a second session of the same admin
	expectStatus(t, e.post(s, "/account/password", url.Values{"old_password": {"nope-nope"}, "password": {"newpassword1"}}), 422, "wrong old")
	res := e.post(s, "/account/password", url.Values{"old_password": {"password123"}, "password": {"newpassword1"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("change: %d %s", res.StatusCode, body(t, res))
	}
	expectStatus(t, e.get("/", s.c), 200, "current session kept")
	if res := e.get("/", other); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("other session survived password change: %d", res.StatusCode)
	}
	if res := e.postLogin("admin", "newpassword1", ""); cookie(res, sessionCookie) == nil {
		t.Fatal("new password does not work")
	}
}

func TestSuperCanReset2FA(t *testing.T) {
	e := newScoped(t)
	da := e.loginAs("dadmin")
	e.enable2FA(da)
	su := e.loginAs("admin")
	a, _ := e.st.GetAdminByUsername("dadmin")
	expectStatus(t, e.post(da, "/admins/"+itoa(a.ID)+"/2fa/reset", nil), 403, "domain admin reset")
	expectStatus(t, e.post(su, "/admins/"+itoa(a.ID)+"/2fa/reset", nil), 303, "super reset")
	if res := e.postLogin("dadmin", "password123", ""); cookie(res, sessionCookie) == nil {
		t.Fatal("2FA still required after reset")
	}
}

// postHalf posts a code to /login/2fa without the GET (the CSRF token is
// the login cookie's value).
func (e *env) postHalf(half, lc *http.Cookie, code string) *http.Response {
	f := url.Values{"code": {code}, "csrf": {lc.Value}}
	req := httptest.NewRequest("POST", "/login/2fa", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(half)
	req.AddCookie(lc)
	return e.do(req)
}

func TestHalfSessionSixthAttemptRefused(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	secret, _ := e.enable2FA(s)
	e.clock.Add(time.Minute)
	half, lc := e.passwordStep("admin")
	for i := 0; i < 5; i++ {
		if res := e.postHalf(half, lc, "000000"); cookie(res, sessionCookie) != nil {
			t.Fatal("session from a wrong code")
		}
	}
	res := e.postHalf(half, lc, totp.Code(secret, e.clock.Now()))
	if c := cookie(res, sessionCookie); c != nil && c.MaxAge >= 0 {
		t.Fatal("valid code accepted as the 6th attempt")
	}
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("6th attempt: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestAccount2FALockout(t *testing.T) {
	for _, action := range []string{"/account/2fa/recovery", "/account/2fa/disable"} {
		t.Run(action, func(t *testing.T) {
			e := newEnv(t)
			s := e.loginAs("admin")
			secret, _ := e.enable2FA(s)
			e.clock.Add(time.Minute)
			// Password is required too.
			expectStatus(t, e.post(s, action, url.Values{"password": {"wrong-pass"}, "code": {totp.Code(secret, e.clock.Now())}}), 422, "wrong password")
			for i := 0; i < 5; i++ {
				expectStatus(t, e.post(s, action, url.Values{"password": {"password123"}, "code": {"000000"}}), 422, "wrong code")
			}
			page := expectStatus(t, e.post(s, action, url.Values{"password": {"password123"}, "code": {totp.Code(secret, e.clock.Now())}}), 429, "locked")
			if !strings.Contains(page, i18n.T("tr", "twofa.error.locked")) {
				t.Fatalf("no lock message:\n%s", page)
			}
			e.clock.Add(15*time.Minute + time.Second)
			res := e.post(s, action, url.Values{"password": {"password123"}, "code": {totp.Code(secret, e.clock.Now())}})
			if res.StatusCode != 200 && res.StatusCode != 303 {
				t.Fatalf("after lockout: %d %s", res.StatusCode, body(t, res))
			}
		})
	}
}

func TestSetupConfirmLockout(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	page := expectStatus(t, e.get("/account/2fa", s.c), 200, "setup")
	secret, _ := totp.DecodeSecret(secretRe.FindStringSubmatch(page)[1])
	for i := 0; i < 5; i++ {
		expectStatus(t, e.post(s, "/account/2fa/enable", url.Values{"code": {"000000"}}), 422, "wrong")
	}
	expectStatus(t, e.post(s, "/account/2fa/enable", url.Values{"code": {totp.Code(secret, e.clock.Now())}}), 429, "locked")
}

func TestSuperCannotResetOwn2FA(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	e.enable2FA(s)
	page := expectStatus(t, e.get("/admins", s.c), 200, "admins")
	if strings.Contains(page, "/2fa/reset") {
		t.Fatal("reset button shown on own row")
	}
	expectStatus(t, e.post(s, "/admins/1/2fa/reset", nil), 403, "self reset")
}
