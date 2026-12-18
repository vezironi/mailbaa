package web

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mailbaa/internal/secret"
	"mailbaa/internal/store"
)

func newProxyEnv(t *testing.T, changed *int) *dnsEnv {
	t.Helper()
	cf := newFakeCF()
	key := bytes.Repeat([]byte{7}, secret.KeySize)
	certs := t.TempDir() // no certificate: counts as self-signed
	e := newScopedWith(t, func(c *Config) {
		c.SecretKey = key
		c.NewCF = cf.provider
		c.Log = &syncBuf{}
		c.Proxy = ProxyConfig{Enabled: true, CertsDir: certs, OnCertTokenChanged: func() { *changed++ }}
	})
	return &dnsEnv{scoped: e, cf: cf, logs: &syncBuf{}, key: key}
}

// The super admin picks one of his own Cloudflare tokens for the DNS-01
// certificate in proxy mode; ProxyCertToken hands it (opened) to the ACME
// manager. Another admin's token cannot be chosen, domain admins cannot
// change the setting, and a token whose owner is no longer a super admin
// is not used.
func TestProxyCertTokenSetting(t *testing.T) {
	changed := 0
	e := newProxyEnv(t, &changed)
	super := e.loginAs("admin")
	dom := e.loginAs("dadmin")
	if _, err := ProxyCertToken(e.st, e.key); !errors.Is(err, ErrNoProxyCertToken) {
		t.Fatalf("unset: %v", err)
	}
	superID := e.addToken(super, "cf-super", superToken)
	domID := e.addToken(dom, "cf-dom", ownToken)

	page := expectStatus(t, e.get("/settings", super.c), http.StatusOK, "settings")
	if !strings.Contains(page, `action="/settings/proxy-cert"`) || !strings.Contains(page, "cf-super") || strings.Contains(page, "cf-dom") {
		t.Fatalf("proxy certificate form missing or lists another admin's token:\n%s", page)
	}
	res := e.post(super, "/settings/proxy-cert", url.Values{"token_id": {strconv.FormatInt(domID, 10)}})
	expectStatus(t, res, http.StatusUnprocessableEntity, "another admin's token")
	res = e.post(dom, "/settings/proxy-cert", url.Values{"token_id": {strconv.FormatInt(domID, 10)}})
	expectStatus(t, res, http.StatusForbidden, "domain admin")
	if changed != 0 {
		t.Fatalf("changed = %d after refused posts", changed)
	}

	res = e.post(super, "/settings/proxy-cert", url.Values{"token_id": {strconv.FormatInt(superID, 10)}})
	expectStatus(t, res, http.StatusSeeOther, "choose own token")
	if changed != 1 {
		t.Fatalf("changed = %d, want 1", changed)
	}
	if v, _ := e.st.GetSetting(ProxyCertTokenSetting); v != strconv.FormatInt(superID, 10) {
		t.Fatalf("setting = %q", v)
	}
	tok, err := ProxyCertToken(e.st, e.key)
	if err != nil || tok != superToken {
		t.Fatalf("ProxyCertToken = %q, %v", tok, err)
	}
	page = expectStatus(t, e.get("/settings", super.c), http.StatusOK, "settings")
	if !strings.Contains(page, `value="`+strconv.FormatInt(superID, 10)+`" selected`) {
		t.Fatalf("chosen token not selected:\n%s", page)
	}
	if strings.Contains(page, superToken) {
		t.Fatal("token value in the page")
	}

	// The owner demoted: the token is no longer used.
	if _, err := e.pdb.Exec(`UPDATE admins SET role='domain' WHERE username='admin'`); err != nil {
		t.Fatal(err)
	}
	if _, err := ProxyCertToken(e.st, e.key); !errors.Is(err, ErrNoProxyCertToken) {
		t.Fatalf("demoted owner: %v", err)
	}
	if _, err := e.pdb.Exec(`UPDATE admins SET role='super' WHERE username='admin'`); err != nil {
		t.Fatal(err)
	}

	// Cleared: back to the manual files.
	res = e.post(super, "/settings/proxy-cert", url.Values{"token_id": {""}})
	expectStatus(t, res, http.StatusSeeOther, "clear")
	if _, err := ProxyCertToken(e.st, e.key); !errors.Is(err, ErrNoProxyCertToken) {
		t.Fatalf("cleared: %v", err)
	}
	if v, err := e.st.GetSetting(ProxyCertTokenSetting); err != nil && !errors.Is(err, store.ErrNotFound) || v != "" {
		t.Fatalf("setting after clear = %q, %v", v, err)
	}
}

// In proxy mode a self-signed (or missing) certificate is shown as a loud
// warning to super admins on the dashboard and on /settings; outside proxy
// mode, or for domain admins, nothing.
func TestProxyCertWarning(t *testing.T) {
	changed := 0
	e := newProxyEnv(t, &changed)
	warn := tr("proxy.cert_warning_manual")
	super := e.loginAs("admin")
	for _, p := range []string{"/", "/settings"} {
		if b := expectStatus(t, e.get(p, super.c), http.StatusOK, p); !strings.Contains(b, warn) {
			t.Fatalf("%s: warning missing:\n%s", p, b)
		}
	}
	dom := e.loginAs("dadmin")
	if b := expectStatus(t, e.get("/", dom.c), http.StatusOK, "/ as domain admin"); strings.Contains(b, warn) {
		t.Fatal("domain admin sees the certificate warning")
	}
	id := e.addToken(super, "cf-super", superToken)
	expectStatus(t, e.post(super, "/settings/proxy-cert", url.Values{"token_id": {strconv.FormatInt(id, 10)}}), http.StatusSeeOther, "choose")
	if b := expectStatus(t, e.get("/", super.c), http.StatusOK, "/"); !strings.Contains(b, tr("proxy.cert_warning_dns01")) {
		t.Fatalf("DNS-01 pending warning missing:\n%s", b)
	}

	plain := newDNSEnv(t)
	s := plain.loginAs("admin")
	for _, p := range []string{"/", "/settings"} {
		b := expectStatus(t, plain.get(p, s.c), http.StatusOK, p)
		if strings.Contains(b, warn) || strings.Contains(b, `action="/settings/proxy-cert"`) {
			t.Fatalf("%s: proxy mode UI outside proxy mode", p)
		}
	}
	expectStatus(t, plain.post(s, "/settings/proxy-cert", url.Values{"token_id": {""}}), http.StatusNotFound, "proxy-cert outside proxy mode")
}

// Another super admin's chosen token is not in this admin's list (the form
// shows "none"): saving keeps it; only the explicit "clear" removes it.
func TestProxyCertOtherAdminsTokenKept(t *testing.T) {
	changed := 0
	e := newProxyEnv(t, &changed)
	if _, err := e.st.CreateAdmin("admin2", "password123", "super", nil); err != nil {
		t.Fatal(err)
	}
	s1 := e.loginAs("admin")
	id := e.addToken(s1, "cf-super", superToken)
	expectStatus(t, e.post(s1, "/settings/proxy-cert", url.Values{"token_id": {strconv.FormatInt(id, 10)}}), http.StatusSeeOther, "choose")
	s2 := e.loginAs("admin2")
	page := expectStatus(t, e.get("/settings", s2.c), http.StatusOK, "settings as admin2")
	if !strings.Contains(page, `name="clear"`) {
		t.Fatalf("no clear checkbox:\n%s", page)
	}
	expectStatus(t, e.post(s2, "/settings/proxy-cert", url.Values{"token_id": {""}}), http.StatusSeeOther, "save none")
	if tok, err := ProxyCertToken(e.st, e.key); err != nil || tok != superToken {
		t.Fatalf("token after a plain save: %q, %v", tok, err)
	}
	expectStatus(t, e.post(s2, "/settings/proxy-cert", url.Values{"token_id": {""}, "clear": {"1"}}), http.StatusSeeOther, "clear")
	if _, err := ProxyCertToken(e.st, e.key); !errors.Is(err, ErrNoProxyCertToken) {
		t.Fatalf("after clear: %v", err)
	}
}
