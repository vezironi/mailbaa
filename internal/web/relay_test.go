package web

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mailbaa/internal/agent"
	"mailbaa/internal/secret"
)

func relayForm(over map[string]string) url.Values {
	f := url.Values{"enabled": {"1"}, "host": {"email-smtp.eu-west-1.amazonaws.com"}, "port": {"587"},
		"username": {"AKIAEXAMPLE"}, "password": {"Relay-Secret-Pw1"}, "spf_include": {"amazonses.com"}}
	for k, v := range over {
		f.Set(k, v)
	}
	return f
}

func withRelay(pf *fakeAgent, file string) func(*Config) {
	return func(c *Config) {
		c.Agents = Agents{Postfix: pf, Dovecot: &fakeAgent{}}
		c.RelayFile = file
	}
}

func TestRelaySettingsSuperOnlyEncrypted(t *testing.T) {
	pf := &fakeAgent{}
	file := filepath.Join(t.TempDir(), "relay", "relay.json")
	e := newScopedWith(t, withRelay(pf, file))
	da := e.loginAs("dadmin")
	expectStatus(t, e.get("/settings/relay", da.c), 403, "domain admin GET /settings/relay")
	expectStatus(t, e.post(da, "/settings/relay", relayForm(nil)), 403, "domain admin POST /settings/relay")
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("domain admin wrote relay.json")
	}

	sa := e.loginAs("admin")
	res := e.post(sa, "/settings/relay", relayForm(nil))
	expectStatus(t, res, 303, "super POST /settings/relay")
	if loc := res.Header.Get("Location"); loc != "/settings/relay?saved=1" {
		t.Fatalf("redirect %q", loc)
	}
	// The password is stored sealed, never in clear.
	var raw string
	if err := e.pdb.QueryRow(`SELECT value FROM settings WHERE key='relay'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "Relay-Secret-Pw1") {
		t.Fatalf("password stored in clear: %s", raw)
	}
	var rs relaySettings
	if err := json.Unmarshal([]byte(raw), &rs); err != nil {
		t.Fatal(err)
	}
	pt, err := secret.Open(bytes.Repeat([]byte{7}, 32), rs.PasswordSealed)
	if err != nil || string(pt) != "Relay-Secret-Pw1" {
		t.Fatalf("sealed password: %q %v", pt, err)
	}
	// The page never shows the password.
	page := body(t, e.get("/settings/relay", sa.c))
	if strings.Contains(page, "Relay-Secret-Pw1") || !strings.Contains(page, "email-smtp.eu-west-1.amazonaws.com") {
		t.Fatalf("page:\n%s", page)
	}
	// Empty password on edit keeps the old one.
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(map[string]string{"password": "", "port": "465"})), 303, "edit keep password")
	c, err := agent.ReadRelayConfig(file)
	if err != nil || c.Password != "Relay-Secret-Pw1" || c.Port != 465 {
		t.Fatalf("relay.json after edit: %+v %v", c, err)
	}
	// Invalid values are refused and nothing changes.
	for name, over := range map[string]map[string]string{
		"bad host":        {"host": "a.com\nrelayhost=x"},
		"bracket host":    {"host": "[a.com]:25"},
		"bad port":        {"port": "2525"},
		"colon user":      {"username": "a:b"},
		"newline pass":    {"password": "x\ny"},
		"bad spf include": {"spf_include": "amazonses.com -all"},
	} {
		res := e.post(sa, "/settings/relay", relayForm(over))
		expectStatus(t, res, 422, name)
	}
	c2, _ := agent.ReadRelayConfig(file)
	if c2 != c {
		t.Fatalf("invalid post changed relay.json: %+v", c2)
	}
}

func TestRelayFirstSaveNeedsPassword(t *testing.T) {
	pf := &fakeAgent{}
	file := filepath.Join(t.TempDir(), "relay.json")
	e := newScopedWith(t, withRelay(pf, file))
	sa := e.loginAs("admin")
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(map[string]string{"password": ""})), 422, "user without password")
	// No credentials at all is allowed (IP-authorized relay).
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(map[string]string{"username": "", "password": ""})), 303, "no auth")
}

func TestRelayFilesWritten(t *testing.T) {
	pf := &fakeAgent{}
	file := filepath.Join(t.TempDir(), "relay", "relay.json")
	e := newScopedWith(t, withRelay(pf, file))
	sa := e.loginAs("admin")
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(nil)), 303, "save")
	c, err := agent.ReadRelayConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	want := agent.RelayConfig{Enabled: true, Host: "email-smtp.eu-west-1.amazonaws.com", Port: 587, Username: "AKIAEXAMPLE", Password: "Relay-Secret-Pw1"}
	if c != want {
		t.Fatalf("relay.json = %+v", c)
	}
	if !pf.called("relay") {
		t.Fatalf("postfix agent not asked to apply: %v", pf.calls)
	}
	// The form sends a hidden enabled=0 before the checkbox's 1.
	f := relayForm(nil)
	f["enabled"] = []string{"0", "1"}
	expectStatus(t, e.post(sa, "/settings/relay", f), 303, "save with hidden field")
	if c, _ := agent.ReadRelayConfig(file); !c.Enabled {
		t.Fatal("hidden enabled=0 + checkbox 1 disabled the relay")
	}
	// Disable: relay.json holds no credentials, the agent applies again.
	pf.calls = nil
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(map[string]string{"enabled": "0"})), 303, "disable")
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "Relay-Secret-Pw1") || strings.Contains(string(b), "AKIAEXAMPLE") {
		t.Fatalf("disabled relay.json keeps credentials: %s", b)
	}
	if c, _ := agent.ReadRelayConfig(file); c.Enabled {
		t.Fatal("still enabled")
	}
	if !pf.called("relay") {
		t.Fatal("agent not called on disable")
	}
	// Agent down: saved, with a warning.
	pf.err = os.ErrDeadlineExceeded
	res := e.post(sa, "/settings/relay", relayForm(nil))
	expectStatus(t, res, 303, "agent down")
	if loc := res.Header.Get("Location"); !strings.Contains(loc, "warn=relay_apply") {
		t.Fatalf("redirect %q, want a relay_apply warning", loc)
	}
}

func TestSPFIncludeFlowsToWizard(t *testing.T) {
	pf := &fakeAgent{}
	e := newScopedWith(t, withRelay(pf, filepath.Join(t.TempDir(), "relay.json")))
	if err := e.st.SetSetting("hostname", "mail.example.net"); err != nil {
		t.Fatal(err)
	}
	sa := e.loginAs("admin")
	spfOf := func() string {
		page := body(t, e.get("/domains/"+itoa(e.own.ID)+"/dns", sa.c))
		for _, l := range strings.Split(page, "\n") {
			if strings.Contains(l, "v=spf1") {
				return l
			}
		}
		t.Fatalf("no SPF line:\n%s", page)
		return ""
	}
	if l := spfOf(); strings.Contains(l, "include:") {
		t.Fatalf("include without relay: %s", l)
	}
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(nil)), 303, "save relay")
	if l := spfOf(); !strings.Contains(l, "v=spf1 mx include:amazonses.com -all") {
		t.Fatalf("wizard SPF without the relay include: %s", l)
	}
	// The DNS check expects it too.
	p, err := e.h.(*Server).relaySPFInclude()
	if err != nil {
		t.Fatal(err)
	}
	if p != "amazonses.com" {
		t.Fatalf("dnscheck SPFInclude = %q", p)
	}
	// Relay off: no include.
	expectStatus(t, e.post(sa, "/settings/relay", relayForm(map[string]string{"enabled": "0"})), 303, "disable relay")
	if l := spfOf(); strings.Contains(l, "include:") {
		t.Fatalf("include with relay off: %s", l)
	}
}
