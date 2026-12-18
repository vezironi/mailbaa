package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func relayEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newEnv(t, "postfix")
	e.srv.cfg.PostfixDir = filepath.Join(e.dir, "etc-postfix")
	if err := os.MkdirAll(e.srv.cfg.PostfixDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return e
}

func writeRelay(t *testing.T, e *testEnv, c RelayConfig) {
	t.Helper()
	if err := WriteRelayConfig(e.srv.cfg.RelayFile, c); err != nil {
		t.Fatal(err)
	}
}

func TestRelayConfigValidate(t *testing.T) {
	ok := RelayConfig{Enabled: true, Host: "email-smtp.eu-west-1.amazonaws.com", Port: 587, Username: "AKIAXX", Password: "p@ss:w0rd with space"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	bad := map[string]RelayConfig{
		"newline in host":     {Enabled: true, Host: "a.com\nrelayhost=evil", Port: 587},
		"bracket in host":     {Enabled: true, Host: "[a.com]", Port: 587},
		"space in host":       {Enabled: true, Host: "a .com", Port: 587},
		"comma in host":       {Enabled: true, Host: "a.com,b.com", Port: 587},
		"empty host":          {Enabled: true, Host: "", Port: 587},
		"underscore label":    {Enabled: true, Host: "a_b.com", Port: 587},
		"leading hyphen":      {Enabled: true, Host: "-a.com", Port: 587},
		"long label":          {Enabled: true, Host: strings.Repeat("a", 64) + ".com", Port: 587},
		"port 2525":           {Enabled: true, Host: "a.com", Port: 2525},
		"colon in user":       {Enabled: true, Host: "a.com", Port: 587, Username: "a:b", Password: "x"},
		"space in user":       {Enabled: true, Host: "a.com", Port: 587, Username: "a b", Password: "x"},
		"newline in password": {Enabled: true, Host: "a.com", Port: 587, Username: "a", Password: "x\n[evil]:25 u:p"},
		"edge space password": {Enabled: true, Host: "a.com", Port: 587, Username: "a", Password: " x"},
		"user without pass":   {Enabled: true, Host: "a.com", Port: 587, Username: "a"},
		"pass without user":   {Enabled: true, Host: "a.com", Port: 587, Password: "x"},
	}
	for name, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Disabled needs nothing.
	if err := (RelayConfig{}).Validate(); err != nil {
		t.Fatalf("disabled: %v", err)
	}
}

func TestRelayApplyEnabled(t *testing.T) {
	e := relayEnv(t)
	writeRelay(t, e, RelayConfig{Enabled: true, Host: "smtp.relay.example", Port: 587, Username: "user@x", Password: "s3cret:pw"})
	res := e.do("POST", "/relay/apply", "", testToken)
	if res.Code != 200 {
		t.Fatalf("status %d: %s", res.Code, res.Body)
	}
	pw := filepath.Join(e.srv.cfg.PostfixDir, "relay", "sasl_passwd")
	b, err := os.ReadFile(pw)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[smtp.relay.example]:587 user@x:s3cret:pw\n" {
		t.Fatalf("sasl_passwd = %q", b)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(pw)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("sasl_passwd mode %v", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(pw))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("relay dir mode %v", di.Mode().Perm())
		}
	}
	calls := strings.Join(e.run.called(), "\n")
	for _, want := range []string{
		"postmap lmdb:" + pw,
		"postconf -e relayhost=[smtp.relay.example]:587 smtp_sasl_auth_enable=yes smtp_sasl_password_maps=lmdb:" + pw +
			" smtp_sasl_security_options=noanonymous smtp_sasl_tls_security_options=noanonymous smtp_tls_security_level=secure smtp_tls_wrappermode=no",
		"postfix reload",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing command %q in\n%s", want, calls)
		}
	}
	// Port 465: TLS wrapper mode.
	e2 := relayEnv(t)
	writeRelay(t, e2, RelayConfig{Enabled: true, Host: "smtp.relay.example", Port: 465, Username: "u", Password: "p"})
	if res := e2.do("POST", "/relay/apply", "", testToken); res.Code != 200 {
		t.Fatalf("465: %d %s", res.Code, res.Body)
	}
	if !strings.Contains(strings.Join(e2.run.called(), "\n"), "smtp_tls_security_level=secure smtp_tls_wrappermode=yes") {
		t.Fatalf("465 without wrapper mode: %v", e2.run.called())
	}
}

func TestRelayApplyDisabledClears(t *testing.T) {
	e := relayEnv(t)
	writeRelay(t, e, RelayConfig{Enabled: true, Host: "smtp.relay.example", Port: 587, Username: "u", Password: "p"})
	if res := e.do("POST", "/relay/apply", "", testToken); res.Code != 200 {
		t.Fatal(res.Body)
	}
	pw := filepath.Join(e.srv.cfg.PostfixDir, "relay", "sasl_passwd")
	os.WriteFile(pw+".lmdb", []byte("x"), 0o600) // what postmap would make
	e.run.calls = nil
	writeRelay(t, e, RelayConfig{Enabled: false, Host: "smtp.relay.example", Port: 587, Username: "u", Password: "p"})
	if res := e.do("POST", "/relay/apply", "", testToken); res.Code != 200 {
		t.Fatal(res.Body)
	}
	for _, f := range []string{pw, pw + ".lmdb"} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s still exists", f)
		}
	}
	calls := strings.Join(e.run.called(), "\n")
	want := "postconf -e relayhost= smtp_tls_security_level=may smtp_tls_wrappermode=no"
	unset := "postconf -X smtp_sasl_auth_enable smtp_sasl_password_maps smtp_sasl_security_options smtp_sasl_tls_security_options"
	if !strings.Contains(calls, want) || !strings.Contains(calls, unset) || !strings.Contains(calls, "postfix reload") {
		t.Fatalf("calls:\n%s\nwant %q and %q", calls, want, unset)
	}
	// No relay.json at all: same as disabled.
	os.Remove(e.srv.cfg.RelayFile)
	e.run.calls = nil
	if res := e.do("POST", "/relay/apply", "", testToken); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if !strings.Contains(strings.Join(e.run.called(), "\n"), want) {
		t.Fatalf("missing file: %v", e.run.called())
	}
	// Enabled without credentials: TLS still verified, SASL settings unset.
	e.run.calls = nil
	writeRelay(t, e, RelayConfig{Enabled: true, Host: "smtp.relay.example", Port: 25})
	if res := e.do("POST", "/relay/apply", "", testToken); res.Code != 200 {
		t.Fatal(res.Body)
	}
	calls = strings.Join(e.run.called(), "\n")
	if !strings.Contains(calls, "postconf -e relayhost=[smtp.relay.example]:25 smtp_tls_security_level=secure smtp_tls_wrappermode=no") ||
		!strings.Contains(calls, unset) {
		t.Fatalf("no-auth relay calls:\n%s", calls)
	}
}

func TestRelayApplyRejectsInjection(t *testing.T) {
	e := relayEnv(t)
	dir := filepath.Dir(e.srv.cfg.RelayFile)
	os.MkdirAll(dir, 0o700)
	// Written by hand: WriteRelayConfig would refuse it.
	os.WriteFile(e.srv.cfg.RelayFile, []byte(`{"enabled":true,"host":"a.com relayhost=[evil]","port":587}`), 0o600)
	res := e.do("POST", "/relay/apply", "", testToken)
	if res.Code != 400 {
		t.Fatalf("status %d, want 400", res.Code)
	}
	if calls := e.run.called(); len(calls) != 0 {
		t.Fatalf("commands ran: %v", calls)
	}
	if err := WriteRelayConfig(e.srv.cfg.RelayFile, RelayConfig{Enabled: true, Host: "a.com\n", Port: 587}); err == nil {
		t.Fatal("WriteRelayConfig accepted a bad host")
	}
	// Dovecot role has no relay endpoint.
	d := newEnv(t, "dovecot")
	if res := d.do("POST", "/relay/apply", "", testToken); res.Code != 404 && res.Code != 405 {
		t.Fatalf("dovecot /relay/apply: %d", res.Code)
	}
	// Token required.
	if res := e.do("POST", "/relay/apply", "", ""); res.Code != 401 {
		t.Fatalf("no token: %d", res.Code)
	}
}
