package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"

	"mailbaa/internal/secret"
	"mailbaa/internal/tlscert"
	"mailbaa/internal/web"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type nopDNS struct{}

func (nopDNS) Present(_, _, _ string) error { return nil }
func (nopDNS) CleanUp(_, _, _ string) error { return nil }

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// The DNS-01 provider of proxy mode is built with the Cloudflare token the
// super admin chose (decrypted from the panel DB) and with nothing else: no
// token chosen, or a domain admin's token written into the setting, means
// no provider (the manual certificate files are used). The token never
// reaches the log.
func TestDNS01UsesCloudflareToken(t *testing.T) {
	const tok = "cfTOKEN_secret_value_0123456789abcdef"
	dir := t.TempDir()
	logs := &syncBuf{}
	var certTok func() (string, error)
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"), SecretKeyPath: filepath.Join(dir, "panel", "secret.key"),
		DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com", Proxy: true,
		SetCertToken: func(f func() (string, error)) { certTok = f }}
	_, st, closeFn, err := prepare(cfg, logs)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if certTok == nil {
		t.Fatal("prepare did not hand over the certificate token source")
	}
	var got []string
	newProv := func(token string) (challenge.Provider, error) { got = append(got, token); return nopDNS{}, nil }
	prov := dnsProviderFunc(certTok, newProv)

	if _, err := prov(); !errors.Is(err, tlscert.ErrNoDNSProvider) {
		t.Fatalf("no token chosen: %v", err)
	}
	key, err := secret.LoadOrCreateKey(cfg.SecretKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	addToken := func(user, role string) int64 {
		a, err := st.CreateAdmin(user, "password123", role, nil)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := secret.Seal(key, []byte(tok+user))
		if err != nil {
			t.Fatal(err)
		}
		ct, err := st.AddCFToken(a.ID, "cf-"+user, sealed, "abcd")
		if err != nil {
			t.Fatal(err)
		}
		return ct.ID
	}
	superID := addToken("root", "super")
	domID := addToken("dom", "domain")

	if err := st.SetSetting(web.ProxyCertTokenSetting, fmt.Sprint(domID)); err != nil {
		t.Fatal(err)
	}
	if _, err := prov(); !errors.Is(err, tlscert.ErrNoDNSProvider) || len(got) != 0 {
		t.Fatalf("domain admin's token: %v, provider built with %d tokens", err, len(got))
	}
	if err := st.SetSetting(web.ProxyCertTokenSetting, fmt.Sprint(superID)); err != nil {
		t.Fatal(err)
	}
	p, err := prov()
	if err != nil || p == nil {
		t.Fatalf("provider: %v %v", p, err)
	}
	if len(got) != 1 || got[0] != tok+"root" {
		t.Fatalf("provider built with %q", got)
	}

	// Through the ACME manager: the provider is asked for the order (the
	// unreachable CA then fails it), and nothing logged holds the token.
	mgr := &tlscert.Manager{Dir: cfg.CertsDir, Hostname: cfg.Hostname, CADirURL: "https://127.0.0.1:1/directory",
		DNSProvider: prov, Logf: func(f string, a ...any) { fmt.Fprintf(logs, f+"\n", a...) }}
	err = mgr.ObtainHTTP01(context.Background())
	if err == nil {
		t.Fatal("order against an unreachable CA succeeded")
	}
	fmt.Fprintln(logs, err)
	if len(got) != 2 {
		t.Fatalf("provider asked %d times, want 2", len(got))
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatalf("token logged:\n%s", logs.String())
	}
	// The real provider takes the token from its config, not from the
	// environment.
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "")
	t.Setenv("CF_DNS_API_TOKEN", "")
	if p, err := newCloudflareProvider(tok); err != nil || p == nil {
		t.Fatalf("cloudflare provider: %v", err)
	}
}

// Proxy mode serves the panel on one plain-HTTP listener for the reverse
// proxy: no :80 (no ACME HTTP-01, no redirect) and no :443. The ACME
// manager runs in DNS-01 mode (here without a token: it says so and orders
// nothing). The Thunderbird HTTP autoconfig path is answered on the proxy
// listener, and X-Forwarded-For from the trusted proxy names the client.
func TestProxyModeNoACMEHTTP(t *testing.T) {
	dir := t.TempDir()
	httpAddr, httpsAddr := freePort(t), freePort(t)
	args := []string{"-db", filepath.Join(dir, "s.db"), "-panel-db", filepath.Join(dir, "panel", "p.db"),
		"-secret-key", filepath.Join(dir, "panel", "secret.key"), "-agent-token", "", "-dkim-dir", filepath.Join(dir, "dkim"),
		"-certs-dir", filepath.Join(dir, "certs"), "-internal", "", "-policy", "", "-hostname", "mail.example.com",
		"-http", httpAddr, "-https", httpsAddr, "-proxy", "-listen", "127.0.0.1:0", "-trusted-proxy", "127.0.0.1/32"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &syncBuf{}
	addrs := make(chan map[string]string, 1)
	done := make(chan int, 1)
	go func() { done <- serve(ctx, args, out, func(m map[string]string) { addrs <- m }) }()
	var m map[string]string
	select {
	case m = <-addrs:
	case code := <-done:
		t.Fatalf("serve exited %d:\n%s", code, out.String())
	case <-time.After(20 * time.Second):
		t.Fatalf("serve did not start:\n%s", out.String())
	}
	if len(m) != 1 || m["proxy"] == "" {
		t.Fatalf("listeners = %v, want only proxy", m)
	}
	for _, a := range []string{httpAddr, httpsAddr} {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			t.Fatalf("%s is in use in proxy mode: %v", a, err)
		}
		ln.Close()
	}
	base := "http://" + m["proxy"]
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	get := func(path string) (*http.Response, string) {
		t.Helper()
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	// No ACME challenge handler: the path is just a panel path (login
	// redirect), never an HTTPS redirect.
	if res, b := get("/.well-known/acme-challenge/token123"); res.StatusCode == http.StatusOK || strings.HasPrefix(res.Header.Get("Location"), "https://") {
		t.Fatalf("acme challenge path: %d %s %q", res.StatusCode, res.Header.Get("Location"), b)
	}
	if res, _ := get("/login"); res.StatusCode != http.StatusOK {
		t.Fatalf("/login: %d", res.StatusCode)
	}
	// Autoconfig over plain HTTP (unknown domain: 404, not a redirect).
	if res, _ := get("/mail/config-v1.1.xml?emailaddress=a@yok.com"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("autoconfig: %d", res.StatusCode)
	}
	// What the proxy got over plain HTTP: autoconfig only, the rest is
	// redirected to HTTPS on the hostname (as our own :80 does).
	plain := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("X-Forwarded-Proto", "http")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := plain("/login"); res.StatusCode != http.StatusPermanentRedirect || res.Header.Get("Location") != "https://mail.example.com/login" {
		t.Fatalf("http /login via proxy: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res := plain("/api/v1/domains"); res.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("http API via proxy: %d", res.StatusCode)
	}
	if res := plain("/mail/config-v1.1.xml?emailaddress=a@yok.com"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("http autoconfig via proxy: %d", res.StatusCode)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "no Cloudflare token chosen") {
		if time.Now().After(deadline) {
			t.Fatalf("DNS-01 manager did not report the missing token:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "proxy mode") {
		t.Fatalf("no proxy mode line:\n%s", out.String())
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exited %d:\n%s", code, out.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop")
	}
}
