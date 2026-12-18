package main

import (
	"bufio"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mailbaa/internal/db"
	"mailbaa/internal/store"
)

func TestRunMigrate(t *testing.T) {
	var out bytes.Buffer
	p := filepath.Join(t.TempDir(), "m.db")
	if code := run([]string{"migrate", "-db", p}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if code := run([]string{"bogus"}, strings.NewReader(""), &out); code != 2 {
		t.Fatalf("code %d", code)
	}
}

func TestCLICreateAdmin(t *testing.T) {
	var out bytes.Buffer
	p := filepath.Join(t.TempDir(), "a.db")
	code := run([]string{"admin", "create", "-db", p, "-username", "Root", "-password-stdin", "-role", "super"},
		strings.NewReader("password123\r\n"), &out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := store.New(d).CheckAdminLogin("root", "password123"); err != nil {
		t.Fatal(err)
	}
	// Duplicate and short password fail.
	if code := run([]string{"admin", "create", "-db", p, "-username", "root", "-password-stdin", "-role", "super"},
		strings.NewReader("password123\n"), &out); code == 0 {
		t.Fatal("duplicate accepted")
	}
	if code := run([]string{"admin", "create", "-db", p, "-username", "x", "-password-stdin", "-role", "super"},
		strings.NewReader("short\n"), &out); code == 0 {
		t.Fatal("short password accepted")
	}
}

func TestCLICreateDomainAdminWithDomains(t *testing.T) {
	var out bytes.Buffer
	p := filepath.Join(t.TempDir(), "a.db")
	d, err := db.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	st := store.New(d)
	dom, err := st.CreateDomain(store.Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	code := run([]string{"admin", "create", "-db", p, "-username", "da", "-password-stdin", "-role", "domain", "-domains", strconv.FormatInt(dom.ID, 10)},
		strings.NewReader("password123\n"), &out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	d, _ = db.Open(p)
	defer d.Close()
	a, err := store.New(d).GetAdminByUsername("da")
	if err != nil || len(a.DomainIDs) != 1 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestPrepareServe(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), DKIMDir: filepath.Join(dir, "dkim"), CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	h, closeFn, err := prepare(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if h == nil {
		t.Fatal("nil handler")
	}
	d, _ := db.Open(cfg.DBPath)
	defer d.Close()
	if v, _ := store.New(d).GetSetting("hostname"); v != "mail.example.com" {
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
	if _, _, err := prepare(serveConfig{DBPath: cfg.DBPath, DKIMDir: cfg.DKIMDir}); err == nil {
		t.Fatal("empty hostname accepted")
	}
}

func TestHTTPRedirectHandler(t *testing.T) {
	var gotPath string
	challenge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Write([]byte("keyauth"))
	})
	h := newHTTPRedirectHandler("mail.example.com", challenge)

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
	h = newHTTPRedirectHandler("mail.example.com", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil))
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("nil challenge: status = %d, want 308", rec.Code)
	}
}
