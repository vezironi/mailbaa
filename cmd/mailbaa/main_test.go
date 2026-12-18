package main

import (
	"bytes"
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
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), DKIMDir: filepath.Join(dir, "dkim"), Hostname: "mail.example.com"}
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
	if _, _, err := prepare(serveConfig{DBPath: cfg.DBPath, DKIMDir: cfg.DKIMDir}); err == nil {
		t.Fatal("empty hostname accepted")
	}
}
