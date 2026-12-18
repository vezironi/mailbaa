package dkim

import (
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/db"
	"mailbaa/internal/store"
)

func newStore(t *testing.T) *store.Store {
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
	return store.New(d, p)
}

func mkDomain(t *testing.T, s *store.Store, name string) store.Domain {
	t.Helper()
	d, err := s.CreateDomain(store.Domain{Name: name, Active: true})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestGenerateSelectorFormat(t *testing.T) {
	sel, priv, pub, err := Generate(1, time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if sel != "mb20261218" {
		t.Fatalf("selector = %q", sel)
	}
	if !strings.HasPrefix(priv, "-----BEGIN PRIVATE KEY-----") || pub == "" {
		t.Fatalf("bad key material")
	}
}

func TestTXTValueParses(t *testing.T) {
	_, _, pub, err := Generate(1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	v := TXTValue(pub)
	const prefix = "v=DKIM1; k=rsa; p="
	if !strings.HasPrefix(v, prefix) {
		t.Fatalf("txt = %q", v)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	type bitser interface{ Size() int }
	if k.(bitser).Size() != 256 {
		t.Fatalf("not RSA 2048")
	}
}

func TestWriteFilesMap(t *testing.T) {
	s := newStore(t)
	a, b := mkDomain(t, s, "b.example"), mkDomain(t, s, "a.example")
	if err := s.CreateDomainAlias("alias.example", a.ID); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, d := range []store.Domain{a, b} {
		if err := EnsureForDomain(s, dir, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteFiles(dir, s); err != nil {
		t.Fatal(err)
	}
	selA, _, _ := s.ActiveDKIMKey(a.ID)
	selB, _, _ := s.ActiveDKIMKey(b.ID)
	m, err := os.ReadFile(filepath.Join(dir, "selectors.map"))
	if err != nil {
		t.Fatal(err)
	}
	want := "a.example " + selA + "\nalias.example " + selA + "\nb.example " + selB + "\n"
	if string(m) != want {
		t.Fatalf("map = %q want %q", m, want)
	}
	for _, f := range []string{"a.example." + selA + ".key", "alias.example." + selA + ".key", "b.example." + selB + ".key"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
			t.Fatalf("%s perm = %v", f, st.Mode().Perm())
		}
	}
}

func TestWriteFilesRemovesStale(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "a.example")
	dir := t.TempDir()
	if err := EnsureForDomain(s, dir, d.ID); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "gone.example.mb20200101.key")
	if err := os.WriteFile(stale, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := WriteFiles(dir, s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale file still present: %v", err)
	}
	sel, _, _ := s.ActiveDKIMKey(d.ID)
	if _, err := os.Stat(filepath.Join(dir, "a.example."+sel+".key")); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureForDomainIdempotent(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "a.example")
	dir := t.TempDir()
	if err := EnsureForDomain(s, dir, d.ID); err != nil {
		t.Fatal(err)
	}
	sel1, pub1, _ := s.ActiveDKIMKey(d.ID)
	if err := EnsureForDomain(s, dir, d.ID); err != nil {
		t.Fatal(err)
	}
	sel2, pub2, _ := s.ActiveDKIMKey(d.ID)
	if sel1 != sel2 || pub1 != pub2 {
		t.Fatal("key changed on second call")
	}
	var n int
	s.PanelDB.QueryRow(`SELECT count(*) FROM dkim_keys`).Scan(&n)
	if n != 1 {
		t.Fatalf("keys = %d", n)
	}
}
