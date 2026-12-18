package dkim

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/store"
)

var day19 = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

func readMap(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "selectors.map"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func keyFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*.key"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range m {
		m[i] = filepath.Base(m[i])
	}
	return m
}

func TestRotateCreatesPendingNotWritten(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.AddDKIMKey(d.ID, "mb20261201", "PRIV-OLD", "PUBOLD"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := WriteFiles(dir, s); err != nil {
		t.Fatal(err)
	}
	before := readMap(t, dir)

	sel, err := Rotate(s, d.ID, day19)
	if err != nil {
		t.Fatal(err)
	}
	if sel != "mb20261219" {
		t.Fatalf("selector = %q", sel)
	}
	psel, pub, ok, err := s.PendingDKIMKey(d.ID)
	if err != nil || !ok || psel != sel || pub == "" || pub == "PUBOLD" {
		t.Fatalf("pending = %q %q %v %v", psel, pub, ok, err)
	}
	// The active key is untouched.
	if asel, apub, err := s.ActiveDKIMKey(d.ID); err != nil || asel != "mb20261201" || apub != "PUBOLD" {
		t.Fatalf("active = %q %q %v", asel, apub, err)
	}
	if err := WriteFiles(dir, s); err != nil {
		t.Fatal(err)
	}
	if after := readMap(t, dir); after != before || strings.Contains(after, sel) {
		t.Fatalf("selectors.map changed by a pending key: %q -> %q", before, after)
	}
	for _, f := range keyFiles(t, dir) {
		if strings.Contains(f, sel) {
			t.Fatalf("pending key file written: %s", f)
		}
	}
}

func TestRotateSameDaySuffix(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.AddDKIMKey(d.ID, "mb20261219", "PRIV", "PUB"); err != nil {
		t.Fatal(err)
	}
	sel, err := Rotate(s, d.ID, day19)
	if err != nil {
		t.Fatal(err)
	}
	if sel != "mb20261219b" {
		t.Fatalf("selector = %q, want mb20261219b", sel)
	}
	// Activate it, rotate again the same day: b is taken (active), a too
	// (retired) -> c.
	if err := s.ActivateDKIMKey(d.ID, sel, day19); err != nil {
		t.Fatal(err)
	}
	sel, err = Rotate(s, d.ID, day19)
	if err != nil {
		t.Fatal(err)
	}
	if sel != "mb20261219c" {
		t.Fatalf("selector = %q, want mb20261219c", sel)
	}
}

func TestRotateSuffixExhausted(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.AddDKIMKey(d.ID, "mb20261219", "PRIV", "PUB"); err != nil {
		t.Fatal(err)
	}
	// Fill b..z with retired keys.
	for c := 'b'; c <= 'z'; c++ {
		if _, err := s.PanelDB.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state, retired_at)
			VALUES(?,?,'p','q','retired','2026-12-19T00:00:00Z')`, d.ID, "mb20261219"+string(c)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Rotate(s, d.ID, day19); !errors.Is(err, ErrNoSelector) {
		t.Fatalf("err = %v, want ErrNoSelector", err)
	}
	if _, _, ok, _ := s.PendingDKIMKey(d.ID); ok {
		t.Fatal("pending key created")
	}
}

func TestRotateIdempotentWhilePending(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.AddDKIMKey(d.ID, "mb20261201", "PRIV", "PUB"); err != nil {
		t.Fatal(err)
	}
	sel1, err := Rotate(s, d.ID, day19)
	if err != nil {
		t.Fatal(err)
	}
	_, pub1, _, _ := s.PendingDKIMKey(d.ID)
	sel2, err := Rotate(s, d.ID, day19.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, pub2, _, _ := s.PendingDKIMKey(d.ID)
	if sel1 != sel2 || pub1 != pub2 {
		t.Fatalf("second rotate made a new key: %s/%s", sel1, sel2)
	}
	var n int
	s.PanelDB.QueryRow(`SELECT count(*) FROM dkim_keys WHERE domain_id=? AND state='pending'`, d.ID).Scan(&n)
	if n != 1 {
		t.Fatalf("%d pending keys", n)
	}
	// The store refuses a second pending key outright.
	if err := s.AddPendingDKIMKey(d.ID, "mbother", "p", "q"); !errors.Is(err, store.ErrDKIMPending) {
		t.Fatalf("second pending: %v", err)
	}
}

func TestRotateNeedsActiveKey(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if _, err := Rotate(s, d.ID, day19); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestActivateSwitchesMapAndRetiresOld(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.CreateDomainAlias("alias.example", d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDKIMKey(d.ID, "mb20261201", "PRIV-OLD", "PUBOLD"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sel, err := Rotate(s, d.ID, day19)
	if err != nil {
		t.Fatal(err)
	}
	// Unknown selector or not pending: nothing changes.
	if err := s.ActivateDKIMKey(d.ID, "mb20261201", day19); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("activate active key: %v", err)
	}
	if err := s.ActivateDKIMKey(d.ID+1, sel, day19); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("activate on other domain: %v", err)
	}
	if asel, _, _ := s.ActiveDKIMKey(d.ID); asel != "mb20261201" {
		t.Fatalf("active changed by a failed activation: %s", asel)
	}

	now := day19.Add(time.Hour)
	if err := s.ActivateDKIMKey(d.ID, sel, now); err != nil {
		t.Fatal(err)
	}
	if err := WriteFiles(dir, s); err != nil {
		t.Fatal(err)
	}
	want := "alias.example " + sel + "\nown.example " + sel + "\n"
	if got := readMap(t, dir); got != want {
		t.Fatalf("map = %q want %q", got, want)
	}
	files := strings.Join(keyFiles(t, dir), " ")
	if strings.Contains(files, "mb20261201") || !strings.Contains(files, "own.example."+sel+".key") {
		t.Fatalf("key files: %s", files)
	}
	if _, _, ok, _ := s.PendingDKIMKey(d.ID); ok {
		t.Fatal("still pending")
	}
	ret, err := s.RetiredDKIMKeys(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ret) != 1 || ret[0].Selector != "mb20261201" || !ret[0].RetiredAt.Equal(now) || ret[0].PublicB64 != "PUBOLD" {
		t.Fatalf("retired = %+v", ret)
	}
	var act string
	s.PanelDB.QueryRow(`SELECT activated_at FROM dkim_keys WHERE selector=?`, sel).Scan(&act)
	if act != "2026-12-19T10:00:00Z" {
		t.Fatalf("activated_at = %q", act)
	}
}

func TestWriteFilesConcurrent(t *testing.T) {
	s := newStore(t)
	d := mkDomain(t, s, "own.example")
	if err := s.AddDKIMKey(d.ID, "mb20261201", "PRIV", "PUB"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { errs <- WriteFiles(dir, s) }()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if m := readMap(t, dir); m != "own.example mb20261201\n" {
		t.Fatalf("map = %q", m)
	}
}
