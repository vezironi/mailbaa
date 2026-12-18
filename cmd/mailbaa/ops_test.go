package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mailbaa/internal/db"
	"mailbaa/internal/secret"
	"mailbaa/internal/store"
)

// A panel DB that comes back with another secret.key (a restore that mixed
// two backups) refuses to start with a message naming the cause; the right
// key starts again.
func TestKeyCheckMismatchFailsStartup(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"),
		SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"),
		CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	_, st, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := st.GetSetting(keyCheckSetting)
	closeFn()
	if err != nil || sealed == "" {
		t.Fatalf("key_check not created: %v", err)
	}
	good, err := os.ReadFile(cfg.SecretKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := secret.Open(good, sealed); err != nil || string(b) != keyCheckPlain {
		t.Fatalf("key_check does not open with the key: %q %v", b, err)
	}
	// Second start with the same key: fine.
	if _, _, closeFn, err = prepare(cfg, io.Discard); err != nil {
		t.Fatal(err)
	}
	closeFn()

	other := bytes.Repeat([]byte{9}, secret.KeySize)
	if err := os.WriteFile(cfg.SecretKeyPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prepare(cfg, io.Discard)
	if err == nil {
		t.Fatal("started with a secret.key that does not belong to panel.db")
	}
	for _, want := range []string{"secret.key", "panel.db", "eşleşmiyor", "does not match"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	var out bytes.Buffer
	if code := run([]string{"serve", "-db", cfg.DBPath, "-panel-db", cfg.PanelDBPath, "-secret-key", cfg.SecretKeyPath,
		"-dkim-dir", cfg.DKIMDir, "-certs-dir", cfg.CertsDir, "-agent-token", "", "-hostname", "mail.example.com",
		"-acme=false", "-http", "127.0.0.1:0", "-https", "127.0.0.1:0", "-internal", "", "-policy", ""}, strings.NewReader(""), &out); code != 1 ||
		!strings.Contains(out.String(), "does not match panel.db") {
		t.Fatalf("serve: code %d, output:\n%s", code, out.String())
	}
	if err := os.WriteFile(cfg.SecretKeyPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, closeFn, err = prepare(cfg, io.Discard); err != nil {
		t.Fatalf("right key again: %v", err)
	}
	closeFn()
}

// An existing panel DB from before the key check gets one on its next start.
func TestKeyCheckCreatedForOldPanelDB(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"),
		SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"),
		CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	_, st, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PanelDB.Exec(`DELETE FROM settings WHERE key=?`, keyCheckSetting); err != nil {
		t.Fatal(err)
	}
	closeFn()
	_, st, closeFn, err = prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if v, err := st.GetSetting(keyCheckSetting); err != nil || v == "" {
		t.Fatalf("key_check not recreated: %v", err)
	}
}

// `mailbaa admin reset-2fa` removes the TOTP secret, the recovery codes and
// pending second-factor logins of one admin and warns; others keep theirs.
func TestResetTwoFACLI(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	p, pp := filepath.Join(dir, "a.db"), filepath.Join(dir, "p.db")
	for _, u := range []string{"root", "other"} {
		if code := run([]string{"admin", "create", "-db", p, "-panel-db", pp, "-username", u, "-password-stdin", "-role", "super"},
			strings.NewReader("password123\n"), &out); code != 0 {
			t.Fatalf("create %s: %s", u, out.String())
		}
	}
	st := openTestStore(t, p, pp)
	for _, u := range []string{"root", "other"} {
		a, err := st.GetAdminByUsername(u)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetTOTPPending(a.ID, "sealed-secret"); err != nil {
			t.Fatal(err)
		}
		_, hashes, err := store.NewRecoveryCodes()
		if err != nil {
			t.Fatal(err)
		}
		if err := st.EnableTOTP(a.ID, 100, hashes); err != nil {
			t.Fatal(err)
		}
	}
	root, _ := st.GetAdminByUsername("root")
	if _, err := st.PanelDB.Exec(`INSERT INTO pending_2fa(admin_id, token_hash, expires_at) VALUES(?, 'x', '2099-01-01T00:00:00Z')`, root.ID); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if code := run([]string{"admin", "reset-2fa", "-db", p, "-panel-db", pp, "-username", "ROOT"}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("reset-2fa: code %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "UYARI") || !strings.Contains(out.String(), "WARNING") {
		t.Fatalf("no warning printed:\n%s", out.String())
	}
	ts, err := st.TOTPState(root.ID)
	if err != nil || ts.Enabled || ts.SecretEnc != "" {
		t.Fatalf("root TOTP state after reset: %+v %v", ts, err)
	}
	var n int
	st.PanelDB.QueryRow(`SELECT count(*) FROM recovery_codes WHERE admin_id=?`, root.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("%d recovery codes left", n)
	}
	st.PanelDB.QueryRow(`SELECT count(*) FROM pending_2fa WHERE admin_id=?`, root.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("%d pending 2FA logins left", n)
	}
	other, _ := st.GetAdminByUsername("other")
	if ts, _ := st.TOTPState(other.ID); !ts.Enabled {
		t.Fatal("reset-2fa touched another admin")
	}
	if code := run([]string{"admin", "reset-2fa", "-db", p, "-panel-db", pp, "-username", "nobody"}, strings.NewReader(""), &out); code != 1 {
		t.Fatalf("unknown admin: code %d", code)
	}
	if code := run([]string{"admin", "reset-2fa", "-db", p, "-panel-db", pp}, strings.NewReader(""), &out); code != 2 {
		t.Fatalf("no username: code %d", code)
	}
}

// backup-db writes integrity-checked snapshots of both DBs and prints the
// hostname for the manifest.
func TestBackupDBCLI(t *testing.T) {
	dir := t.TempDir()
	cfg := serveConfig{DBPath: filepath.Join(dir, "s.db"), PanelDBPath: filepath.Join(dir, "panel", "p.db"),
		SecretKeyPath: filepath.Join(dir, "panel", "secret.key"), DKIMDir: filepath.Join(dir, "dkim"),
		CertsDir: filepath.Join(dir, "certs"), Hostname: "mail.example.com"}
	_, _, closeFn, err := prepare(cfg, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	out := filepath.Join(dir, "staging")
	var buf bytes.Buffer
	if code := run([]string{"backup-db", "-db", cfg.DBPath, "-panel-db", cfg.PanelDBPath, "-out", out}, strings.NewReader(""), &buf); code != 0 {
		t.Fatalf("code %d: %s", code, buf.String())
	}
	if !strings.Contains(buf.String(), "hostname=mail.example.com\n") {
		t.Fatalf("output:\n%s", buf.String())
	}
	for _, name := range []string{"mail.db", "panel.db"} {
		d, err := db.Open(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		var ic string
		if err := d.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil || ic != "ok" {
			t.Fatalf("%s: %q %v", name, ic, err)
		}
		d.Close()
	}
	// Run again over the old snapshots.
	if code := run([]string{"backup-db", "-db", cfg.DBPath, "-panel-db", cfg.PanelDBPath, "-out", out}, strings.NewReader(""), &buf); code != 0 {
		t.Fatalf("second run: %s", buf.String())
	}
}

// integrity-check accepts a good snapshot and refuses a damaged or empty file.
func TestIntegrityCheckCLI(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.db")
	d, err := db.Open(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TABLE x(a TEXT); INSERT INTO x VALUES(randomblob(100000))`); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "snap.db")
	if _, err := d.Exec(`VACUUM INTO ?`, snap); err != nil {
		t.Fatal(err)
	}
	d.Close()
	var out bytes.Buffer
	if code := run([]string{"integrity-check", snap}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("good snapshot: code %d: %s", code, out.String())
	}
	b, _ := os.ReadFile(snap)
	for i := 4096; i < len(b) && i < 4096+2000; i++ { // damage page 2
		b[i] ^= 0xff
	}
	bad := filepath.Join(dir, "bad.db")
	os.WriteFile(bad, b, 0o600)
	empty := filepath.Join(dir, "empty.db")
	os.WriteFile(empty, nil, 0o600)
	for _, p := range []string{bad, empty, filepath.Join(dir, "missing.db")} {
		out.Reset()
		if code := run([]string{"integrity-check", snap, p}, strings.NewReader(""), &out); code != 1 {
			t.Fatalf("%s: code %d: %s", p, code, out.String())
		}
	}
}
