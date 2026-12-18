package db

import (
	"path/filepath"
	"testing"
)

func TestMigrateCreatesTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"domains", "mailboxes", "aliases", "domain_aliases", "admins", "admin_domains", "dkim_keys", "sessions", "settings", "schema_migrations"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("table %s missing", name)
		}
	}
}

func TestMigrateIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	var before, after int
	d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&before)
	if err := Migrate(d); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&after)
	if before == 0 || before != after {
		t.Errorf("before=%d after=%d", before, after)
	}
}

func TestPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var mode string
	var fk, bt int
	d.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	d.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	d.QueryRow(`PRAGMA busy_timeout`).Scan(&bt)
	if mode != "wal" || fk != 1 || bt != 5000 {
		t.Errorf("mode=%s fk=%d bt=%d", mode, fk, bt)
	}
}

func TestConcurrentReadDuringWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := Migrate(a); err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	tx, err := a.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO domains(name) VALUES('example.com')`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := b.QueryRow(`SELECT count(*) FROM domains`).Scan(&n); err != nil {
		t.Fatalf("read during write: %v", err)
	}
	if n != 0 {
		t.Errorf("uncommitted row visible: %d", n)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	b.QueryRow(`SELECT count(*) FROM domains`).Scan(&n)
	if n != 1 {
		t.Errorf("after commit n=%d", n)
	}
}
