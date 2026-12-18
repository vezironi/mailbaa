package db

import (
	"path/filepath"
	"testing"
)

// 0003 adds domains.spam_action; existing rows become 'reject'.
func TestMigrationSpamAction(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO domains(name) VALUES('a.com')`); err != nil {
		t.Fatal(err)
	}
	var v string
	if err := d.QueryRow(`SELECT spam_action FROM domains WHERE name='a.com'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != "reject" {
		t.Fatalf("default spam_action = %q", v)
	}
	if _, err := d.Exec(`UPDATE domains SET spam_action='junk'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE domains SET spam_action='other'`); err == nil {
		t.Fatal("CHECK constraint missing")
	}
}
