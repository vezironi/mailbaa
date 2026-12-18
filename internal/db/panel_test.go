package db

import (
	"path/filepath"
	"testing"
)

func TestMailDBHasNoSecrets(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"admins", "sessions", "settings", "dkim_keys", "admin_domains", "cf_tokens", "dns_checks"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("mail DB still has table %s", name)
		}
	}
}

func TestPanelDBSchema(t *testing.T) {
	d, err := OpenPanel(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := MigratePanel(d); err != nil {
		t.Fatal(err)
	}
	var before int
	d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&before)
	if err := MigratePanel(d); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	var after int
	d.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&after)
	if before == 0 || before != after {
		t.Errorf("schema_migrations before=%d after=%d", before, after)
	}
	for _, name := range []string{"admins", "admin_domains", "sessions", "settings", "dkim_keys", "cf_tokens", "dns_checks"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("panel table %s missing", name)
		}
	}
	for _, name := range []string{"domains", "mailboxes", "aliases", "domain_aliases"} {
		var n int
		d.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name=?`, name).Scan(&n)
		if n != 0 {
			t.Errorf("panel DB has mail table %s", name)
		}
	}
	// dkim_keys.state is constrained; admin_domains has no FK to domains.
	if _, err := d.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state) VALUES(1,'s','p','q','bogus')`); err == nil {
		t.Error("dkim_keys accepted state 'bogus'")
	}
	if _, err := d.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state) VALUES(1,'s','p','q','active')`); err != nil {
		t.Errorf("dkim_keys active insert: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO admins(username, password_hash, role) VALUES('a','h','super')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO admin_domains(admin_id, domain_id) VALUES(1, 999)`); err != nil {
		t.Errorf("admin_domains with mail-DB domain id: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO admin_domains(admin_id, domain_id) VALUES(42, 1)`); err == nil {
		t.Error("admin_domains accepted unknown admin")
	}
}
