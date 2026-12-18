package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"mailbaa/internal/db"
)

func newTestStore(t *testing.T) *Store {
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
	return New(d, p)
}

func TestCreateDomainLowercases(t *testing.T) {
	s := newTestStore(t)
	d, err := s.CreateDomain(Domain{Name: "Ornek.COM.", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "ornek.com" || d.ID == 0 {
		t.Fatalf("got %+v", d)
	}
	g, err := s.GetDomainByName("ORNEK.com")
	if err != nil || g.ID != d.ID {
		t.Fatalf("lookup: %v %+v", err, g)
	}
}

func TestCreateDomainIDN(t *testing.T) {
	s := newTestStore(t)
	d, err := s.CreateDomain(Domain{Name: "şirket.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "xn--irket-idb.com" || d.DisplayName != "şirket.com" {
		t.Fatalf("got %+v", d)
	}
	g, err := s.GetDomain(d.ID)
	if err != nil || g.DisplayName != "şirket.com" {
		t.Fatalf("get: %v %+v", err, g)
	}
	g, err = s.GetDomainByName("xn--irket-idb.com")
	if err != nil || g.ID != d.ID {
		t.Fatalf("by name: %v", err)
	}
}

func TestCreateDomainDuplicate(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateDomain(Domain{Name: "a.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDomain(Domain{Name: "A.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}
}

func TestCreateDomainInvalid(t *testing.T) {
	s := newTestStore(t)
	for _, n := range []string{"localhost", "a b.com", ""} {
		if _, err := s.CreateDomain(Domain{Name: n}); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("%q: want ErrInvalidDomain, got %v", n, err)
		}
	}
}

func TestGetDomainNotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetDomain(99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.GetDomainByName("x.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestUpdateDomain(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true, DefaultQuota: 5})
	d.Active = false
	d.MaxMailboxes = 7
	d.SendLimitPerHour = 20
	if err := s.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetDomain(d.ID)
	if g.Active || g.MaxMailboxes != 7 || g.SendLimitPerHour != 20 || g.DefaultQuota != 5 {
		t.Fatalf("got %+v", g)
	}
	if err := s.UpdateDomain(Domain{ID: 999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestDeleteDomainWithMailboxes(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if _, err := s.DB.Exec(`INSERT INTO mailboxes(domain_id,local_part,password_hash,quota) VALUES(?,?,?,?)`, d.ID, "ali", "x", 1); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDomain(d.ID); !errors.Is(err, ErrDomainNotEmpty) {
		t.Fatalf("want ErrDomainNotEmpty, got %v", err)
	}
	if _, err := s.GetDomain(d.ID); err != nil {
		t.Fatalf("domain should remain: %v", err)
	}
}

func TestDeleteEmptyDomain(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if _, err := s.DB.Exec(`INSERT INTO aliases(domain_id,source,goto) VALUES(?,?,?)`, d.ID, "x@a.com", "y@b.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDKIMKey(d.ID, "s", "p", "q"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDomain(d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDomain(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	for _, q := range []struct {
		db  *sql.DB
		tbl string
	}{{s.DB, "aliases"}, {s.PanelDB, "dkim_keys"}} {
		var n int
		q.db.QueryRow(`SELECT count(*) FROM ` + q.tbl).Scan(&n)
		if n != 0 {
			t.Errorf("%s not removed", q.tbl)
		}
	}
	if err := s.DeleteDomain(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestListDomainsScoped(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateDomain(Domain{Name: "a.com"})
	b, _ := s.CreateDomain(Domain{Name: "b.com"})
	s.CreateDomain(Domain{Name: "c.com"})
	all, err := s.ListDomains(nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("all: %v %d", err, len(all))
	}
	sc, err := s.ListDomains([]int64{a.ID, b.ID})
	if err != nil || len(sc) != 2 || sc[0].Name != "a.com" || sc[1].Name != "b.com" {
		t.Fatalf("scoped: %v %+v", err, sc)
	}
	none, err := s.ListDomains([]int64{})
	if err != nil || len(none) != 0 {
		t.Fatalf("empty scope must yield none: %v %d", err, len(none))
	}
}

func TestCreateDomainDefaultQuota(t *testing.T) {
	s := newTestStore(t)
	d, err := s.CreateDomain(Domain{Name: "kota.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.DefaultQuota != 1073741824 {
		t.Fatalf("default quota %d", d.DefaultQuota)
	}
	d2, _ := s.CreateDomain(Domain{Name: "kota2.com", Active: true, DefaultQuota: 5})
	if d2.DefaultQuota != 5 {
		t.Fatalf("explicit quota overwritten: %d", d2.DefaultQuota)
	}
}
