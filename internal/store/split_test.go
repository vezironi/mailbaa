package store

import (
	"errors"
	"testing"
)

func countRows(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.PanelDB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeleteDomainCleansPanelRows(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	other, _ := s.CreateDomain(Domain{Name: "b.com", Active: true})
	a, err := s.CreateAdmin("da", "password123", "domain", []int64{d.ID, other.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddDKIMKey(d.ID, "s1", "p", "q"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddDKIMKey(other.ID, "s1", "p", "q"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{d.ID, other.ID} {
		if _, err := s.PanelDB.Exec(`INSERT INTO dns_checks(domain_id, checked_at, result_json) VALUES(?,?,?)`,
			id, "2026-12-19T00:00:00Z", "{}"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteDomain(d.ID); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"admin_domains", "dkim_keys", "dns_checks"} {
		if n := countRows(t, s, `SELECT count(*) FROM `+tbl+` WHERE domain_id=?`, d.ID); n != 0 {
			t.Errorf("%s: %d rows left for deleted domain", tbl, n)
		}
		if n := countRows(t, s, `SELECT count(*) FROM `+tbl+` WHERE domain_id=?`, other.ID); n != 1 {
			t.Errorf("%s: other domain rows = %d, want 1", tbl, n)
		}
	}
	got, err := s.GetAdmin(a.ID)
	if err != nil || len(got.DomainIDs) != 1 || got.DomainIDs[0] != other.ID {
		t.Fatalf("admin after delete: %+v %v", got, err)
	}
}

func TestSetAdminDomainsValidatesAgainstMailDB(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if _, err := s.CreateAdmin("x", "password123", "domain", []int64{d.ID, 999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("create with missing domain: %v", err)
	}
	if _, err := s.GetAdminByUsername("x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("admin created despite missing domain: %v", err)
	}
	a, err := s.CreateAdmin("da", "password123", "domain", []int64{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	a.DomainIDs = []int64{999}
	if err := s.UpdateAdmin(a); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update with missing domain: %v", err)
	}
	got, _ := s.GetAdmin(a.ID)
	if len(got.DomainIDs) != 1 || got.DomainIDs[0] != d.ID {
		t.Fatalf("admin changed: %+v", got)
	}
}

func TestAddDKIMKeyIsActive(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if err := s.AddDKIMKey(d.ID, "s1", "p", "q"); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := s.PanelDB.QueryRow(`SELECT state FROM dkim_keys WHERE domain_id=?`, d.ID).Scan(&state); err != nil || state != "active" {
		t.Fatalf("state=%q err=%v", state, err)
	}
	if _, err := s.PanelDB.Exec(`UPDATE dkim_keys SET state='retired'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ActiveDKIMKey(d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("retired key still active: %v", err)
	}
}

func TestDeletedDomainIDNotReused(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if err := s.DeleteDomain(d.ID); err != nil {
		t.Fatal(err)
	}
	n, err := s.CreateDomain(Domain{Name: "b.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if n.ID == d.ID {
		t.Fatalf("domain id %d reused", n.ID)
	}
}
