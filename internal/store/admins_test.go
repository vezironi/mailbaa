package store

import (
	"errors"
	"testing"

	"mailbaa/internal/authz"
)

func TestDomainAdminEmptyScopeSeesNothing(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateDomain(Domain{Name: "a.com", Active: true}); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAdmin("Bob", "password123", "domain", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Username != "bob" {
		t.Fatalf("username %q", a.Username)
	}
	sc := a.Principal().DomainScope()
	if sc == nil || len(sc) != 0 {
		t.Fatalf("scope %#v", sc)
	}
	ds, err := s.ListDomains(sc)
	if err != nil || len(ds) != 0 {
		t.Fatalf("%v %v", ds, err)
	}
}

func TestDomainAdminDomainsStored(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	a, err := s.CreateAdmin("bob", "password123", "domain", []int64{d.ID})
	if err != nil || len(a.DomainIDs) != 1 || !a.Principal().CanManageDomain(d.ID) {
		t.Fatalf("%v %+v", err, a)
	}
	g, _ := s.GetAdminByUsername("BOB")
	if g.ID != a.ID || len(g.DomainIDs) != 1 {
		t.Fatalf("%+v", g)
	}
}

func TestSuperSeesAll(t *testing.T) {
	s := newTestStore(t)
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	a, err := s.CreateAdmin("root1", "password123", "super", []int64{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.DomainIDs) != 0 || a.Principal().DomainScope() != nil {
		t.Fatalf("super must ignore domains: %+v", a)
	}
	ds, _ := s.ListDomains(a.Principal().DomainScope())
	if len(ds) != 1 {
		t.Fatal("super should see all")
	}
}

func TestCannotDeleteLastSuper(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("root1", "password123", "super", nil)
	if err := s.DeleteAdmin(a.ID); !errors.Is(err, authz.ErrLastSuperAdmin) {
		t.Fatalf("delete: %v", err)
	}
	a.Role = "domain"
	if err := s.UpdateAdmin(a); !errors.Is(err, authz.ErrLastSuperAdmin) {
		t.Fatalf("demote: %v", err)
	}
	a.Role, a.Active = "super", false
	if err := s.UpdateAdmin(a); !errors.Is(err, authz.ErrLastSuperAdmin) {
		t.Fatalf("deactivate: %v", err)
	}
	b, _ := s.CreateAdmin("root2", "password123", "super", nil)
	if err := s.DeleteAdmin(a.ID); err != nil {
		t.Fatalf("delete with second super: %v", err)
	}
	if err := s.DeleteAdmin(b.ID); !errors.Is(err, authz.ErrLastSuperAdmin) {
		t.Fatalf("now last: %v", err)
	}
}

func TestCheckAdminLoginInactive(t *testing.T) {
	s := newTestStore(t)
	s.CreateAdmin("root1", "password123", "super", nil)
	b, _ := s.CreateAdmin("bob", "password123", "domain", nil)
	if got, err := s.CheckAdminLogin(" BOB ", "password123"); err != nil || got.ID != b.ID {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := s.CheckAdminLogin("bob", "wrong-pass"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong pw: %v", err)
	}
	if _, err := s.CheckAdminLogin("nobody", "password123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	b.Active = false
	if err := s.UpdateAdmin(b); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAdminLogin("bob", "password123"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("inactive: %v", err)
	}
}

func TestRoleValidation(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateAdmin("x", "password123", "root", nil); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.CreateAdmin("  ", "password123", "super", nil); err == nil {
		t.Fatal("empty username accepted")
	}
	a, _ := s.CreateAdmin("x", "password123", "super", nil)
	a.Role = "root"
	if err := s.UpdateAdmin(a); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("update: %v", err)
	}
}

func TestAdminDuplicateAndPassword(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("x", "password123", "super", nil)
	if _, err := s.CreateAdmin("X", "password123", "super", nil); !errors.Is(err, ErrExists) {
		t.Fatalf("dup: %v", err)
	}
	if err := s.SetAdminPassword(a.ID, "newpassword456", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAdminLogin("x", "newpassword456"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAdminLogin("x", "password123"); !errors.Is(err, ErrNotFound) {
		t.Fatal("old password still works")
	}
	if err := s.SetAdminPassword(999, "newpassword456", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	l, err := s.ListAdmins()
	if err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
}

func TestUpdateAdminReplacesDomains(t *testing.T) {
	s := newTestStore(t)
	d1, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	d2, _ := s.CreateDomain(Domain{Name: "b.com", Active: true})
	a, _ := s.CreateAdmin("bob", "password123", "domain", []int64{d1.ID})
	a.DomainIDs = []int64{d2.ID}
	if err := s.UpdateAdmin(a); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetAdmin(a.ID)
	if len(g.DomainIDs) != 1 || g.DomainIDs[0] != d2.ID {
		t.Fatalf("%+v", g)
	}
}

func TestAdminNonexistentDomainID(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateAdmin("bob", "password123", "domain", []int64{999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.GetAdminByUsername("bob"); !errors.Is(err, ErrNotFound) {
		t.Fatal("admin must not be created")
	}
	d, _ := s.CreateDomain(Domain{Name: "a.com", Active: true})
	a, _ := s.CreateAdmin("bob", "password123", "domain", []int64{d.ID})
	a.DomainIDs = []int64{999}
	if err := s.UpdateAdmin(a); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update: %v", err)
	}
	g, _ := s.GetAdmin(a.ID)
	if len(g.DomainIDs) != 1 || g.DomainIDs[0] != d.ID {
		t.Fatalf("update must roll back: %+v", g)
	}
}

func addSession(t *testing.T, s *Store, hash string, adminID int64) {
	t.Helper()
	if _, err := s.PanelDB.Exec(`INSERT INTO sessions(token_hash, admin_id, csrf, expires_at) VALUES(?,?,?,?)`,
		hash, adminID, "csrf", "2099-01-01 00:00:00"); err != nil {
		t.Fatal(err)
	}
}

func sessionHashes(t *testing.T, s *Store) map[string]bool {
	t.Helper()
	rows, err := s.PanelDB.Query(`SELECT token_hash FROM sessions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		out[h] = true
	}
	return out
}

func TestSetAdminPasswordDropsSessions(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("a", "password123", "super", nil)
	b, _ := s.CreateAdmin("b", "password123", "super", nil)
	addSession(t, s, "a1", a.ID)
	addSession(t, s, "a2", a.ID)
	addSession(t, s, "b1", b.ID)
	if err := s.SetAdminPassword(a.ID, "newpassword456", ""); err != nil {
		t.Fatal(err)
	}
	got := sessionHashes(t, s)
	if got["a1"] || got["a2"] || !got["b1"] {
		t.Fatalf("sessions after change: %v", got)
	}
}

func TestSetAdminPasswordKeepsCurrentSession(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("a", "password123", "super", nil)
	addSession(t, s, "a1", a.ID)
	addSession(t, s, "a2", a.ID)
	if err := s.SetAdminPassword(a.ID, "newpassword456", "a1"); err != nil {
		t.Fatal(err)
	}
	got := sessionHashes(t, s)
	if !got["a1"] || got["a2"] {
		t.Fatalf("sessions after change: %v", got)
	}
}
