package store

import (
	"errors"
	"strings"
	"testing"

	"mailbaa/internal/passwd"
)

const gib = int64(1 << 30)

func mkDomain(t *testing.T, s *Store, d Domain) Domain {
	t.Helper()
	if d.Name == "" {
		d.Name = "ornek.com"
	}
	d.Active = true
	out, err := s.CreateDomain(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCreateMailboxLowercase(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	m, err := s.CreateMailbox(d.ID, "Ali", "password123", "Ali V", 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.LocalPart != "ali" || m.Address != "ali@ornek.com" {
		t.Fatalf("got %+v", m)
	}
	g, err := s.GetMailbox(m.ID)
	if err != nil || g.Address != "ali@ornek.com" || g.DisplayName != "Ali V" || !g.Active {
		t.Fatalf("get: %v %+v", err, g)
	}
	if _, err := s.CreateMailbox(d.ID, "ALI", "password123", "", 0); !errors.Is(err, ErrExists) {
		t.Fatalf("dup: %v", err)
	}
}

func TestMaxMailboxes(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{MaxMailboxes: 2})
	for _, n := range []string{"a", "b"} {
		if _, err := s.CreateMailbox(d.ID, n, "password123", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateMailbox(d.ID, "c", "password123", "", 0); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestMaxMailboxQuota(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{MaxMailboxQuota: gib})
	if _, err := s.CreateMailbox(d.ID, "a", "password123", "", 2*gib); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.CreateMailbox(d.ID, "a", "password123", "", gib); err != nil {
		t.Fatal(err)
	}
}

func TestMaxTotalQuota(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{MaxTotalQuota: 3 * gib})
	if _, err := s.CreateMailbox(d.ID, "a", "password123", "", 2*gib); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMailbox(d.ID, "b", "password123", "", 2*gib); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestDefaultQuota(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{DefaultQuota: 5 * gib})
	m, err := s.CreateMailbox(d.ID, "a", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Quota != 5*gib {
		t.Fatalf("quota %d", m.Quota)
	}
}

func TestMailboxConflictsWithAlias(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	if _, err := s.DB.Exec(`INSERT INTO aliases(domain_id, source, goto) VALUES(?,?,?)`, d.ID, "info@ornek.com", "x@y.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMailbox(d.ID, "Info", "password123", "", 0); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v", err)
	}
}

func TestInvalidLocalPart(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	for _, lp := range []string{".ali", "ali.", "a@b", "", "a b", strings.Repeat("a", 65)} {
		if _, err := s.CreateMailbox(d.ID, lp, "password123", "", 0); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("%q: got %v", lp, err)
		}
	}
}

func TestPasswordStoredHashed(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	m, err := s.CreateMailbox(d.ID, "a", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var h string
	s.DB.QueryRow(`SELECT password_hash FROM mailboxes WHERE id=?`, m.ID).Scan(&h)
	if !strings.HasPrefix(h, "{BLF-CRYPT}") || !passwd.Verify(h, "password123") {
		t.Fatalf("hash %q", h)
	}
	if err := s.SetMailboxPassword(m.ID, "newpassword1"); err != nil {
		t.Fatal(err)
	}
	s.DB.QueryRow(`SELECT password_hash FROM mailboxes WHERE id=?`, m.ID).Scan(&h)
	if !passwd.Verify(h, "newpassword1") {
		t.Fatal("password not updated")
	}
	if err := s.SetMailboxPassword(m.ID, "short"); !errors.Is(err, passwd.ErrTooShort) {
		t.Fatalf("got %v", err)
	}
	if err := s.SetMailboxPassword(9999, "newpassword1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.CreateMailbox(d.ID, "b", strings.Repeat("a", 73), "", 0); !errors.Is(err, passwd.ErrTooLong) {
		t.Fatalf("got %v", err)
	}
}

func TestUpdateListDeleteMailbox(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{MaxMailboxQuota: 2 * gib})
	m, _ := s.CreateMailbox(d.ID, "a", "password123", "", gib)
	s.CreateMailbox(d.ID, "b", "password123", "", gib)
	m.DisplayName, m.Active, m.Quota = "New", false, 2*gib
	if err := s.UpdateMailbox(m); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetMailbox(m.ID)
	if g.DisplayName != "New" || g.Active || g.Quota != 2*gib {
		t.Fatalf("%+v", g)
	}
	m.Quota = 3 * gib
	if err := s.UpdateMailbox(m); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("got %v", err)
	}
	l, err := s.ListMailboxes(d.ID)
	if err != nil || len(l) != 2 || l[0].Address != "a@ornek.com" {
		t.Fatalf("%v %+v", err, l)
	}
	if err := s.DeleteMailbox(m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMailbox(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.DeleteMailbox(m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestParseAddress(t *testing.T) {
	l, d, err := ParseAddress(" Ali@Ornek.COM ")
	if err != nil || l != "ali" || d != "ornek.com" {
		t.Fatalf("%q %q %v", l, d, err)
	}
	l, d, err = ParseAddress("ali@şirket.com")
	if err != nil || d != "xn--irket-1ya.com" && !strings.HasPrefix(d, "xn--") {
		t.Fatalf("%q %q %v", l, d, err)
	}
	for _, bad := range []string{"", "a", "@x.com", "a@", "a@b@c.com", ".a@x.com"} {
		if _, _, err := ParseAddress(bad); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Lowering the domain limits below current usage must not block unrelated
// mailbox edits (deactivation, display name) that keep the quota unchanged.
func TestUpdateMailboxAfterLimitsLowered(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	a, err := s.CreateMailbox(d.ID, "a", "password123", "", 2*gib)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMailbox(d.ID, "b", "password123", "", 2*gib); err != nil {
		t.Fatal(err)
	}
	d.MaxTotalQuota, d.MaxMailboxQuota = 3*gib, gib
	if err := s.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	a.Active = false
	if err := s.UpdateMailbox(a); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	a.DisplayName = "Renamed"
	if err := s.UpdateMailbox(a); err != nil {
		t.Fatalf("rename: %v", err)
	}
	g, err := s.GetMailbox(a.ID)
	if err != nil || g.Active || g.DisplayName != "Renamed" || g.Quota != 2*gib {
		t.Fatalf("%+v %v", g, err)
	}
	// Lowering the quota is always allowed.
	a.Quota = gib
	if err := s.UpdateMailbox(a); err != nil {
		t.Fatalf("lower quota: %v", err)
	}
	// Raising it beyond the limits is still rejected.
	a.Quota = 2 * gib
	if err := s.UpdateMailbox(a); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("raise: %v", err)
	}
}

// The mailbox being updated is excluded from the total-quota sum.
func TestUpdateMailboxTotalQuotaExcludesSelf(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{MaxTotalQuota: 3 * gib})
	a, err := s.CreateMailbox(d.ID, "a", "password123", "", gib)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMailbox(d.ID, "b", "password123", "", gib); err != nil {
		t.Fatal(err)
	}
	a.Quota = 2 * gib
	if err := s.UpdateMailbox(a); err != nil {
		t.Fatalf("raise to 2 GiB: %v", err)
	}
	a.Quota = 3 * gib
	if err := s.UpdateMailbox(a); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("raise to 3 GiB: %v", err)
	}
}
