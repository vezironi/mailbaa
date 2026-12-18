package store

import (
	"errors"
	"reflect"
	"testing"
)

func mkMailbox(t *testing.T, s *Store, domainID int64, local string) Mailbox {
	t.Helper()
	m, err := s.CreateMailbox(domainID, local, "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func aliasMap(t *testing.T, s *Store, source string) []string {
	t.Helper()
	rows, err := s.DB.Query(`SELECT goto FROM v_alias_map WHERE source=? ORDER BY goto`, source)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			t.Fatal(err)
		}
		out = append(out, g)
	}
	return out
}

func TestCatchAllDoesNotShadowMailbox(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	mkMailbox(t, s, d.ID, "ali")
	mkMailbox(t, s, d.ID, "veli")
	if _, err := s.CreateAlias(d.ID, "@Ornek.com", []string{"ali@ornek.com"}); err != nil {
		t.Fatal(err)
	}
	if got := aliasMap(t, s, "veli@ornek.com"); !reflect.DeepEqual(got, []string{"veli@ornek.com"}) {
		t.Fatalf("veli: %v", got)
	}
	if got := aliasMap(t, s, "@ornek.com"); !reflect.DeepEqual(got, []string{"ali@ornek.com"}) {
		t.Fatalf("catch-all: %v", got)
	}
	if got := aliasMap(t, s, "random@ornek.com"); len(got) != 0 {
		t.Fatalf("random: %v", got)
	}
}

func TestForwardKeepCopy(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	m := mkMailbox(t, s, d.ID, "ali")
	if err := s.SetForwarding(m.ID, []string{"X@Gmail.com"}, true); err != nil {
		t.Fatal(err)
	}
	as, err := s.ListAliases(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Source != "ali@ornek.com" ||
		!reflect.DeepEqual(as[0].Goto, []string{"ali@ornek.com", "x@gmail.com"}) || !as[0].Active {
		t.Fatalf("aliases: %+v", as)
	}
	if got := aliasMap(t, s, "ali@ornek.com"); !reflect.DeepEqual(got, []string{"ali@ornek.com,x@gmail.com"}) {
		t.Fatalf("map: %v", got)
	}

	// Without keepCopy the mailbox itself is dropped; the alias is replaced.
	if err := s.SetForwarding(m.ID, []string{"x@gmail.com"}, false); err != nil {
		t.Fatal(err)
	}
	if got := aliasMap(t, s, "ali@ornek.com"); !reflect.DeepEqual(got, []string{"x@gmail.com"}) {
		t.Fatalf("no copy: %v", got)
	}

	// Empty targets removes the forwarding; the self-mapping comes back.
	if err := s.SetForwarding(m.ID, nil, true); err != nil {
		t.Fatal(err)
	}
	as, _ = s.ListAliases(d.ID)
	if len(as) != 0 {
		t.Fatalf("not removed: %+v", as)
	}
	if got := aliasMap(t, s, "ali@ornek.com"); !reflect.DeepEqual(got, []string{"ali@ornek.com"}) {
		t.Fatalf("self: %v", got)
	}
	if err := s.SetForwarding(m.ID, []string{"not-an-address"}, true); !errors.Is(err, ErrInvalidAddress) {
		t.Fatalf("invalid target: %v", err)
	}
	if err := s.SetForwarding(9999, []string{"x@gmail.com"}, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing mailbox: %v", err)
	}
}

func TestDeleteMailboxRemovesForwarding(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	m := mkMailbox(t, s, d.ID, "ali")
	if err := s.SetForwarding(m.ID, []string{"x@gmail.com"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMailbox(m.ID); err != nil {
		t.Fatal(err)
	}
	if got := aliasMap(t, s, "ali@ornek.com"); len(got) != 0 {
		t.Fatalf("orphan forwarding: %v", got)
	}
	mkMailbox(t, s, d.ID, "ali")
}

func TestAliasSourceOtherDomainRejected(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	mkDomain(t, s, Domain{Name: "baska.com"})
	for _, src := range []string{"info@baska.com", "@baska.com", "info", "a@b@ornek.com"} {
		if _, err := s.CreateAlias(d.ID, src, []string{"x@gmail.com"}); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("%s: %v", src, err)
		}
	}
	if _, err := s.CreateAlias(d.ID, "info@ornek.com", []string{"bad"}); !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("bad goto: %v", err)
	}
	if _, err := s.CreateAlias(d.ID, "info@ornek.com", nil); !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("empty goto: %v", err)
	}
	if _, err := s.CreateAlias(9999, "info@ornek.com", []string{"x@gmail.com"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing domain: %v", err)
	}
}

func TestCreateAliasNormalizesAndConflicts(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	mkMailbox(t, s, d.ID, "ali")
	a, err := s.CreateAlias(d.ID, "Info@ORNEK.com", []string{" Ali@Ornek.com", "X@Gmail.COM"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "info@ornek.com" || !reflect.DeepEqual(a.Goto, []string{"ali@ornek.com", "x@gmail.com"}) ||
		a.DomainID != d.ID || !a.Active || a.ID == 0 {
		t.Fatalf("got %+v", a)
	}
	var raw string
	s.DB.QueryRow(`SELECT goto FROM aliases WHERE id=?`, a.ID).Scan(&raw)
	if raw != "ali@ornek.com,x@gmail.com" {
		t.Fatalf("raw goto %q", raw)
	}
	if _, err := s.CreateAlias(d.ID, "info@ornek.com", []string{"x@gmail.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("dup: %v", err)
	}
	if _, err := s.CreateAlias(d.ID, "ALI@ornek.com", []string{"x@gmail.com"}); !errors.Is(err, ErrExists) {
		t.Fatalf("mailbox source: %v", err)
	}
	if err := s.DeleteAlias(a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAlias(a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestDomainAliasNameCannotBeExistingDomain(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	mkDomain(t, s, Domain{Name: "baska.com"})
	if err := s.CreateDomainAlias("BASKA.com", d.ID); !errors.Is(err, ErrExists) {
		t.Fatalf("existing domain: %v", err)
	}
	if err := s.CreateDomainAlias("ornek.net", d.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("ornek.net", d.ID); !errors.Is(err, ErrExists) {
		t.Fatalf("dup: %v", err)
	}
	if _, err := s.CreateDomain(Domain{Name: "Ornek.NET", Active: true}); !errors.Is(err, ErrExists) {
		t.Fatalf("domain over alias: %v", err)
	}
	if err := s.CreateDomainAlias("bad", d.ID); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("invalid: %v", err)
	}
	if err := s.CreateDomainAlias("x.com", 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing target: %v", err)
	}
	das, err := s.ListDomainAliases(d.ID)
	if err != nil || len(das) != 1 || das[0].Name != "ornek.net" || das[0].TargetDomainID != d.ID {
		t.Fatalf("list: %v %+v", err, das)
	}
	if err := s.DeleteDomainAlias(das[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDomainAlias(das[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

// Ruling R41: at most MaxForwardTargets forwarding targets per mailbox
// (the kept copy and the mailbox itself do not count).
func TestForwardingTargetCap(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	m := mkMailbox(t, s, d.ID, "ali")
	five := []string{"a@x.com", "b@x.com", "c@x.com", "d@x.com", "e@x.com"}
	if err := s.SetForwarding(m.ID, append(five, "ali@ornek.com", "A@x.com"), true); err != nil {
		t.Fatalf("5 targets (+ self, + duplicate): %v", err)
	}
	if err := s.SetForwarding(m.ID, append(five, "f@x.com"), false); !errors.Is(err, ErrTooManyForwards) {
		t.Fatalf("6 targets: %v, want ErrTooManyForwards", err)
	}
	if got := aliasMap(t, s, "ali@ornek.com"); !reflect.DeepEqual(got, []string{"ali@ornek.com,a@x.com,b@x.com,c@x.com,d@x.com,e@x.com"}) {
		t.Fatalf("rejected change was stored: %v", got)
	}
}
