package store

import (
	"errors"
	"reflect"
	"testing"
)

func TestDomainSpamActionDefaultAndUpdate(t *testing.T) {
	s := newTestStore(t)
	d, err := s.CreateDomain(Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.SpamAction != SpamReject {
		t.Fatalf("new domain spam action = %q, want %q", d.SpamAction, SpamReject)
	}
	d.SpamAction = SpamJunk
	if err := s.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetDomain(d.ID); g.SpamAction != SpamJunk {
		t.Fatalf("after update: %q", g.SpamAction)
	}
	d.SpamAction = "discard"
	if err := s.UpdateDomain(d); !errors.Is(err, ErrInvalidSpamAction) {
		t.Fatalf("invalid action: %v", err)
	}
	if _, err := s.CreateDomain(Domain{Name: "b.com", SpamAction: "x"}); !errors.Is(err, ErrInvalidSpamAction) {
		t.Fatalf("create with invalid action: %v", err)
	}
	// The database refuses other values too (the mail DB is shared).
	if _, err := s.DB.Exec(`UPDATE domains SET spam_action='x' WHERE id=?`, d.ID); err == nil {
		t.Fatal("CHECK constraint missing")
	}
}

func TestJunkDomainNames(t *testing.T) {
	s := newTestStore(t)
	j, err := s.CreateDomain(Domain{Name: "junk.com", Active: true, SpamAction: SpamJunk})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.CreateDomain(Domain{Name: "reject.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDomain(Domain{Name: "örnek.com", Active: true, SpamAction: SpamJunk}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("junk-alias.com", j.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("reject-alias.com", r.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.JunkDomainNames()
	if err != nil {
		t.Fatal(err)
	}
	// Sorted, ASCII and Unicode forms, aliases of junk domains included.
	want := []string{"junk-alias.com", "junk.com", "xn--rnek-4qa.com", "örnek.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
