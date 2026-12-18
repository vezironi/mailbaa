package store

import (
	"errors"
	"testing"
)

func TestGetAliasAndDomainAlias(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	a, err := s.CreateAlias(d.ID, "info@ornek.com", []string{"x@dis.com"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAlias(a.ID)
	if err != nil || got.DomainID != d.ID || got.Source != "info@ornek.com" || len(got.Goto) != 1 {
		t.Fatalf("GetAlias = %+v, %v", got, err)
	}
	if _, err := s.GetAlias(a.ID + 100); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing alias err = %v", err)
	}

	if err := s.CreateDomainAlias("şirket.com", d.ID); err != nil {
		t.Fatal(err)
	}
	das, err := s.ListDomainAliases(d.ID)
	if err != nil || len(das) != 1 {
		t.Fatalf("list = %v, %v", das, err)
	}
	da, err := s.GetDomainAlias(das[0].ID)
	if err != nil || da.TargetDomainID != d.ID || da.Name != "xn--irket-idb.com" || da.DisplayName != "şirket.com" {
		t.Fatalf("GetDomainAlias = %+v, %v", da, err)
	}
	if _, err := s.GetDomainAlias(da.ID + 100); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing domain alias err = %v", err)
	}
}

func TestMailboxStats(t *testing.T) {
	s := newTestStore(t)
	d1 := mkDomain(t, s, Domain{Name: "a.com"})
	d2 := mkDomain(t, s, Domain{Name: "b.com"})
	if _, err := s.CreateMailbox(d1.ID, "x", "password123", "", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateMailbox(d1.ID, "y", "password123", "", 50); err != nil {
		t.Fatal(err)
	}
	st, err := s.MailboxStats()
	if err != nil {
		t.Fatal(err)
	}
	if st[d1.ID] != (MailboxStat{Count: 2, Quota: 150}) {
		t.Fatalf("d1 stats = %+v", st[d1.ID])
	}
	if st[d2.ID] != (MailboxStat{}) {
		t.Fatalf("d2 stats = %+v", st[d2.ID])
	}
}

func TestSettings(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.GetSetting("hostname"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing setting err = %v", err)
	}
	if err := s.SetSetting("hostname", "mail.a.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("hostname", "mail.b.com"); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetSetting("hostname"); err != nil || v != "mail.b.com" {
		t.Fatalf("GetSetting = %q, %v", v, err)
	}
}
