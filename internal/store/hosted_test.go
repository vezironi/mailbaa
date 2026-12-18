package store

import (
	"reflect"
	"testing"
)

func TestHostedDomains(t *testing.T) {
	s := newTestStore(t)
	act := mkDomain(t, s, Domain{Name: "ornek.com"})
	pas := mkDomain(t, s, Domain{Name: "pasif.com"})
	pas.Active = false
	if err := s.UpdateDomain(pas); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("takma.com", act.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("olu.com", pas.ID); err != nil { // alias of an inactive domain
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("örnek.net", act.ID); err != nil {
		t.Fatal(err)
	}
	names, err := s.HostedDomains()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ornek.com", "takma.com", "xn--rnek-4qa.net"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("HostedDomains = %v, want %v", names, want)
	}
}

func TestHostedLoginDomain(t *testing.T) {
	s := newTestStore(t)
	act := mkDomain(t, s, Domain{Name: "ornek.com"})
	pas := mkDomain(t, s, Domain{Name: "pasif.com"})
	pas.Active = false
	if err := s.UpdateDomain(pas); err != nil {
		t.Fatal(err)
	}
	for alias, target := range map[string]int64{"takma.com": act.ID, "olu.com": pas.ID, "kapali.com": act.ID} {
		if err := s.CreateDomainAlias(alias, target); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB.Exec(`UPDATE domain_aliases SET active=0 WHERE alias_name='kapali.com'`); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"ornek.com": "ornek.com", "Takma.COM": "ornek.com",
		"pasif.com": "", "olu.com": "", "kapali.com": "", "yok.com": "", "": "",
	} {
		got, ok, err := s.HostedLoginDomain(name)
		if err != nil || got != want || ok != (want != "") {
			t.Errorf("HostedLoginDomain(%q) = %q, %v, %v; want %q", name, got, ok, err, want)
		}
	}
}
