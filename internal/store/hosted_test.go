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
	for name, want := range map[string]bool{
		"ornek.com": true, "ORNEK.com.": true, "takma.com": true, "örnek.net": true, "xn--rnek-4qa.net": true,
		"pasif.com": false, "olu.com": false, "yok.com": false, "": false, "a b": false,
	} {
		got, err := s.IsHostedDomain(name)
		if err != nil || got != want {
			t.Errorf("IsHostedDomain(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	names, err := s.HostedDomains()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ornek.com", "takma.com", "xn--rnek-4qa.net"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("HostedDomains = %v, want %v", names, want)
	}
}
