package authz

import "testing"

func TestDomainAdminScope(t *testing.T) {
	p := Principal{AdminID: 2, Role: "domain", DomainIDs: []int64{1}}
	if !p.CanManageDomain(1) || p.CanManageDomain(2) {
		t.Fatal("scope wrong")
	}
	if p.CanCreateDomain() || p.CanManageAdmins() || p.CanEditDomainLimits() || p.IsSuper() {
		t.Fatal("domain admin must not have super powers")
	}
	if got := p.DomainScope(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("scope %v", got)
	}
}

func TestEmptyScopeIsNonNil(t *testing.T) {
	p := Principal{Role: "domain"}
	if s := p.DomainScope(); s == nil || len(s) != 0 {
		t.Fatalf("want empty non-nil, got %#v", s)
	}
	if p.CanManageDomain(1) {
		t.Fatal("empty scope manages nothing")
	}
}

func TestSuperPrincipal(t *testing.T) {
	p := Principal{Role: "super"}
	if !p.IsSuper() || !p.CanManageDomain(99) || !p.CanCreateDomain() || !p.CanManageAdmins() || !p.CanEditDomainLimits() {
		t.Fatal("super must be allowed everything")
	}
	if p.DomainScope() != nil {
		t.Fatal("super scope must be nil")
	}
}

func TestUnknownRoleDenied(t *testing.T) {
	p := Principal{Role: "root", DomainIDs: []int64{1}}
	if p.IsSuper() || p.CanManageDomain(1) {
		t.Fatal("bad")
	}
}

func TestUnknownRoleScopeEmpty(t *testing.T) {
	for _, p := range []Principal{{Role: "root", DomainIDs: []int64{1}}, {DomainIDs: []int64{1}}} {
		if s := p.DomainScope(); s == nil || len(s) != 0 {
			t.Fatalf("%+v scope %#v", p, s)
		}
	}
}
