// Package authz holds role-based authorization rules. It is a pure value
// layer and must not import the store package (the store imports it).
package authz

import "errors"

var (
	ErrForbidden      = errors.New("forbidden")
	ErrLastSuperAdmin = errors.New("cannot remove the last active super admin")
)

const (
	RoleSuper  = "super"
	RoleDomain = "domain"
)

// Principal is the authenticated admin as seen by authorization checks.
type Principal struct {
	AdminID   int64
	Role      string
	DomainIDs []int64
}

func (p Principal) IsSuper() bool { return p.Role == RoleSuper }

// CanManageDomain reports whether the principal may manage the domain.
func (p Principal) CanManageDomain(domainID int64) bool {
	if p.IsSuper() {
		return true
	}
	if p.Role != RoleDomain {
		return false
	}
	for _, id := range p.DomainIDs {
		if id == domainID {
			return true
		}
	}
	return false
}

func (p Principal) CanCreateDomain() bool     { return p.IsSuper() }
func (p Principal) CanManageAdmins() bool     { return p.IsSuper() }
func (p Principal) CanEditDomainLimits() bool { return p.IsSuper() }

// DomainScope returns nil for a super admin (all domains), otherwise the
// admin's own domain ids; never nil for non-super, so unknown roles or admins
// without domains see nothing.
func (p Principal) DomainScope() []int64 {
	if p.IsSuper() {
		return nil
	}
	if p.Role != RoleDomain {
		return []int64{}
	}
	out := make([]int64, len(p.DomainIDs))
	copy(out, p.DomainIDs)
	return out
}
