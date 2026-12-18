package web

import (
	"context"
	"errors"

	"mailbaa/internal/authz"
	"mailbaa/internal/store"
)

// Shared domain/mailbox/alias operations of the HTML handlers and the JSON
// API (api.go): the scope check and the store call live here once. Every
// function answers store.ErrNotFound for a resource outside the principal's
// scope, exactly as for one that does not exist.

// svcDomain returns domain id if p may manage it. The scope check runs
// before the lookup.
func (s *Server) svcDomain(p authz.Principal, id int64) (store.Domain, error) {
	if id <= 0 || !p.CanManageDomain(id) {
		return store.Domain{}, store.ErrNotFound
	}
	return s.store.GetDomain(id)
}

// svcMailbox returns mailbox id if p may manage its domain.
func (s *Server) svcMailbox(p authz.Principal, id int64) (store.Mailbox, error) {
	if id <= 0 {
		return store.Mailbox{}, store.ErrNotFound
	}
	m, err := s.store.GetMailbox(id)
	if err == nil && !p.CanManageDomain(m.DomainID) {
		return store.Mailbox{}, store.ErrNotFound
	}
	return m, err
}

// svcAlias returns alias id if p may manage its domain.
func (s *Server) svcAlias(p authz.Principal, id int64) (store.Alias, error) {
	if id <= 0 {
		return store.Alias{}, store.ErrNotFound
	}
	a, err := s.store.GetAlias(id)
	if err == nil && !p.CanManageDomain(a.DomainID) {
		return store.Alias{}, store.ErrNotFound
	}
	return a, err
}

// svcListDomains returns the domains p may manage.
func (s *Server) svcListDomains(p authz.Principal) ([]store.Domain, error) {
	return s.store.ListDomains(p.DomainScope())
}

// svcListMailboxes returns the mailboxes of a domain p may manage.
func (s *Server) svcListMailboxes(p authz.Principal, domainID int64) ([]store.Mailbox, error) {
	if _, err := s.svcDomain(p, domainID); err != nil {
		return nil, err
	}
	return s.store.ListMailboxes(domainID)
}

// svcCreateMailbox creates a mailbox (quota in bytes) in a domain p may
// manage.
func (s *Server) svcCreateMailbox(p authz.Principal, domainID int64, local, password, displayName string, quota int64) (store.Mailbox, error) {
	if _, err := s.svcDomain(p, domainID); err != nil {
		return store.Mailbox{}, err
	}
	return s.store.CreateMailbox(domainID, local, password, displayName, quota)
}

// svcDeleteMailbox deletes the record, then asks the Dovecot agent to move
// the Maildir to its trash. The deletion stands when the agent fails;
// maildirErr is then non-nil (errNoAgent without an agent).
func (s *Server) svcDeleteMailbox(ctx context.Context, p authz.Principal, id int64) (m store.Mailbox, maildirErr error, err error) {
	m, err = s.svcMailbox(p, id)
	if err != nil {
		return m, nil, err
	}
	d, err := s.store.GetDomain(m.DomainID)
	if err != nil {
		return m, nil, err
	}
	if err := s.store.DeleteMailbox(m.ID); err != nil {
		return m, nil, err
	}
	a := s.cfg.Agents.Dovecot
	if a == nil {
		return m, errNoAgent, nil
	}
	actx, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	_, aerr := a.DeleteMaildir(actx, d.Name, m.LocalPart)
	if aerr = ignoreMissing(aerr); aerr != nil {
		agentErrKey("maildir delete", aerr)
	}
	return m, aerr, nil
}

// svcCreateAlias creates local@domain -> gotos in a domain p may manage; an
// empty local part is the catch-all.
func (s *Server) svcCreateAlias(p authz.Principal, domainID int64, local string, gotos []string) (store.Alias, error) {
	d, err := s.svcDomain(p, domainID)
	if err != nil {
		return store.Alias{}, err
	}
	return s.store.CreateAlias(d.ID, local+"@"+d.Name, gotos)
}

// svcDeleteAlias deletes an alias in a domain p may manage.
func (s *Server) svcDeleteAlias(p authz.Principal, id int64) (store.Alias, error) {
	a, err := s.svcAlias(p, id)
	if err != nil {
		return a, err
	}
	return a, s.store.DeleteAlias(a.ID)
}

// isNotFound reports a missing or out-of-scope resource.
func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }
