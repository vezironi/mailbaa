package web

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"

	"mailbaa/internal/dkim"
	"mailbaa/internal/store"
)

// POST /domains/{id}/aliases — an empty local part creates the catch-all.
func (s *Server) handleAliasCreate(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	local := strings.TrimSpace(r.PostFormValue("local_part"))
	targets := r.PostFormValue("targets")
	_, err := s.store.CreateAlias(d.ID, local+"@"+d.Name, splitTargets(targets))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: key,
			AliasForm: url.Values{"local_part": {local}, "targets": {targets}}})
		return
	}
	redirect(w, r, domainURL(d.ID))
}

// POST /aliases/{id}/delete — the alias's domain is resolved and checked
// before anything is deleted.
func (s *Server) handleAliasDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	a, err := s.store.GetAlias(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !principal(r).CanManageDomain(a.DomainID)) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.DeleteAlias(a.ID); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, domainURL(a.DomainID))
}

// POST /domains/{id}/domain-aliases — super admins only: a domain alias
// makes a new name local to this server, like adding a domain (404 outside
// the scope, 403 inside it for non-super). Then the DKIM files are refreshed
// so the alias name is signed with the target domain's key.
func (s *Server) handleDomainAliasCreate(w http.ResponseWriter, r *http.Request) {
	if id, ok := pathID(r); ok && principal(r).CanManageDomain(id) && !principal(r).IsSuper() {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	name := r.PostFormValue("name")
	err := s.store.CreateDomainAlias(name, d.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: key,
			DomainAliasForm: url.Values{"name": {name}}})
		return
	}
	s.domainsChanged()
	s.redirectAfterDKIM(w, r, domainURL(d.ID))
}

// POST /domain-aliases/{id}/delete
func (s *Server) handleDomainAliasDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	da, err := s.store.GetDomainAlias(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !principal(r).CanManageDomain(da.TargetDomainID)) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.DeleteDomainAlias(da.ID); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.redirectAfterDKIM(w, r, domainURL(da.TargetDomainID))
}

// redirectAfterDKIM rewrites the DKIM files after a committed change; a
// failure is logged and shown as a warning, the change is kept.
func (s *Server) redirectAfterDKIM(w http.ResponseWriter, r *http.Request, to string) {
	if err := dkim.WriteFiles(s.cfg.DKIMDir, s.store); err != nil {
		log.Printf("web: dkim files: %v", err)
		to += "?warn=dkim"
	}
	redirect(w, r, to)
}
