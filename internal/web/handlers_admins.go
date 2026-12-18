package web

import (
	"errors"
	"net/http"
	"strconv"

	"mailbaa/internal/authz"
	"mailbaa/internal/store"
)

type adminRow struct {
	Admin store.Admin
	// Assigned maps a domain id to true when the admin is assigned to it.
	Assigned map[int64]bool
	Self     bool
}

type adminsPage struct {
	Admins  []adminRow
	Domains []store.Domain
	Error   string // i18n key
	// Username and Role of a rejected create form, shown back.
	FormUsername, FormRole string
}

// adminsKey extends userErrorKey with the admin-specific errors.
func adminsKey(err error) (string, bool) {
	switch {
	case errors.Is(err, authz.ErrLastSuperAdmin):
		return "error.last_super", true
	case errors.Is(err, store.ErrInvalidName):
		return "error.invalid_username", true
	case errors.Is(err, store.ErrInvalidRole):
		return "error.invalid_role", true
	}
	return userErrorKey(err)
}

// requireSuper writes a 403 and returns false for non-super principals.
func (s *Server) requireSuper(w http.ResponseWriter, r *http.Request) bool {
	if !principal(r).IsSuper() {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return false
	}
	return true
}

func (s *Server) renderAdmins(w http.ResponseWriter, r *http.Request, status int, page adminsPage) {
	admins, err := s.store.ListAdmins()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if page.Domains, err = s.store.ListDomains(nil); err != nil {
		s.serverError(w, r, err)
		return
	}
	self := principal(r).AdminID
	for _, a := range admins {
		row := adminRow{Admin: a, Assigned: map[int64]bool{}, Self: a.ID == self}
		for _, id := range a.DomainIDs {
			row.Assigned[id] = true
		}
		page.Admins = append(page.Admins, row)
	}
	if page.FormRole == "" {
		page.FormRole = authz.RoleDomain
	}
	s.render(w, r, status, "admins", page)
}

// failAdmins re-renders the page with a translated error (422), or 500.
func (s *Server) failAdmins(w http.ResponseWriter, r *http.Request, err error, page adminsPage) {
	key, ok := adminsKey(err)
	if !ok {
		s.serverError(w, r, err)
		return
	}
	page.Error = key
	s.renderAdmins(w, r, http.StatusUnprocessableEntity, page)
}

// parseDomainIDs reads the repeated "domains" form field.
func parseDomainIDs(vals []string) ([]int64, error) {
	var ids []int64
	for _, v := range vals {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return nil, errInvalidNumber
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// checkDomainIDs returns ErrInvalidDomain when any id is not an existing domain.
func (s *Server) checkDomainIDs(ids []int64) error {
	domains, err := s.store.ListDomains(nil)
	if err != nil {
		return err
	}
	known := map[int64]bool{}
	for _, d := range domains {
		known[d.ID] = true
	}
	for _, id := range ids {
		if !known[id] {
			return store.ErrInvalidDomain
		}
	}
	return nil
}

// targetAdmin resolves {id}; the caller is already known to be super.
func (s *Server) targetAdmin(w http.ResponseWriter, r *http.Request) (store.Admin, bool) {
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return store.Admin{}, false
	}
	a, err := s.store.GetAdmin(id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return store.Admin{}, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return store.Admin{}, false
	}
	return a, true
}

// GET /admins
func (s *Server) handleAdmins(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	s.renderAdmins(w, r, http.StatusOK, adminsPage{})
}

// POST /admins
func (s *Server) handleAdminCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	page := adminsPage{FormUsername: r.PostForm.Get("username"), FormRole: r.PostForm.Get("role")}
	ids, err := parseDomainIDs(r.PostForm["domains"])
	if err == nil {
		err = s.checkDomainIDs(ids)
	}
	if err == nil {
		_, err = s.store.CreateAdmin(page.FormUsername, r.PostForm.Get("password"), page.FormRole, ids)
		if errors.Is(err, store.ErrNotFound) {
			err = store.ErrInvalidDomain // domain deleted since the check
		}
	}
	if err != nil {
		s.failAdmins(w, r, err, page)
		return
	}
	redirect(w, r, "/admins")
}

// POST /admins/{id} — role, domain assignment and active flag.
func (s *Server) handleAdminUpdate(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	a, ok := s.targetAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	ids, err := parseDomainIDs(r.PostForm["domains"])
	if err == nil {
		err = s.checkDomainIDs(ids)
	}
	if err == nil {
		a.Role = r.PostForm.Get("role")
		a.Active = r.PostForm.Get("active") != "0"
		a.DomainIDs = ids
		err = s.store.UpdateAdmin(a)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.failAdmins(w, r, err, adminsPage{})
		return
	}
	redirect(w, r, "/admins")
}

// POST /admins/{id}/password
func (s *Server) handleAdminPassword(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	a, ok := s.targetAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	// Other sessions of the target admin end; an admin changing their own
	// password keeps the current session.
	keep := ""
	if me, ok := adminFrom(r); ok && me.ID == a.ID {
		keep = sessionFrom(r).tokenHash
	}
	err := s.store.SetAdminPassword(a.ID, r.PostForm.Get("password"), keep)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.failAdmins(w, r, err, adminsPage{})
		return
	}
	redirect(w, r, "/admins")
}

// POST /admins/{id}/delete
func (s *Server) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	a, ok := s.targetAdmin(w, r)
	if !ok {
		return
	}
	err := s.store.DeleteAdmin(a.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.failAdmins(w, r, err, adminsPage{})
		return
	}
	redirect(w, r, "/admins")
}
