package web

import (
	"errors"
	"net/http"

	"mailbaa/internal/store"
)

// The account page: every admin changes their own password, reaches the
// 2FA settings (handlers_2fa.go) and manages their own API keys (api.go).

type accountPage struct {
	TOTPEnabled bool
	Keys        []store.APIKey
	NewKey      string // the raw key, shown only in the response that created it
	Error       string
	Saved       bool
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, status int, page accountPage) {
	me, _ := adminFrom(r)
	st, err := s.store.TOTPState(me.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page.TOTPEnabled = st.Enabled
	if page.Keys, err = s.store.ListAPIKeys(me.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, status, "account", page)
}

// GET /account
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.renderAccount(w, r, http.StatusOK, accountPage{Saved: r.URL.Query().Get("saved") == "1"})
}

// POST /account/password — the current password is required; other
// sessions of the admin end, this one stays.
func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	ok, done := s.checkOwnPassword(w, r, r.PostFormValue("old_password"))
	if done {
		return
	}
	if !ok {
		s.renderAccount(w, r, http.StatusUnprocessableEntity, accountPage{Error: "account.error.old_password"})
		return
	}
	me, _ := adminFrom(r)
	err := s.store.SetAdminPassword(me.ID, r.PostFormValue("password"), sessionFrom(r).tokenHash)
	if err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		s.renderAccount(w, r, http.StatusUnprocessableEntity, accountPage{Error: key})
		return
	}
	redirect(w, r, "/account?saved=1")
}

// POST /account/apikeys — creates a key and shows it once.
func (s *Server) handleAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	me, _ := adminFrom(r)
	_, raw, err := s.store.CreateAPIKey(me.ID, r.PostFormValue("label"))
	if errors.Is(err, store.ErrInvalidName) {
		s.renderAccount(w, r, http.StatusUnprocessableEntity, accountPage{Error: "apikeys.error.label"})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderAccount(w, r, http.StatusOK, accountPage{NewKey: raw})
}

// POST /account/apikeys/{id}/delete — only the admin's own keys.
func (s *Server) handleAPIKeyDelete(w http.ResponseWriter, r *http.Request) {
	me, _ := adminFrom(r)
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	if err := s.store.DeleteAPIKey(id, me.ID); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/account")
}
