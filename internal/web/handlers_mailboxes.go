package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"mailbaa/internal/store"
)

// POST /domains/{id}/mailboxes
func (s *Server) handleMailboxCreate(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	f := r.PostForm
	quota, err := parseMiB(f.Get("quota"))
	if err == nil {
		_, err = s.store.CreateMailbox(d.ID, f.Get("local_part"), f.Get("password"), f.Get("display_name"), quota)
	}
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
		form := url.Values{"local_part": {f.Get("local_part")}, "display_name": {f.Get("display_name")}, "quota": {f.Get("quota")}}
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: key, MailboxForm: form})
		return
	}
	redirect(w, r, domainURL(d.ID))
}

type mailboxPage struct {
	Mailbox  store.Mailbox
	Domain   store.Domain
	Quota    string // MiB, as shown in the form
	Forward  string // forwarding targets, comma separated
	KeepCopy bool
	Error    string
}

// renderMailbox renders the mailbox page; m must already be authorized.
func (s *Server) renderMailbox(w http.ResponseWriter, r *http.Request, status int, m store.Mailbox, page mailboxPage) {
	d, err := s.store.GetDomain(m.DomainID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	aliases, err := s.store.ListAliases(m.DomainID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page.Mailbox, page.Domain = m, d
	if page.Quota == "" {
		page.Quota = strconv.FormatInt(mib(m.Quota), 10)
	}
	if page.Error == "" || page.Forward == "" { // otherwise show the rejected input back
		page.Forward, page.KeepCopy = "", false
		for _, a := range aliases {
			if a.Source != m.Address {
				continue
			}
			for _, g := range a.Goto {
				if g == m.Address {
					page.KeepCopy = true
					continue
				}
				if page.Forward != "" {
					page.Forward += ", "
				}
				page.Forward += g
			}
		}
	}
	s.render(w, r, status, "mailbox", page)
}

// GET /mailboxes/{id}
func (s *Server) handleMailbox(w http.ResponseWriter, r *http.Request) {
	m, ok := s.scopedMailbox(w, r)
	if !ok {
		return
	}
	s.renderMailbox(w, r, http.StatusOK, m, mailboxPage{})
}

// mailboxResult finishes a mailbox POST: 404 if the mailbox vanished, 422
// with the page for validation errors, otherwise a redirect to the page.
func (s *Server) mailboxResult(w http.ResponseWriter, r *http.Request, m store.Mailbox, err error, page mailboxPage) {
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
		page.Error = key
		s.renderMailbox(w, r, http.StatusUnprocessableEntity, m, page)
		return
	}
	redirect(w, r, mailboxURL(m.ID))
}

// POST /mailboxes/{id} — display name, quota (MiB) and active.
func (s *Server) handleMailboxUpdate(w http.ResponseWriter, r *http.Request) {
	m, ok := s.scopedMailbox(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	f := r.PostForm
	upd := m
	var err error
	if f.Has("display_name") {
		upd.DisplayName = f.Get("display_name")
	}
	if f.Has("quota") {
		upd.Quota, err = parseMiB(f.Get("quota"))
	}
	if f.Has("active") {
		upd.Active = f.Get("active") != "0"
	}
	if err == nil {
		err = s.store.UpdateMailbox(upd)
	}
	page := mailboxPage{}
	if err != nil {
		page.Quota = f.Get("quota")
	}
	s.mailboxResult(w, r, m, err, page)
}

// POST /mailboxes/{id}/password
func (s *Server) handleMailboxPassword(w http.ResponseWriter, r *http.Request) {
	m, ok := s.scopedMailbox(w, r)
	if !ok {
		return
	}
	err := s.store.SetMailboxPassword(m.ID, r.PostFormValue("password"))
	s.mailboxResult(w, r, m, err, mailboxPage{})
}

// POST /mailboxes/{id}/forwarding — empty targets remove the forwarding.
func (s *Server) handleMailboxForwarding(w http.ResponseWriter, r *http.Request) {
	m, ok := s.scopedMailbox(w, r)
	if !ok {
		return
	}
	targets := r.PostFormValue("targets")
	keep := r.PostFormValue("keep_copy")
	err := s.store.SetForwarding(m.ID, splitTargets(targets), keep == "on" || keep == "1")
	s.mailboxResult(w, r, m, err, mailboxPage{Forward: targets, KeepCopy: keep == "on" || keep == "1"})
}

// POST /mailboxes/{id}/delete — the record goes first, then the Dovecot
// agent moves the Maildir to its trash (purged after 7 days). When that
// fails the deletion stays and the page shows a warning.
func (s *Server) handleMailboxDelete(w http.ResponseWriter, r *http.Request) {
	m, ok := s.scopedMailbox(w, r)
	if !ok {
		return
	}
	d, err := s.store.GetDomain(m.DomainID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	err = s.store.DeleteMailbox(m.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	to := domainURL(m.DomainID)
	if a := s.cfg.Agents.Dovecot; a == nil {
		to += "?warn=maildir"
	} else {
		ctx, cancel := agentCtx(r)
		_, aerr := a.DeleteMaildir(ctx, d.Name, m.LocalPart)
		cancel()
		if aerr = ignoreMissing(aerr); aerr != nil {
			agentErrKey("maildir delete", aerr)
			to += "?warn=maildir"
		}
	}
	redirect(w, r, to)
}
