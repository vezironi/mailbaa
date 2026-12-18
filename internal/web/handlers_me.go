package web

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"mailbaa/internal/guard"
	"mailbaa/internal/sieve"
	"mailbaa/internal/store"
)

// Self-service for mailbox users (/me): password, forwarding and the
// vacation auto-reply. Mailbox sessions are rows of the panel's sessions
// table with kind 'mailbox' and their own cookie (mb_me, path /me): the
// admin middleware loads only kind 'admin' from mb_session, this one only
// kind 'mailbox' from mb_me, so neither session opens the other's routes.
// The JSON API takes bearer API keys only.

const (
	meCookie          = "mb_me"
	meLoginCSRFCookie = "mb_me_login_csrf"
	mePath            = "/me"
)

// SieveConn is the part of a ManageSieve session (*sieve.Client) the
// self-service page uses.
type SieveConn interface {
	ListScripts() ([]sieve.Script, error)
	GetScript(name string) (string, error)
	PutScript(name, content string) error
	SetActive(name string) error
	Close() error
}

// SieveOpener opens a ManageSieve session as the given mailbox user (the
// panel logs in with the Dovecot master user).
type SieveOpener func(ctx context.Context, user string) (SieveConn, error)

// meCtx is an authenticated mailbox session.
type meCtx struct {
	tokenHash string
	csrf      string
	mailbox   store.Mailbox
}

const ctxMe ctxKey = 100

func meFrom(r *http.Request) *meCtx {
	mc, _ := r.Context().Value(ctxMe).(*meCtx)
	return mc
}

func (s *Server) meRoutes() {
	s.root.HandleFunc("GET /me/login", s.handleMeLoginForm)
	s.root.HandleFunc("POST /me/login", s.handleMeLogin)
	me := http.NewServeMux()
	me.HandleFunc("GET /me", s.handleMe)
	me.HandleFunc("POST /me/password", s.handleMePassword)
	me.HandleFunc("POST /me/forwarding", s.handleMeForwarding)
	me.HandleFunc("POST /me/vacation", s.handleMeVacation)
	me.HandleFunc("POST /me/logout", s.handleMeLogout)
	h := s.withMailboxSession(s.requireCSRF(me))
	s.root.Handle("/me", h)
	s.root.Handle("/me/", h)
}

// createMeSession stores a new mailbox session and returns its raw token.
func (s *Server) createMeSession(m store.Mailbox) (string, error) {
	now := s.now().UTC()
	if _, err := s.cfg.PanelDB.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, now.Format(dbTimeFormat)); err != nil {
		return "", err
	}
	tok := newToken()
	_, err := s.cfg.PanelDB.Exec(`INSERT INTO sessions(token_hash, kind, mailbox_id, mailbox_addr, csrf, expires_at)
		VALUES(?,'mailbox',?,?,?,?)`, hashToken(tok), m.ID, m.Address, newToken(), now.Add(sessionTTL).Format(dbTimeFormat))
	return tok, err
}

// loadMeSession resolves the mb_me cookie. Expired sessions and sessions
// of deleted, renamed (reused id) or inactive mailboxes or domains are
// deleted.
func (s *Server) loadMeSession(r *http.Request) (*meCtx, error) {
	c, err := r.Cookie(meCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	h := hashToken(c.Value)
	var id int64
	var addr, csrf, exp string
	err = s.cfg.PanelDB.QueryRow(`SELECT mailbox_id, mailbox_addr, csrf, expires_at FROM sessions
		WHERE token_hash=? AND kind='mailbox'`, h).Scan(&id, &addr, &csrf, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	expires, perr := time.Parse(dbTimeFormat, exp)
	if perr != nil || !s.now().Before(expires) {
		return nil, s.deleteSession(h)
	}
	m, err := s.store.GetMailbox(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && m.Address != addr) {
		return nil, s.deleteSession(h)
	}
	if err != nil {
		return nil, err
	}
	ok, err := s.store.MailboxUsable(id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, s.deleteSession(h)
	}
	return &meCtx{tokenHash: h, csrf: csrf, mailbox: m}, nil
}

// withMailboxSession requires a mailbox session; without one the client
// goes to /me/login.
func (s *Server) withMailboxSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mc, err := s.loadMeSession(r)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if mc == nil {
			if _, err := r.Cookie(meCookie); err == nil {
				s.setCookie(w, meCookie, "", mePath, -1)
			}
			http.Redirect(w, r, "/me/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), ctxMe, mc)
		ctx = context.WithValue(ctx, ctxCSRF, mc.csrf)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type meLoginData struct {
	Address string
	Error   bool
}

func (s *Server) meLoginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(meLoginCSRFCookie); err == nil && c.Value != "" {
		return c.Value
	}
	tok := newToken()
	s.setCookie(w, meLoginCSRFCookie, tok, "/me/login", int(sessionTTL.Seconds()))
	return tok
}

// GET /me/login
func (s *Server) handleMeLoginForm(w http.ResponseWriter, r *http.Request) {
	if mc, err := s.loadMeSession(r); err == nil && mc != nil {
		http.Redirect(w, r, mePath, http.StatusSeeOther)
		return
	}
	r = withCSRF(r, s.meLoginCSRF(w, r))
	s.render(w, r, http.StatusOK, "me_login", meLoginData{})
}

// POST /me/login — mailbox address and password. Same guard as the admin
// login (bucket "login" by client address; a "mail" block closes it too);
// through the gateway also per mailbox, in the mail "gateway" bucket.
// Admin credentials never work here: only mailboxes are looked up.
func (s *Server) handleMeLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	tk, ok := s.reserveAccountLogin(w, r, guard.Gateway, strings.TrimSpace(r.PostFormValue("address")), r.PostFormValue("password"))
	if !ok {
		return
	}
	failed := false
	defer func() { tk.Done(failed) }()
	c, err := r.Cookie(meLoginCSRFCookie)
	if err != nil || c.Value == "" || !tokensEqual(c.Value, r.PostFormValue("csrf")) {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	address := strings.TrimSpace(r.PostFormValue("address"))
	m, err := s.store.CheckMailboxLogin(address, r.PostFormValue("password"))
	if errors.Is(err, store.ErrNotFound) {
		failed = true
		r = withCSRF(r, c.Value)
		s.render(w, r, http.StatusOK, "me_login", meLoginData{Address: address, Error: true})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Never reuse a pre-existing session (fixation).
	if old, err := r.Cookie(meCookie); err == nil && old.Value != "" {
		if err := s.deleteSession(hashToken(old.Value)); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	tok, err := s.createMeSession(m)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setCookie(w, meCookie, tok, mePath, int(sessionTTL.Seconds()))
	s.setCookie(w, meLoginCSRFCookie, "", "/me/login", -1)
	http.Redirect(w, r, mePath, http.StatusSeeOther)
}

// POST /me/logout
func (s *Server) handleMeLogout(w http.ResponseWriter, r *http.Request) {
	if mc := meFrom(r); mc != nil {
		if err := s.deleteSession(mc.tokenHash); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.setCookie(w, meCookie, "", mePath, -1)
	http.Redirect(w, r, "/me/login", http.StatusSeeOther)
}

// mePage is the /me template data.
type mePage struct {
	Mailbox  store.Mailbox
	Forward  string
	KeepCopy bool
	// Vacation form state (from the "mailbaa" script, or the rejected
	// input after an error).
	Vacation       sieve.Vacation
	VacationActive bool   // the mailbaa script is active and enabled
	OtherActive    string // another active script of the user
	NeedConfirm    bool   // enabling would replace OtherActive: ask first
	SieveDown      bool   // ManageSieve unreachable: vacation unavailable
	Error          string
	Saved          string // i18n key of the success notice
}

// sieveState is what the page needs from the user's scripts.
type sieveState struct {
	exists, active bool // the mailbaa script
	vac            sieve.Vacation
	parsed         bool   // the mailbaa script is one we wrote
	other          string // another active script
	names          map[string]bool
}

func readSieveState(c SieveConn) (sieveState, error) {
	var st sieveState
	list, err := c.ListScripts()
	if err != nil {
		return st, err
	}
	st.names = map[string]bool{}
	for _, sc := range list {
		st.names[sc.Name] = true
		if sc.Name == sieve.ScriptName {
			st.exists, st.active = true, sc.Active
		} else if sc.Active {
			st.other = sc.Name
		}
	}
	if st.exists {
		body, err := c.GetScript(sieve.ScriptName)
		if err != nil {
			return st, err
		}
		st.vac, st.parsed = sieve.ParseVacation(body)
	}
	return st, nil
}

func (s *Server) openSieve(r *http.Request, m store.Mailbox) (SieveConn, error) {
	if s.cfg.Sieve == nil {
		return nil, errors.New("ManageSieve is not configured")
	}
	return s.cfg.Sieve(r.Context(), m.Address)
}

// renderMe renders /me for the session's mailbox. Unless page.Vacation
// already carries rejected input, the vacation state is read over
// ManageSieve; when that fails the section shows "unavailable".
func (s *Server) renderMe(w http.ResponseWriter, r *http.Request, status int, page mePage, readVacation bool) {
	mc := meFrom(r)
	m := mc.mailbox
	page.Mailbox = m
	if page.Error == "" || page.Forward == "" {
		aliases, err := s.store.ListAliases(m.DomainID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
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
	if readVacation {
		c, err := s.openSieve(r, m)
		if err == nil {
			var st sieveState
			st, err = readSieveState(c)
			c.Close()
			if err == nil {
				if st.parsed {
					page.Vacation = st.vac
				}
				page.VacationActive = st.active && st.parsed && st.vac.Enabled
				page.OtherActive = st.other
			}
		}
		if err != nil {
			log.Printf("web: /me: managesieve for %s: %v", m.Address, err)
			page.SieveDown = true
		}
	}
	s.render(w, r, status, "me", page)
}

// GET /me
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	page := mePage{}
	switch r.URL.Query().Get("saved") {
	case "password":
		page.Saved = "me.saved.password"
	case "forwarding":
		page.Saved = "me.saved.forwarding"
	case "vacation":
		page.Saved = "me.saved.vacation"
	}
	s.renderMe(w, r, http.StatusOK, page, true)
}

// POST /me/password — the current password is required (failures count
// against the login guard), the new one twice.
func (s *Server) handleMePassword(w http.ResponseWriter, r *http.Request) {
	mc := meFrom(r)
	tk, reserved := s.reserveLogin(w, r)
	if !reserved {
		return
	}
	ok, err := s.store.CheckMailboxPassword(mc.mailbox.ID, r.PostFormValue("old_password"))
	if err != nil {
		tk.Release()
		s.serverError(w, r, err)
		return
	}
	if !ok {
		tk.Fail()
		s.renderMe(w, r, http.StatusUnprocessableEntity, mePage{Error: "account.error.old_password"}, true)
		return
	}
	tk.Release()
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("password2") {
		s.renderMe(w, r, http.StatusUnprocessableEntity, mePage{Error: "me.error.mismatch"}, true)
		return
	}
	// Other sessions of this mailbox end; this one stays.
	if err := s.store.SetMailboxPasswordKeep(mc.mailbox.ID, pw, mc.tokenHash); err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		s.renderMe(w, r, http.StatusUnprocessableEntity, mePage{Error: key}, true)
		return
	}
	redirect(w, r, mePath+"?saved=password")
}

// POST /me/forwarding — same rules as the admin's mailbox page; empty
// targets remove the forwarding.
func (s *Server) handleMeForwarding(w http.ResponseWriter, r *http.Request) {
	mc := meFrom(r)
	targets := r.PostFormValue("targets")
	keep := r.PostFormValue("keep_copy") == "on" || r.PostFormValue("keep_copy") == "1"
	if err := s.store.SetForwarding(mc.mailbox.ID, splitTargets(targets), keep); err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		s.renderMe(w, r, http.StatusUnprocessableEntity, mePage{Error: key, Forward: targets, KeepCopy: keep}, true)
		return
	}
	redirect(w, r, mePath+"?saved=forwarding")
}

// vacationErrorKey maps script validation errors to i18n keys.
func vacationErrorKey(err error) (string, bool) {
	switch {
	case errors.Is(err, sieve.ErrDate):
		return "me.error.date", true
	case errors.Is(err, sieve.ErrDateOrder):
		return "me.error.date_order", true
	case errors.Is(err, sieve.ErrBody):
		return "me.error.body", true
	case errors.Is(err, sieve.ErrSubject):
		return "me.error.subject", true
	}
	return "", false
}

// POST /me/vacation — writes the "mailbaa" script and activates it (or,
// when turned off, rewrites it without the vacation action and gives the
// activation back to the script that was active before, if it still
// exists). Other scripts are never changed; when another script is active,
// enabling needs the "confirm" box because ManageSieve has one active
// script.
func (s *Server) handleMeVacation(w http.ResponseWriter, r *http.Request) {
	mc := meFrom(r)
	m := mc.mailbox
	if err := r.ParseForm(); err != nil { // already parsed by requireCSRF
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	f := r.PostForm
	on := f.Get("enabled") == "on" || f.Get("enabled") == "1"
	v := sieve.Vacation{Enabled: on, Subject: f.Get("subject"), Body: f.Get("body"),
		Start: strings.TrimSpace(f.Get("start")), End: strings.TrimSpace(f.Get("end"))}
	bad := func(status int, key string, page mePage) {
		page.Error, page.Vacation = key, v
		s.renderMe(w, r, status, page, false)
	}
	addrs, err := s.store.MailboxAddresses(m)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v.From, v.Addresses = m.Address, addrs
	// Validate before touching ManageSieve.
	if _, err := sieve.VacationScript(v); err != nil {
		key, ok := vacationErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		bad(http.StatusUnprocessableEntity, key, mePage{})
		return
	}
	c, err := s.openSieve(r, m)
	if err != nil {
		log.Printf("web: /me/vacation: managesieve for %s: %v", m.Address, err)
		bad(http.StatusServiceUnavailable, "me.error.sieve", mePage{SieveDown: true})
		return
	}
	defer c.Close()
	st, err := readSieveState(c)
	if err != nil {
		log.Printf("web: /me/vacation: managesieve for %s: %v", m.Address, err)
		bad(http.StatusServiceUnavailable, "me.error.sieve", mePage{SieveDown: true})
		return
	}
	prev := ""
	if st.parsed {
		prev = st.vac.Previous
	}
	activate := ""
	switch {
	case on && st.other != "":
		if f.Get("confirm") != "1" && f.Get("confirm") != "on" {
			bad(http.StatusUnprocessableEntity, "me.error.confirm", mePage{OtherActive: st.other, NeedConfirm: true})
			return
		}
		v.Previous, activate = st.other, sieve.ScriptName
	case on:
		v.Previous, activate = prev, sieve.ScriptName
	case st.active:
		// Turning off: hand the activation back, or deactivate.
		if prev != "" && st.names[prev] {
			activate = prev
		}
		v.Previous = ""
	default:
		v.Previous = prev
	}
	script, err := sieve.VacationScript(v)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := c.PutScript(sieve.ScriptName, script); err != nil {
		log.Printf("web: /me/vacation: PUTSCRIPT for %s: %v", m.Address, err)
		bad(http.StatusBadGateway, "me.error.sieve", mePage{})
		return
	}
	if on || st.active {
		if err := c.SetActive(activate); err != nil {
			log.Printf("web: /me/vacation: SETACTIVE for %s: %v", m.Address, err)
			bad(http.StatusBadGateway, "me.error.sieve", mePage{})
			return
		}
	}
	redirect(w, r, mePath+"?saved=vacation")
}
