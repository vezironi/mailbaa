package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"mailbaa/internal/authz"
	"mailbaa/internal/guard"
	"mailbaa/internal/store"
)

const (
	sessionCookie   = "mb_session"
	loginCSRFCookie = "mb_login_csrf"
	sessionTTL      = 12 * time.Hour
	dbTimeFormat    = "2006-01-02T15:04:05Z" // fixed width UTC, sorts lexically
	maxFormBytes    = 1 << 20
)

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxCSRF
)

// sessionCtx is the authenticated session attached to a request.
type sessionCtx struct {
	tokenHash string
	csrf      string
	admin     store.Admin
	principal authz.Principal
}

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is what the sessions table stores instead of the raw token.
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func sessionFrom(r *http.Request) *sessionCtx {
	sc, _ := r.Context().Value(ctxSession).(*sessionCtx)
	return sc
}

// principalFrom returns the logged-in admin's principal, freshly loaded for
// this request.
func principalFrom(r *http.Request) (authz.Principal, bool) {
	if sc := sessionFrom(r); sc != nil {
		return sc.principal, true
	}
	return authz.Principal{}, false
}

// adminFrom returns the logged-in admin record.
func adminFrom(r *http.Request) (store.Admin, bool) {
	if sc := sessionFrom(r); sc != nil {
		return sc.admin, true
	}
	return store.Admin{}, false
}

// csrfToken returns the CSRF token forms must echo in a "csrf" field (or
// the X-CSRF-Token header). Empty when the request has none.
func csrfToken(r *http.Request) string {
	tok, _ := r.Context().Value(ctxCSRF).(string)
	return tok
}

func withCSRF(r *http.Request, tok string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxCSRF, tok))
}

func (s *Server) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

// createSession stores a new session and returns its raw token.
func (s *Server) createSession(adminID int64) (string, error) {
	now := s.now().UTC()
	if _, err := s.cfg.PanelDB.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, now.Format(dbTimeFormat)); err != nil {
		return "", err
	}
	tok := newToken()
	_, err := s.cfg.PanelDB.Exec(`INSERT INTO sessions(token_hash, kind, admin_id, csrf, expires_at) VALUES(?,'admin',?,?,?)`,
		hashToken(tok), adminID, newToken(), now.Add(sessionTTL).Format(dbTimeFormat))
	return tok, err
}

func (s *Server) deleteSession(tokenHash string) error {
	_, err := s.cfg.PanelDB.Exec(`DELETE FROM sessions WHERE token_hash=?`, tokenHash)
	return err
}

// loadSession resolves the request's session cookie. It returns nil (no
// error) when there is no valid session; expired sessions and sessions of
// deleted or deactivated admins are deleted. The admin is reloaded on every
// call so role and domain changes apply immediately.
func (s *Server) loadSession(r *http.Request) (*sessionCtx, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	h := hashToken(c.Value)
	var adminID int64
	var csrf, exp string
	// Admin sessions only: a mailbox user's token (cookie mb_me) never
	// opens the admin panel, even if sent in this cookie.
	err = s.cfg.PanelDB.QueryRow(`SELECT admin_id, csrf, expires_at FROM sessions WHERE token_hash=? AND kind='admin'`, h).Scan(&adminID, &csrf, &exp)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	expires, perr := time.Parse(dbTimeFormat, exp)
	if perr != nil || !s.now().Before(expires) {
		return nil, s.deleteSession(h)
	}
	a, err := s.store.GetAdmin(adminID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !a.Active) {
		return nil, s.deleteSession(h)
	}
	if err != nil {
		return nil, err
	}
	return &sessionCtx{tokenHash: h, csrf: csrf, admin: a, principal: a.Principal()}, nil
}

// withSession requires a valid session; without one the client is sent to
// /login (303, or HX-Redirect for htmx requests).
func (s *Server) withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := s.loadSession(r)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if sc == nil {
			if _, err := r.Cookie(sessionCookie); err == nil {
				s.setCookie(w, sessionCookie, "", "/", -1)
			}
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sc)
		ctx = context.WithValue(ctx, ctxCSRF, sc.csrf)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type loginData struct {
	Username string
	Error    bool
}

// loginCSRF returns the pre-session CSRF token from the login cookie,
// issuing a new one if absent.
func (s *Server) loginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(loginCSRFCookie); err == nil && c.Value != "" {
		return c.Value
	}
	tok := newToken()
	s.setCookie(w, loginCSRFCookie, tok, "/login", int(sessionTTL.Seconds()))
	return tok
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if sc, err := s.loadSession(r); err == nil && sc != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	r = withCSRF(r, s.loginCSRF(w, r))
	s.render(w, r, http.StatusOK, "login", loginData{})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	tk, ok := s.reserveAccountLogin(w, r, guard.PanelUser, r.PostFormValue("username"), r.PostFormValue("password"))
	if !ok {
		return
	}
	failed := false
	defer func() { tk.Done(failed) }()
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || c.Value == "" || !tokensEqual(c.Value, r.PostFormValue("csrf")) {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	username := r.PostFormValue("username")
	a, err := s.store.CheckAdminLogin(username, r.PostFormValue("password"))
	if errors.Is(err, store.ErrNotFound) {
		failed = true // keep the reserved slot: this counts as a failed attempt
		r = withCSRF(r, c.Value)
		s.render(w, r, http.StatusOK, "login", loginData{Username: username, Error: true})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if a.TOTPEnabled {
		// Password only opens the second step (handlers_2fa.go).
		if old, err := r.Cookie(twoFACookie); err == nil && old.Value != "" {
			if err := s.deletePending2FA(hashToken(old.Value)); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
		if !s.dropOldSession(w, r) {
			return
		}
		tok, err := s.createPending2FA(a.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.setCookie(w, twoFACookie, tok, "/login", int(twoFATTL.Seconds()))
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	s.startSession(w, r, a.ID)
}

// dropOldSession deletes the session named by the request's cookie, if
// any, so a login never reuses a pre-existing session (fixation). On false
// a 500 has been written.
func (s *Server) dropOldSession(w http.ResponseWriter, r *http.Request) bool {
	if old, err := r.Cookie(sessionCookie); err == nil && old.Value != "" {
		if err := s.deleteSession(hashToken(old.Value)); err != nil {
			s.serverError(w, r, err)
			return false
		}
	}
	return true
}

// startSession issues a new session for a fully authenticated admin and
// redirects to the app.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, adminID int64) {
	if !s.dropOldSession(w, r) {
		return
	}
	tok, err := s.createSession(adminID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setCookie(w, sessionCookie, tok, "/", int(sessionTTL.Seconds()))
	s.setCookie(w, loginCSRFCookie, "", "/login", -1)
	if c, err := r.Cookie(twoFACookie); err == nil && c.Value != "" {
		s.setCookie(w, twoFACookie, "", "/login", -1)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sc := sessionFrom(r); sc != nil {
		if err := s.deleteSession(sc.tokenHash); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.setCookie(w, sessionCookie, "", "/", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func tokensEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
