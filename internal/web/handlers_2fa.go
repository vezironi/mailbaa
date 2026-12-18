package web

import (
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"mailbaa/internal/qr"
	"mailbaa/internal/secret"
	"mailbaa/internal/store"
	"mailbaa/internal/totp"
)

// Two-factor login (TOTP, RFC 6238) for panel admins.
//
// A correct password for an admin with 2FA enabled only creates a half
// session: a row in pending_2fa (sha256 of the token, 5 minutes, 5
// attempts) and the mb_2fa cookie, scoped to /login. It is not a session:
// withSession never looks at it, so it reaches no app route. The real
// session is created by POST /login/2fa after a valid TOTP or recovery
// code.

const (
	twoFACookie       = "mb_2fa"
	twoFATTL          = 5 * time.Minute
	twoFAMaxAttempts  = 5
	settingRequire2FA = "require_2fa"
	totpIssuer        = "mailbaa"
)

// createPending2FA stores a half session for adminID and returns its token.
func (s *Server) createPending2FA(adminID int64) (string, error) {
	now := s.now().UTC()
	if _, err := s.cfg.PanelDB.Exec(`DELETE FROM pending_2fa WHERE expires_at <= ?`, now.Format(dbTimeFormat)); err != nil {
		return "", err
	}
	tok := newToken()
	_, err := s.cfg.PanelDB.Exec(`INSERT INTO pending_2fa(token_hash, admin_id, expires_at) VALUES(?,?,?)`,
		hashToken(tok), adminID, now.Add(twoFATTL).Format(dbTimeFormat))
	return tok, err
}

func (s *Server) deletePending2FA(tokenHash string) error {
	_, err := s.cfg.PanelDB.Exec(`DELETE FROM pending_2fa WHERE token_hash=?`, tokenHash)
	return err
}

// pending2FA returns the half session's token hash and whether it is still
// usable (not expired, attempts left).
func (s *Server) pending2FA(r *http.Request) (string, bool, error) {
	c, err := r.Cookie(twoFACookie)
	if err != nil || c.Value == "" {
		return "", false, nil
	}
	h := hashToken(c.Value)
	var n int
	err = s.cfg.PanelDB.QueryRow(`SELECT count(*) FROM pending_2fa WHERE token_hash=? AND attempts<? AND expires_at>?`,
		h, twoFAMaxAttempts, s.now().UTC().Format(dbTimeFormat)).Scan(&n)
	return h, n == 1, err
}

// require2FA reports whether the super admin made 2FA mandatory.
func (s *Server) require2FA() (bool, error) {
	v, err := s.store.GetSetting(settingRequire2FA)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return v == "1", err
}

// openTOTPSecret decrypts a stored secret.
func (s *Server) openTOTPSecret(enc string) ([]byte, error) {
	b32, err := secret.Open(s.cfg.SecretKey, enc)
	if err != nil {
		return nil, err
	}
	return totp.DecodeSecret(string(b32))
}

// isTOTPInput reports whether input looks like a 6 digit code (spaces
// ignored); anything else is tried as a recovery code.
func isTOTPInput(input string) bool {
	in := strings.ReplaceAll(strings.TrimSpace(input), " ", "")
	if len(in) != totp.Digits {
		return false
	}
	for _, c := range in {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// checkTOTP verifies a TOTP code for an admin with 2FA enabled and consumes
// its time step.
func (s *Server) checkTOTP(adminID int64, input string) (bool, error) {
	st, err := s.store.TOTPState(adminID)
	if err != nil || !st.Enabled {
		return false, err
	}
	sec, err := s.openTOTPSecret(st.SecretEnc)
	if err != nil {
		return false, err
	}
	step, ok := totp.Verify(sec, input, s.now(), st.LastStep)
	if !ok {
		return false, nil
	}
	return s.store.UseTOTPStep(adminID, step)
}

// checkSecondFactor accepts a TOTP code or an unused recovery code.
func (s *Server) checkSecondFactor(adminID int64, input string) (bool, error) {
	if isTOTPInput(input) {
		return s.checkTOTP(adminID, input)
	}
	return s.store.UseRecoveryCode(adminID, input)
}

type login2FAData struct{ Error bool }

// GET /login/2fa
func (s *Server) handleLogin2FAForm(w http.ResponseWriter, r *http.Request) {
	_, ok, err := s.pending2FA(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.setCookie(w, twoFACookie, "", "/login", -1)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	r = withCSRF(r, s.loginCSRF(w, r))
	s.render(w, r, http.StatusOK, "login_2fa", login2FAData{})
}

// POST /login/2fa — failures count against the same per-IP budget as
// passwords, and each half session allows 5 attempts.
func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	ip, at := clientIP(r), s.now()
	if !s.limiter.reserve(ip, at) {
		s.httpError(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return
	}
	failed := false
	defer func() {
		if !failed {
			s.limiter.release(ip, at)
		}
	}()
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	lc, err := r.Cookie(loginCSRFCookie)
	if err != nil || lc.Value == "" || !tokensEqual(lc.Value, r.PostFormValue("csrf")) {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	backToLogin := func() {
		s.setCookie(w, twoFACookie, "", "/login", -1)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
	c, err := r.Cookie(twoFACookie)
	if err != nil || c.Value == "" {
		backToLogin()
		return
	}
	h := hashToken(c.Value)
	// Count the attempt before checking it, in one statement.
	res, err := s.cfg.PanelDB.Exec(`UPDATE pending_2fa SET attempts=attempts+1 WHERE token_hash=? AND attempts<? AND expires_at>?`,
		h, twoFAMaxAttempts, at.UTC().Format(dbTimeFormat))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if err := s.deletePending2FA(h); err != nil {
			s.serverError(w, r, err)
			return
		}
		backToLogin()
		return
	}
	var adminID int64
	var attempts int
	err = s.cfg.PanelDB.QueryRow(`SELECT admin_id, attempts FROM pending_2fa WHERE token_hash=?`, h).Scan(&adminID, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		backToLogin()
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	a, err := s.store.GetAdmin(adminID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !a.Active) {
		if err := s.deletePending2FA(h); err != nil {
			s.serverError(w, r, err)
			return
		}
		backToLogin()
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	ok, err := s.checkSecondFactor(a.ID, r.PostFormValue("code"))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		failed = true
		if attempts >= twoFAMaxAttempts {
			if err := s.deletePending2FA(h); err != nil {
				s.serverError(w, r, err)
				return
			}
			backToLogin()
			return
		}
		r = withCSRF(r, lc.Value)
		s.render(w, r, http.StatusOK, "login_2fa", login2FAData{Error: true})
		return
	}
	if err := s.deletePending2FA(h); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.startSession(w, r, a.ID)
}

// enforce2FA sends an admin without 2FA to the setup page while the
// require_2fa setting is on. Setup, logout and static files stay reachable
// (static is not under the app handler at all).
func (s *Server) enforce2FA(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc := sessionFrom(r)
		p := r.URL.Path
		exempt := p == "/account/2fa" || strings.HasPrefix(p, "/account/2fa/") || p == "/logout"
		if sc != nil && !sc.admin.TOTPEnabled && !exempt {
			req, err := s.require2FA()
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			if req {
				if r.Header.Get("HX-Request") == "true" {
					w.Header().Set("HX-Redirect", "/account/2fa")
					w.WriteHeader(http.StatusOK)
					return
				}
				http.Redirect(w, r, "/account/2fa", http.StatusSeeOther)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type twoFAPage struct {
	Enabled      bool
	Required     bool
	Secret       string // base32, during setup
	URI          string
	QR           template.HTML
	RecoveryLeft int
	NewCodes     []string // shown once after enable/regenerate
	Error        string
}

// renderTwoFA renders /account/2fa for the logged-in admin. During setup
// it creates (or reuses) the pending secret.
func (s *Server) renderTwoFA(w http.ResponseWriter, r *http.Request, status int, page twoFAPage) {
	me, _ := adminFrom(r)
	st, err := s.store.TOTPState(me.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if page.Required, err = s.require2FA(); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store") // secret and recovery codes
	page.Enabled = st.Enabled
	if st.Enabled {
		if page.RecoveryLeft, err = s.store.RecoveryCodesLeft(me.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.render(w, r, status, "account_2fa", page)
		return
	}
	var b32 string
	if st.SecretEnc != "" {
		if raw, err := secret.Open(s.cfg.SecretKey, st.SecretEnc); err == nil {
			b32 = string(raw)
		}
	}
	if b32 == "" { // none yet, or sealed with a lost key: start over
		_, fresh, err := totp.NewSecret()
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		enc, err := secret.Seal(s.cfg.SecretKey, []byte(fresh))
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if err := s.store.SetTOTPPending(me.ID, enc); err != nil {
			s.serverError(w, r, err)
			return
		}
		b32 = fresh
	}
	page.Secret = b32
	page.URI = totp.URI(totpIssuer, me.Username, b32)
	code, err := qr.Encode([]byte(page.URI))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// The SVG is generated from numbers and fixed markup only.
	page.QR = template.HTML(code.SVG(4))
	s.render(w, r, status, "account_2fa", page)
}

// GET /account/2fa
func (s *Server) handleAccount2FA(w http.ResponseWriter, r *http.Request) {
	s.renderTwoFA(w, r, http.StatusOK, twoFAPage{})
}

// newRecoveryCodes generates a set and returns the plain codes and hashes.
func (s *Server) newRecoveryCodes(w http.ResponseWriter, r *http.Request) ([]string, []string, bool) {
	plain, hashes, err := store.NewRecoveryCodes()
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	return plain, hashes, true
}

// POST /account/2fa/enable — confirms the pending secret with a code.
func (s *Server) handleAccount2FAEnable(w http.ResponseWriter, r *http.Request) {
	me, _ := adminFrom(r)
	st, err := s.store.TOTPState(me.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if st.Enabled {
		redirect(w, r, "/account/2fa")
		return
	}
	var sec []byte
	if st.SecretEnc != "" {
		sec, err = s.openTOTPSecret(st.SecretEnc)
	}
	if st.SecretEnc == "" || err != nil {
		redirect(w, r, "/account/2fa") // shows a fresh secret
		return
	}
	var step int64
	ok, done := s.guardCode(w, r, func() (bool, error) {
		var ok bool
		step, ok = totp.Verify(sec, r.PostFormValue("code"), s.now(), st.LastStep)
		return ok, nil
	})
	if done {
		return
	}
	if !ok {
		s.renderTwoFA(w, r, http.StatusUnprocessableEntity, twoFAPage{Error: "twofa.error.code"})
		return
	}
	plain, hashes, ok := s.newRecoveryCodes(w, r)
	if !ok {
		return
	}
	err = s.store.EnableTOTP(me.ID, step, hashes)
	if errors.Is(err, store.ErrExists) {
		s.renderTwoFA(w, r, http.StatusUnprocessableEntity, twoFAPage{Error: "twofa.error.code"})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderTwoFA(w, r, http.StatusOK, twoFAPage{NewCodes: plain})
}

// checkOwnPassword verifies the logged-in admin's password, counting
// failures against the login rate limit. On false the caller re-renders
// with an error, unless limited (then a 429 has been written).
func (s *Server) checkOwnPassword(w http.ResponseWriter, r *http.Request, pw string) (ok, done bool) {
	ip, at := clientIP(r), s.now()
	if !s.limiter.reserve(ip, at) {
		s.httpError(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return false, true
	}
	me, _ := adminFrom(r)
	_, err := s.store.CheckAdminLogin(me.Username, pw)
	if errors.Is(err, store.ErrNotFound) {
		return false, false // keep the slot: a failed attempt
	}
	s.limiter.release(ip, at)
	if err != nil {
		s.serverError(w, r, err)
		return false, true
	}
	return true, false
}

// guardCode runs a second-factor check of the logged-in admin under two
// budgets: the per-admin lock in the panel DB (TOTPMaxFailures failures,
// then locked until TOTPLockout after the last one; the attempt is counted
// before the check, so parallel requests cannot exceed it) and the per-IP
// login limiter. A failure keeps both counts; success clears the admin's
// counter. On done the response has been written (locked 429, rate
// limited 429, or 500).
func (s *Server) guardCode(w http.ResponseWriter, r *http.Request, check func() (bool, error)) (ok, done bool) {
	me, _ := adminFrom(r)
	ip, at := clientIP(r), s.now()
	if !s.limiter.reserve(ip, at) {
		s.httpError(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return false, true
	}
	allowed, err := s.store.ReserveTOTPAttempt(me.ID, at)
	if err != nil || !allowed {
		s.limiter.release(ip, at)
		if err != nil {
			s.serverError(w, r, err)
		} else {
			s.renderTwoFA(w, r, http.StatusTooManyRequests, twoFAPage{Error: "twofa.error.locked"})
		}
		return false, true
	}
	ok, err = check()
	if err != nil {
		s.limiter.release(ip, at)
		s.serverError(w, r, err)
		return false, true
	}
	if !ok {
		return false, false
	}
	s.limiter.release(ip, at)
	if err := s.store.ClearTOTPFailures(me.ID); err != nil {
		s.serverError(w, r, err)
		return false, true
	}
	return true, false
}

// passwordAndCode checks the password, then the second factor under
// guardCode (TOTP only unless anyCode allows a recovery code). On false
// the error page or response has been written.
func (s *Server) passwordAndCode(w http.ResponseWriter, r *http.Request, anyCode bool) bool {
	me, _ := adminFrom(r)
	ok, done := s.checkOwnPassword(w, r, r.PostFormValue("password"))
	if done {
		return false
	}
	if !ok {
		s.renderTwoFA(w, r, http.StatusUnprocessableEntity, twoFAPage{Error: "account.error.old_password"})
		return false
	}
	ok, done = s.guardCode(w, r, func() (bool, error) {
		if anyCode {
			return s.checkSecondFactor(me.ID, r.PostFormValue("code"))
		}
		return s.checkTOTP(me.ID, r.PostFormValue("code"))
	})
	if done {
		return false
	}
	if !ok {
		s.renderTwoFA(w, r, http.StatusUnprocessableEntity, twoFAPage{Error: "twofa.error.code"})
		return false
	}
	return true
}

// POST /account/2fa/disable — needs the password and a current code (or a
// recovery code).
func (s *Server) handleAccount2FADisable(w http.ResponseWriter, r *http.Request) {
	me, _ := adminFrom(r)
	if !s.passwordAndCode(w, r, true) {
		return
	}
	if err := s.store.DisableTOTP(me.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/account?saved=1")
}

// POST /account/2fa/recovery — a new set of recovery codes (the old set
// stops working); needs the password and a current TOTP code.
func (s *Server) handleAccount2FARecovery(w http.ResponseWriter, r *http.Request) {
	me, _ := adminFrom(r)
	if !s.passwordAndCode(w, r, false) {
		return
	}
	plain, hashes, ok := s.newRecoveryCodes(w, r)
	if !ok {
		return
	}
	if err := s.store.ReplaceRecoveryCodes(me.ID, hashes); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.renderTwoFA(w, r, http.StatusOK, twoFAPage{NewCodes: plain})
}

// POST /admins/{id}/2fa/reset — super admins turn off another admin's 2FA
// (lost device and recovery codes). Their own 2FA goes through
// /account/2fa/disable, which needs the password and a code (403 here).
func (s *Server) handleAdmin2FAReset(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	a, ok := s.targetAdmin(w, r)
	if !ok {
		return
	}
	if a.ID == principal(r).AdminID {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if err := s.store.DisableTOTP(a.ID); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/admins")
}

// POST /settings/2fa — super admins make 2FA mandatory for every admin.
func (s *Server) handleSettings2FA(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	v := "0"
	if x := r.PostFormValue("require_2fa"); x == "1" || x == "on" {
		v = "1"
	}
	if err := s.store.SetSetting(settingRequire2FA, v); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/settings?saved=1")
}
