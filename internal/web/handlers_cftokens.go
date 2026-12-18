package web

import (
	"context"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/secret"
	"mailbaa/internal/store"
)

// Every token handler works on the logged-in admin's own tokens only; the
// store queries are keyed by admin id, so another admin's token id behaves
// exactly like one that does not exist (404).

const maxTokenLen = 512

// returnRe whitelists the pages the token form may send the user back to.
var returnRe = regexp.MustCompile(`^(/domains/[0-9]+/dns|/settings)$`)

func safeReturn(v string) string {
	if returnRe.MatchString(v) {
		return v
	}
	return ""
}

// validToken accepts visible ASCII without spaces (Cloudflare tokens are
// [A-Za-z0-9_-]); anything else is refused before contacting Cloudflare.
func validToken(tok string) bool {
	if tok == "" || len(tok) > maxTokenLen {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= ' ' || tok[i] > '~' {
			return false
		}
	}
	return true
}

type cfTokensPage struct {
	Tokens []store.CFToken
	Label  string // submitted label on error; the token is never echoed
	Return string
	Error  string
}

func (s *Server) renderCFTokens(w http.ResponseWriter, r *http.Request, status int, page cfTokensPage) {
	a, _ := adminFrom(r)
	toks, err := s.store.ListCFTokens(a.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page.Tokens = toks
	s.render(w, r, status, "cftokens", page)
}

// GET /cloudflare/tokens
func (s *Server) handleCFTokens(w http.ResponseWriter, r *http.Request) {
	s.renderCFTokens(w, r, http.StatusOK, cfTokensPage{Return: safeReturn(r.URL.Query().Get("return"))})
}

// POST /cloudflare/tokens — verify with Cloudflare, then store sealed.
func (s *Server) handleCFTokenCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	a, _ := adminFrom(r)
	label := strings.TrimSpace(r.PostForm.Get("label"))
	tok := strings.TrimSpace(r.PostForm.Get("token"))
	ret := safeReturn(r.PostForm.Get("return"))
	fail := func(status int, key string) {
		s.renderCFTokens(w, r, status, cfTokensPage{Label: label, Return: ret, Error: key})
	}
	if label == "" || len([]rune(label)) > 64 {
		fail(http.StatusUnprocessableEntity, "error.cf_label_invalid")
		return
	}
	if !validToken(tok) {
		fail(http.StatusUnprocessableEntity, "error.cf_token_invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.cfg.NewCF(tok).VerifyToken(ctx); err != nil {
		var ae *cloudflare.APIError
		// A 4xx other than rate limiting is Cloudflare refusing this token
		// (e.g. code 1000 invalid token, 6003/6111 malformed header).
		if errors.Is(err, cloudflare.ErrUnauthorized) ||
			(errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != http.StatusTooManyRequests) {
			fail(http.StatusUnprocessableEntity, "error.cf_token_invalid")
			return
		}
		log.Printf("web: cloudflare token verify (admin %s): %v", a.Username, err)
		fail(http.StatusBadGateway, "error.cf_unreachable")
		return
	}
	sealed, err := secret.Seal(s.cfg.SecretKey, []byte(tok))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	last4 := tok
	if len(last4) > 4 {
		last4 = last4[len(last4)-4:]
	}
	if _, err := s.store.AddCFToken(a.ID, label, sealed, last4); err != nil {
		if errors.Is(err, store.ErrInvalidName) {
			fail(http.StatusUnprocessableEntity, "error.cf_label_invalid")
			return
		}
		s.serverError(w, r, err)
		return
	}
	if ret != "" {
		redirect(w, r, ret)
		return
	}
	redirect(w, r, "/cloudflare/tokens")
}

// POST /cloudflare/tokens/{id}/delete
func (s *Server) handleCFTokenDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return
	}
	a, _ := adminFrom(r)
	err := s.store.DeleteCFToken(id, a.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/cloudflare/tokens")
}

// providerFor opens the posted token_id, which must belong to the logged-in
// admin (404 otherwise, as for a missing one). On false the response has
// been written.
func (s *Server) providerFor(w http.ResponseWriter, r *http.Request) (dnsProvider, int64, bool) {
	id, err := parseCount(r.PostForm.Get("token_id"))
	if err != nil || id == 0 {
		s.notFound(w, r)
		return nil, 0, false
	}
	a, _ := adminFrom(r)
	sealed, err := s.store.CFTokenSealed(id, a.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil, 0, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil, 0, false
	}
	tok, err := secret.Open(s.cfg.SecretKey, sealed)
	if err != nil {
		// secret.key was lost or replaced: only re-adding the token helps.
		log.Printf("web: cloudflare token %d cannot be decrypted (secret key changed?)", id)
		s.httpError(w, r, http.StatusUnprocessableEntity, "error.cf_token_undecryptable")
		return nil, 0, false
	}
	return s.cfg.NewCF(string(tok)), id, true
}
