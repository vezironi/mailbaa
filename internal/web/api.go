package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"

	"mailbaa/internal/guard"
	"mailbaa/internal/store"
)

// JSON API under /api/v1/, authenticated only by "Authorization: Bearer
// mb_<32 hex>". Cookies are ignored (a session cookie alone is 401), so
// there is no CSRF to check. The key acts as its owner: the admin is
// reloaded on every request like a session, an inactive owner is 401, and
// every operation goes through the same service functions (service.go) and
// 404 scope rules as the HTML panel. Errors are {"error":"<code>"}.

// apiRoutes builds the API mux; s.withAPIKey wraps it.
func (s *Server) apiRoutes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/domains", s.apiDomains)
	m.HandleFunc("GET /api/v1/domains/{id}/mailboxes", s.apiMailboxes)
	m.HandleFunc("POST /api/v1/domains/{id}/mailboxes", s.apiMailboxCreate)
	m.HandleFunc("DELETE /api/v1/mailboxes/{id}", s.apiMailboxDelete)
	m.HandleFunc("POST /api/v1/domains/{id}/aliases", s.apiAliasCreate)
	m.HandleFunc("DELETE /api/v1/aliases/{id}", s.apiAliasDelete)
	notFound := func(w http.ResponseWriter, r *http.Request) { apiError(w, http.StatusNotFound, "not_found") }
	m.HandleFunc("/api/v1/", notFound)
	m.HandleFunc("/api/v1", notFound)
	return s.withAPIKey(m)
}

func apiJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, code string) {
	apiJSON(w, status, map[string]string{"error": code})
}

// bearerToken returns the token of an "Authorization: Bearer <token>"
// header; the scheme is case-insensitive (RFC 9110).
func bearerToken(r *http.Request) string {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(tok)
}

// withAPIKey authenticates the bearer key. Unknown keys count against a
// per-IP failure budget of their own (guard bucket "api", not the login one); valid
// keys use no slot. An IP over budget gets 429 before any lookup, so it
// cannot keep testing keys.
func (s *Server) withAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := bearerToken(r)
		if key == "" {
			apiError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		ip, at := clientIP(r), s.now()
		d := s.guard.Check(guard.API, ip, at)
		if d.Blocked {
			apiError(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
		if d.Delay > 0 {
			s.sleep(d.Delay)
		}
		adminID, err := s.store.LookupAPIKey(key, at)
		if errors.Is(err, store.ErrNotFound) {
			// Only a miss takes a slot; parallel misses past the budget
			// get 429 instead of 401.
			tk, ok := s.guard.Reserve(guard.API, ip, at)
			if !ok {
				apiError(w, http.StatusTooManyRequests, "rate_limited")
				return
			}
			tk.Fail()
			apiError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			s.apiInternal(w, r, err)
			return
		}
		a, err := s.store.GetAdmin(adminID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !a.Active) {
			apiError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			s.apiInternal(w, r, err)
			return
		}
		if !a.TOTPEnabled {
			req, err := s.require2FA()
			if err != nil {
				s.apiInternal(w, r, err)
				return
			}
			if req {
				apiError(w, http.StatusForbidden, "2fa_required")
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxSession, &sessionCtx{admin: a, principal: a.Principal()})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) apiInternal(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("api: %s %s: %v", r.Method, r.URL.Path, err)
	apiError(w, http.StatusInternalServerError, "internal")
}

// apiFail maps a service error to a status and code.
func (s *Server) apiFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case isNotFound(err):
		apiError(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrExists):
		apiError(w, http.StatusConflict, "exists")
	default:
		key, ok := userErrorKey(err)
		if !ok {
			s.apiInternal(w, r, err)
			return
		}
		apiError(w, http.StatusUnprocessableEntity, strings.TrimPrefix(key, "error."))
	}
}

// decodeJSON reads one JSON object with no unknown fields into v. On false
// a 400 has been written.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFormBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		apiError(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

func apiPathID(r *http.Request) int64 {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0 // every service function answers ErrNotFound for 0
	}
	return id
}

type apiDomain struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	DisplayName        string `json:"display_name"`
	Active             bool   `json:"active"`
	MaxMailboxes       int64  `json:"max_mailboxes"`
	MaxTotalQuotaMiB   int64  `json:"max_total_quota_mib"`
	MaxMailboxQuotaMiB int64  `json:"max_mailbox_quota_mib"`
	DefaultQuotaMiB    int64  `json:"default_quota_mib"`
}

type apiMailbox struct {
	ID          int64  `json:"id"`
	DomainID    int64  `json:"domain_id"`
	Address     string `json:"address"`
	LocalPart   string `json:"local_part"`
	DisplayName string `json:"display_name"`
	QuotaMiB    int64  `json:"quota_mib"`
	Active      bool   `json:"active"`
}

type apiAlias struct {
	ID       int64    `json:"id"`
	DomainID int64    `json:"domain_id"`
	Source   string   `json:"source"`
	Goto     []string `json:"goto"`
	Active   bool     `json:"active"`
}

func toAPIMailbox(m store.Mailbox) apiMailbox {
	return apiMailbox{ID: m.ID, DomainID: m.DomainID, Address: m.Address, LocalPart: m.LocalPart,
		DisplayName: m.DisplayName, QuotaMiB: mib(m.Quota), Active: m.Active}
}

// GET /api/v1/domains
func (s *Server) apiDomains(w http.ResponseWriter, r *http.Request) {
	ds, err := s.svcListDomains(principal(r))
	if err != nil {
		s.apiFail(w, r, err)
		return
	}
	out := []apiDomain{}
	for _, d := range ds {
		out = append(out, apiDomain{ID: d.ID, Name: d.Name, DisplayName: d.DisplayName, Active: d.Active,
			MaxMailboxes: d.MaxMailboxes, MaxTotalQuotaMiB: mib(d.MaxTotalQuota),
			MaxMailboxQuotaMiB: mib(d.MaxMailboxQuota), DefaultQuotaMiB: mib(d.DefaultQuota)})
	}
	apiJSON(w, http.StatusOK, out)
}

// GET /api/v1/domains/{id}/mailboxes
func (s *Server) apiMailboxes(w http.ResponseWriter, r *http.Request) {
	ms, err := s.svcListMailboxes(principal(r), apiPathID(r))
	if err != nil {
		s.apiFail(w, r, err)
		return
	}
	out := []apiMailbox{}
	for _, m := range ms {
		out = append(out, toAPIMailbox(m))
	}
	apiJSON(w, http.StatusOK, out)
}

// POST /api/v1/domains/{id}/mailboxes
func (s *Server) apiMailboxCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		LocalPart   string `json:"local_part"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		QuotaMiB    int64  `json:"quota_mib"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.QuotaMiB < 0 || in.QuotaMiB > math.MaxInt64>>20 {
		apiError(w, http.StatusUnprocessableEntity, "invalid_number")
		return
	}
	m, err := s.svcCreateMailbox(principal(r), apiPathID(r), in.LocalPart, in.Password, in.DisplayName, in.QuotaMiB<<20)
	if err != nil {
		s.apiFail(w, r, err)
		return
	}
	apiJSON(w, http.StatusCreated, toAPIMailbox(m))
}

// DELETE /api/v1/mailboxes/{id} — like the panel, the Maildir is moved to
// the Dovecot agent's trash; when that fails the deletion stands and the
// answer is 200 {"warning":"maildir_not_removed"} instead of 204.
func (s *Server) apiMailboxDelete(w http.ResponseWriter, r *http.Request) {
	_, maildirErr, err := s.svcDeleteMailbox(r.Context(), principal(r), apiPathID(r))
	if err != nil {
		s.apiFail(w, r, err)
		return
	}
	if maildirErr != nil {
		apiJSON(w, http.StatusOK, map[string]string{"warning": "maildir_not_removed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/domains/{id}/aliases — an empty source_local is the
// catch-all.
func (s *Server) apiAliasCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SourceLocal string   `json:"source_local"`
		Goto        []string `json:"goto"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	a, err := s.svcCreateAlias(principal(r), apiPathID(r), strings.TrimSpace(in.SourceLocal), in.Goto)
	if err != nil {
		s.apiFail(w, r, err)
		return
	}
	apiJSON(w, http.StatusCreated, apiAlias{ID: a.ID, DomainID: a.DomainID, Source: a.Source, Goto: a.Goto, Active: a.Active})
}

// DELETE /api/v1/aliases/{id}
func (s *Server) apiAliasDelete(w http.ResponseWriter, r *http.Request) {
	if _, err := s.svcDeleteAlias(principal(r), apiPathID(r)); err != nil {
		s.apiFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
