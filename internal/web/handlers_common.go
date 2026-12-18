package web

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"mailbaa/internal/authz"
	"mailbaa/internal/passwd"
	"mailbaa/internal/store"
)

// Authorization rule for every resource handler: resolve the resource's
// domain id first, check CanManageDomain, and answer 404 for anything out of
// scope exactly as for a resource that does not exist (no existence leak).
// Only role-level actions (create/delete domain) answer 403, and only for
// domains already inside the admin's scope.

// errInvalidNumber marks a form field that is not a non-negative integer.
var errInvalidNumber = errors.New("invalid number")

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.httpError(w, r, http.StatusNotFound, "error.not_found")
}

// pathID parses the {id} path value.
func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// principal returns the request's principal; withSession guarantees one,
// and a missing one yields the zero principal, which can manage nothing.
func principal(r *http.Request) authz.Principal {
	p, _ := principalFrom(r)
	return p
}

// scopedDomain resolves {id} as a domain the principal may manage. The scope
// check runs before the lookup. On false the response has been written.
func (s *Server) scopedDomain(w http.ResponseWriter, r *http.Request) (store.Domain, bool) {
	id, ok := pathID(r)
	if !ok || !principal(r).CanManageDomain(id) {
		s.notFound(w, r)
		return store.Domain{}, false
	}
	d, err := s.store.GetDomain(id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return store.Domain{}, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return store.Domain{}, false
	}
	return d, true
}

// scopedMailbox resolves {id} as a mailbox in a domain the principal may
// manage. Only the read needed to find its domain happens before the check.
func (s *Server) scopedMailbox(w http.ResponseWriter, r *http.Request) (store.Mailbox, bool) {
	id, ok := pathID(r)
	if !ok {
		s.notFound(w, r)
		return store.Mailbox{}, false
	}
	m, err := s.store.GetMailbox(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !principal(r).CanManageDomain(m.DomainID)) {
		s.notFound(w, r)
		return store.Mailbox{}, false
	}
	if err != nil {
		s.serverError(w, r, err)
		return store.Mailbox{}, false
	}
	return m, true
}

// userErrorKey maps validation errors to an i18n key; ok is false for
// errors that are not the user's fault.
func userErrorKey(err error) (key string, ok bool) {
	switch {
	case errors.Is(err, store.ErrLimitExceeded):
		return "error.limit_exceeded", true
	case errors.Is(err, store.ErrExists):
		return "error.exists", true
	case errors.Is(err, store.ErrInvalidDomain):
		return "error.invalid_domain", true
	case errors.Is(err, store.ErrInvalidAddress):
		return "error.invalid_address", true
	case errors.Is(err, store.ErrDomainNotEmpty):
		return "error.domain_not_empty", true
	case errors.Is(err, passwd.ErrTooShort):
		return "error.password_too_short", true
	case errors.Is(err, passwd.ErrTooLong):
		return "error.password_too_long", true
	case errors.Is(err, errInvalidNumber):
		return "error.invalid_number", true
	}
	return "", false
}

// parseCount parses a non-negative integer form value; empty is 0.
func parseCount(v string) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errInvalidNumber
	}
	return n, nil
}

// parseMiB parses a size in MiB and returns bytes; empty is 0.
func parseMiB(v string) (int64, error) {
	n, err := parseCount(v)
	if err != nil {
		return 0, err
	}
	if n > math.MaxInt64>>20 {
		return 0, errInvalidNumber
	}
	return n << 20, nil
}

// mib renders a byte count as whole MiB for form fields and lists.
func mib(b int64) int64 { return b >> 20 }

// splitTargets splits a list of addresses separated by commas, semicolons
// or whitespace.
func splitTargets(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	})
}

// uaddr shows an address (or "@domain") with its domain in Unicode.
func uaddr(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return addr
	}
	if u, err := idna.Lookup.ToUnicode(addr[i+1:]); err == nil {
		return addr[:i+1] + u
	}
	return addr
}

func domainURL(id int64) string  { return fmt.Sprintf("/domains/%d", id) }
func mailboxURL(id int64) string { return fmt.Sprintf("/mailboxes/%d", id) }

// redirect sends a 303 (post/redirect/get).
func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// warnKey maps the whitelisted ?warn= values to i18n keys.
func warnKey(r *http.Request) string {
	switch r.URL.Query().Get("warn") {
	case "dkim":
		return "warn.dkim_failed"
	case "check_running":
		return "check.running"
	case "dkim_busy":
		return "dkim.busy"
	case "dkim_cleaned":
		return "dkim.cleanup.done"
	case "dkim_cleanup_none":
		return "dkim.cleanup.none"
	case "dkim_cleanup_failed":
		return "dkim.cleanup.failed"
	case "maildir":
		return "warn.maildir_failed"
	case "domaindir":
		return "warn.domaindir_failed"
	case "agent_unavailable":
		return "ops.unavailable"
	case "agent_error":
		return "ops.agent_error"
	case "dkim_cleanup_unverified":
		return "dkim.cleanup.unverified"
	}
	return ""
}
