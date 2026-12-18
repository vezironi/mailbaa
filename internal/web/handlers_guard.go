package web

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"net/netip"
	"time"

	"mailbaa/internal/guard"
	"mailbaa/internal/store"
)

// settingAllowlist holds the guard allowlist: CIDRs, one per line.
const settingAllowlist = "guard_allowlist"

// maxPolicyBody bounds a Dovecot auth policy request body.
const maxPolicyBody = 64 << 10

// PolicyHandler serves Dovecot's auth policy client (Dovecot 2.4
// auth_policy_server_url = http://panel:8081/auth-policy) on the internal
// listener. Every IMAP, ManageSieve and Postfix SASL login passes through
// Dovecot's auth service, so this covers them all; failures count in the
// guard's "mail" bucket, keyed on the "remote" attribute (the client IP).
//
// Protocol: POST /auth-policy?command=allow|report with a JSON object of
// the request attributes. allow is asked before authentication (and again
// after a successful passdb lookup); the answer is {"status":N,"msg":"..."}
// with N = -1 reject, 0 accept, N > 0 delay for N SECONDS. report is sent
// after authentication with "success" (bool); its status is ignored.
//
// Only requests from the Dovecot container's fixed address with the
// shared token (auth_policy_server_api_header = "Authorization: Bearer
// <token>") are answered: 403 for any other source, 401 without the token.
// Dovecot runs with auth_policy_reject_on_fail = no, so logins go on when
// the panel is down.
func PolicyHandler(g *guard.Guard, dovecot netip.Addr, token string, now func() time.Time) http.Handler {
	if now == nil {
		now = time.Now
	}
	want := []byte("Bearer " + token)
	mux := http.NewServeMux()
	mux.HandleFunc("/auth-policy", func(w http.ResponseWriter, r *http.Request) {
		src, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || src.Addr().Unmap() != dovecot {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		cmd := r.URL.Query().Get("command")
		if cmd != "allow" && cmd != "report" {
			http.Error(w, "bad command", http.StatusBadRequest)
			return
		}
		var req struct {
			Remote  string `json:"remote"`
			Success *bool  `json:"success"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPolicyBody)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		type reply struct {
			Status int    `json:"status"`
			Msg    string `json:"msg"`
		}
		out := reply{}
		switch cmd {
		case "allow":
			d := g.Check(guard.Mail, req.Remote, now())
			switch {
			case d.Blocked:
				out = reply{Status: -1, Msg: "Too many failed logins, try again later"}
			case d.Delay > 0:
				out.Status = int(math.Ceil(d.Delay.Seconds()))
			}
		case "report":
			if req.Success != nil && !*req.Success {
				g.Fail(guard.Mail, req.Remote, now())
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	return mux
}

// loadAllowlist applies the stored allowlist to the guard.
func (s *Server) loadAllowlist() {
	v, err := s.store.GetSetting(settingAllowlist)
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		log.Printf("web: guard allowlist: %v", err)
		return
	}
	ps, err := guard.ParseAllowlist(v)
	if err != nil {
		log.Printf("web: stored guard allowlist ignored: %v", err)
		return
	}
	s.guard.SetAllowlist(ps)
}

type securityBlock struct {
	Bucket, IP string
	Until      time.Time
	Left       int // minutes, rounded up
	Failures   int
	Level      int
}

type securityPage struct {
	Blocks    []securityBlock
	Allowlist string
	Error     string // i18n key
	ErrorArg  string
}

func (s *Server) renderSecurity(w http.ResponseWriter, r *http.Request, status int, page securityPage) {
	now := s.now()
	for _, b := range s.guard.Blocked(now) {
		page.Blocks = append(page.Blocks, securityBlock{Bucket: b.Bucket, IP: b.IP, Until: b.Until.UTC(),
			Left: int(math.Ceil(b.Until.Sub(now).Minutes())), Failures: b.Failures, Level: b.Level})
	}
	s.render(w, r, status, "security", page)
}

// GET /security
func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	v, err := s.store.GetSetting(settingAllowlist)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	s.renderSecurity(w, r, http.StatusOK, securityPage{Allowlist: v})
}

// POST /security/unblock (bucket, ip)
func (s *Server) handleSecurityUnblock(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	bucket, ip := r.PostFormValue("bucket"), r.PostFormValue("ip")
	if _, ok := guard.Policies[bucket]; !ok || ip == "" || len(ip) > 64 {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	if s.guard.Unblock(bucket, ip) {
		a, _ := adminFrom(r)
		log.Printf("web: guard unblock bucket=%s ip=%s admin=%s", bucket, ip, a.Username)
	}
	redirect(w, r, "/security")
}

// POST /security/allowlist (allowlist: CIDRs or addresses)
func (s *Server) handleSecurityAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	raw := r.PostFormValue("allowlist")
	if len(raw) > 8<<10 {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	ps, err := guard.ParseAllowlist(raw)
	if err != nil {
		s.renderSecurity(w, r, http.StatusBadRequest, securityPage{Allowlist: raw, Error: "security.error.allowlist", ErrorArg: err.Error()})
		return
	}
	if err := s.store.SetSetting(settingAllowlist, guard.FormatAllowlist(ps)); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.guard.SetAllowlist(ps)
	redirect(w, r, "/security")
}
