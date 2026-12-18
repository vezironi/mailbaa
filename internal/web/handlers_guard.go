package web

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"mailbaa/internal/guard"
	"mailbaa/internal/store"
)

// settingAllowlist holds the guard allowlist: CIDRs, one per line.
const settingAllowlist = "guard_allowlist"

// maxPolicyBody bounds a Dovecot auth policy request body.
const maxPolicyBody = 64 << 10

// PolicyHandler serves the panel's internal listener (:8081, never
// published):
//
// POST /auth-policy is Dovecot's auth policy client (Dovecot 2.4
// auth_policy_server_url). Every IMAP, ManageSieve and Postfix SASL login
// passes through Dovecot's auth service, so this covers them all. The
// request is a JSON object of the request attributes with
// ?command=allow|report. allow is asked before authentication (and again
// after a successful passdb lookup); the answer is {"status":N,"msg":"..."}
// with N = -1 reject, 0 accept, N > 0 delay for N SECONDS. report is sent
// after authentication with "success"; its status is ignored. Failures
// count (guard.FailMail) only for fail_type "credentials" (wrong password)
// and "account" (unknown user), or an empty fail_type (attribute missing);
// "internal", "expired", "disabled" and "policy" are not brute force.
// Values checked against Dovecot 2.4.1 (wrong password, unknown user,
// broken SQL passdb). Only Dovecot's fixed address with the shared token
// (auth_policy_server_api_header = "Authorization: Bearer <token>") is
// answered: 403 for any other source, 401 without the token; both are
// logged at most once a minute. Dovecot runs with
// auth_policy_reject_on_fail = no, so logins go on when the panel is down.
//
// GET /internal/guard/list and POST /internal/guard/unblock (target=<ip,
// login or "all">) serve the `mailbaa guard` CLI: loopback only, same
// token.
func PolicyHandler(g *guard.Guard, dovecot netip.Addr, token string, now func() time.Time) http.Handler {
	if now == nil {
		now = time.Now
	}
	want := []byte("Bearer " + token)
	var logMu sync.Mutex
	var lastLog time.Time
	suppressed := 0
	deny := func(w http.ResponseWriter, r *http.Request, code int) {
		logMu.Lock()
		if t := now(); t.Sub(lastLog) >= time.Minute {
			log.Printf("web: internal listener: %d for %s %s from %s (%d more suppressed)", code, r.Method, r.URL.Path, r.RemoteAddr, suppressed)
			lastLog, suppressed = t, 0
		} else {
			suppressed++
		}
		logMu.Unlock()
		http.Error(w, http.StatusText(code), code)
	}
	authorized := func(w http.ResponseWriter, r *http.Request, ok func(netip.Addr) bool) bool {
		src, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !ok(src.Addr().Unmap()) {
			deny(w, r, http.StatusForbidden)
			return false
		}
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			deny(w, r, http.StatusUnauthorized)
			return false
		}
		return true
	}
	fromDovecot := func(a netip.Addr) bool { return a == dovecot }
	fromLoopback := func(a netip.Addr) bool { return a.IsLoopback() }
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/auth-policy", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r, fromDovecot) {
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
			Remote   string `json:"remote"`
			Login    string `json:"login"`
			PwHash   string `json:"pwhash"`
			FailType string `json:"fail_type"`
			Success  *bool  `json:"success"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPolicyBody)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		t := now()
		g.NotePolicyRequest(t)
		type reply struct {
			Status int    `json:"status"`
			Msg    string `json:"msg"`
		}
		out := reply{}
		switch cmd {
		case "allow":
			d := g.CheckMail(req.Remote, req.Login, t)
			switch {
			case d.Blocked:
				out = reply{Status: -1, Msg: "Too many failed logins, try again later"}
			case d.Delay > 0:
				out.Status = int(math.Ceil(d.Delay.Seconds()))
			}
		case "report":
			if req.Success != nil && !*req.Success && countedFailType(req.FailType) {
				g.FailMail(req.Remote, req.Login, req.PwHash, t)
			}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /internal/guard/list", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r, fromLoopback) {
			return
		}
		type row struct {
			Bucket   string    `json:"bucket"`
			IP       string    `json:"ip"`
			Until    time.Time `json:"until"`
			Failures int       `json:"failures"`
			Level    int       `json:"level"`
		}
		rows := []row{}
		for _, b := range g.Blocked(now()) {
			rows = append(rows, row{b.Bucket, b.IP, b.Until.UTC(), b.Failures, b.Level})
		}
		writeJSON(w, rows)
	})
	mux.HandleFunc("POST /internal/guard/unblock", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(w, r, fromLoopback) {
			return
		}
		target := strings.TrimSpace(r.PostFormValue("target"))
		if target == "" || len(target) > 320 {
			http.Error(w, "target required", http.StatusBadRequest)
			return
		}
		var n int
		if target == "all" {
			n = g.UnblockAll()
		} else {
			n = g.UnblockClient(target)
		}
		log.Printf("web: guard unblock target=%s via CLI: %d records", target, n)
		writeJSON(w, map[string]int{"removed": n})
	})
	return mux
}

// countedFailType reports whether a Dovecot fail_type is brute force.
func countedFailType(ft string) bool {
	switch ft {
	case "credentials", "account", "":
		return true
	}
	return false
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
	// LastPolicy is the last Dovecot auth policy request (zero: none since
	// the panel started); GatewaySeen the last mail failure through the
	// Docker gateway.
	LastPolicy, GatewaySeen time.Time
	Error                   string // i18n key
	ErrorArg                string
}

func (s *Server) renderSecurity(w http.ResponseWriter, r *http.Request, status int, page securityPage) {
	now := s.now()
	page.LastPolicy = s.guard.LastPolicyRequest().UTC()
	page.GatewaySeen = s.guard.GatewayFailureSeen().UTC()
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
	if _, ok := guard.Policies[bucket]; !ok || ip == "" || len(ip) > 320 {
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
