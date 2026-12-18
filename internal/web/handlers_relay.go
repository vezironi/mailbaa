package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"mailbaa/internal/agent"
	"mailbaa/internal/secret"
	"mailbaa/internal/store"
)

// settingRelay holds the smarthost relay (relaySettings as JSON).
const settingRelay = "relay"

// relaySettings is the stored relay configuration. The password is sealed
// with the panel secret key and never rendered.
type relaySettings struct {
	Enabled        bool   `json:"enabled"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Username       string `json:"username,omitempty"`
	PasswordSealed string `json:"password_sealed,omitempty"`
	SPFInclude     string `json:"spf_include,omitempty"`
}

// loadRelay returns the stored relay settings (zero value when never saved).
func (s *Server) loadRelay() (relaySettings, error) {
	var rs relaySettings
	v, err := s.store.GetSetting(settingRelay)
	if errors.Is(err, store.ErrNotFound) {
		return rs, nil
	}
	if err != nil {
		return rs, err
	}
	return rs, json.Unmarshal([]byte(v), &rs)
}

// relaySPFInclude returns the SPF include domain the DNS wizard and the DNS
// check use: set only while the relay is on.
func (s *Server) relaySPFInclude() (string, error) {
	rs, err := s.loadRelay()
	if err != nil || !rs.Enabled {
		return "", err
	}
	return rs.SPFInclude, nil
}

type relayPage struct {
	Enabled     bool
	Host        string
	Port        int
	Username    string
	HasPassword bool
	SPFInclude  string
	Ports       []int
	Saved       bool
	Warn        string // i18n key
	Error       string // i18n key
}

func (s *Server) renderRelay(w http.ResponseWriter, r *http.Request, status int, page relayPage) {
	page.Ports = agent.RelayPorts
	if page.Port == 0 {
		page.Port = 587
	}
	s.render(w, r, status, "relay", page)
}

// GET /settings/relay (super admins only).
func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	rs, err := s.loadRelay()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	page := relayPage{Enabled: rs.Enabled, Host: rs.Host, Port: rs.Port, Username: rs.Username,
		HasPassword: rs.PasswordSealed != "", SPFInclude: rs.SPFInclude, Saved: q.Get("saved") == "1"}
	switch q.Get("warn") {
	case "relay_apply":
		page.Warn = "relay.warn_apply"
	}
	s.renderRelay(w, r, http.StatusOK, page)
}

// POST /settings/relay: enabled, host, port, username, password (empty =
// keep the stored one), spf_include. Saves the settings, writes relay.json
// for the Postfix agent and asks it to apply the file.
func (s *Server) handleRelaySave(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	f := r.PostForm
	old, err := s.loadRelay()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rs := relaySettings{
		Enabled:    slices.Contains(f["enabled"], "1"), // hidden "0" + checkbox "1"
		Host:       strings.ToLower(strings.TrimSpace(f.Get("host"))),
		Username:   strings.TrimSpace(f.Get("username")),
		SPFInclude: strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.Get("spf_include")), ".")),
	}
	password := f.Get("password")
	page := relayPage{Enabled: rs.Enabled, Host: rs.Host, Username: rs.Username, SPFInclude: rs.SPFInclude,
		HasPassword: old.PasswordSealed != ""}
	fail := func(key string) {
		page.Error = key
		s.renderRelay(w, r, http.StatusUnprocessableEntity, page)
	}
	if p := strings.TrimSpace(f.Get("port")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			fail("relay.error.port")
			return
		}
		rs.Port, page.Port = n, n
	}
	switch {
	case (rs.Enabled || rs.Host != "") && !agent.ValidRelayHost(rs.Host):
		fail("relay.error.host")
		return
	case (rs.Enabled || rs.Port != 0) && !validPort(rs.Port):
		fail("relay.error.port")
		return
	case rs.Username != "" && !agent.ValidRelayUser(rs.Username):
		fail("relay.error.username")
		return
	case password != "" && !agent.ValidRelayPassword(password):
		fail("relay.error.password")
		return
	case password != "" && rs.Username == "":
		fail("relay.error.password_without_user")
		return
	case rs.SPFInclude != "" && !agent.ValidRelayHost(rs.SPFInclude):
		fail("relay.error.spf_include")
		return
	}
	// Password: a new one is sealed; an empty field keeps the stored one,
	// but only for the same host (a stored password is never sent to a new
	// host without being typed again); no user name means no password.
	// Disabling never opens the stored password.
	if rs.Username != "" {
		hostChanged := old.Host != "" && rs.Host != old.Host
		switch {
		case password != "":
			sealed, err := secret.Seal(s.cfg.SecretKey, []byte(password))
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			rs.PasswordSealed = sealed
		case old.PasswordSealed != "" && hostChanged:
			if rs.Enabled {
				fail("relay.error.password_host_changed")
				return
			}
			// Disabled: forget it, so enabling later asks for it again.
		case old.PasswordSealed != "" && !rs.Enabled:
			rs.PasswordSealed = old.PasswordSealed
		case old.PasswordSealed != "":
			pt, err := secret.Open(s.cfg.SecretKey, old.PasswordSealed)
			if err != nil {
				log.Printf("web: stored relay password undecryptable: %v", err)
				page.HasPassword = false
				fail("relay.error.password_required")
				return
			}
			rs.PasswordSealed, password = old.PasswordSealed, string(pt)
		case rs.Enabled:
			fail("relay.error.password_required")
			return
		}
	}
	cfg := agent.RelayConfig{Enabled: rs.Enabled, Host: rs.Host, Port: rs.Port, Username: rs.Username}
	if rs.Username != "" && rs.Enabled {
		cfg.Password = password
	}
	if err := cfg.Validate(); err != nil {
		fail("relay.error.invalid")
		return
	}
	b, err := json.Marshal(rs)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.SetSetting(settingRelay, string(b)); err != nil {
		s.serverError(w, r, err)
		return
	}
	if !s.applyRelay(r, cfg) {
		redirect(w, r, "/settings/relay?saved=1&warn=relay_apply")
		return
	}
	redirect(w, r, "/settings/relay?saved=1")
}

// SyncRelay rewrites relay.json from the stored settings and asks the
// Postfix agent to apply it, so that after a restore (panel DB and agent
// volume from different moments) Postfix converges to what the panel
// shows. Nothing stored: nothing done. Best effort: the error is returned
// for logging.
func (s *Server) SyncRelay(ctx context.Context) error {
	if s.cfg.RelayFile == "" {
		return nil
	}
	if _, err := s.store.GetSetting(settingRelay); errors.Is(err, store.ErrNotFound) {
		return nil
	}
	rs, err := s.loadRelay()
	if err != nil {
		return err
	}
	cfg := agent.RelayConfig{Enabled: rs.Enabled, Host: rs.Host, Port: rs.Port}
	if rs.Enabled && rs.Username != "" {
		pt, err := secret.Open(s.cfg.SecretKey, rs.PasswordSealed)
		if err != nil {
			return fmt.Errorf("relay password: %w", err)
		}
		cfg.Username, cfg.Password = rs.Username, string(pt)
	}
	if err := agent.WriteRelayConfig(s.cfg.RelayFile, cfg); err != nil {
		return err
	}
	if s.cfg.Agents.Postfix == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	return s.cfg.Agents.Postfix.ApplyRelay(ctx)
}

func validPort(p int) bool {
	for _, x := range agent.RelayPorts {
		if p == x {
			return true
		}
	}
	return false
}

// applyRelay writes relay.json and asks the Postfix agent to apply it; it
// reports whether both worked (failures are logged).
func (s *Server) applyRelay(r *http.Request, cfg agent.RelayConfig) bool {
	if s.cfg.RelayFile == "" {
		log.Printf("web: relay saved but no relay file is configured; Postfix not updated")
		return false
	}
	if err := agent.WriteRelayConfig(s.cfg.RelayFile, cfg); err != nil {
		log.Printf("web: writing %s: %v", s.cfg.RelayFile, err)
		return false
	}
	a := s.cfg.Agents.Postfix
	if a == nil {
		log.Printf("web: relay saved; postfix agent unavailable (applied at the next Postfix start)")
		return false
	}
	ctx, cancel := agentCtx(r)
	defer cancel()
	if err := a.ApplyRelay(ctx); err != nil {
		log.Printf("web: relay apply: %v", err)
		return false
	}
	return true
}
