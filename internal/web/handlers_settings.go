package web

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"mailbaa/internal/dnsplan"
	"mailbaa/internal/store"
)

// Everything here is super admin only (403 for domain admins).

type settingsPage struct {
	Hostname   string
	IPv4, IPv6 string
	Tokens     []store.CFToken
	Manual     []string
	Saved      bool
	Warn       string     // i18n key
	Check      *checkView // last server DNS check, nil when never checked
	Error      string
	Require2FA bool // the require_2fa setting
	// Proxy mode: the DNS-01 certificate token (0 = manual files);
	// ProxyTokenOther: the chosen token is another super admin's.
	Proxy           bool
	ProxyTokenID    int64
	ProxyTokenOther bool
	// ProxyTokenDangling: the chosen token no longer exists or its owner is
	// not an active super admin (it is not used; it can be cleared).
	ProxyTokenDangling bool
	CertsDir           string
}

// parseIPv4 accepts a dotted IPv4 address only ("" is allowed).
func parseIPv4(v string) (string, bool) {
	if v == "" {
		return "", true
	}
	ip := net.ParseIP(v)
	if ip == nil || strings.Contains(v, ":") || ip.To4() == nil {
		return "", false
	}
	return ip.String(), true
}

// parseIPv6 accepts an IPv6 address that is not an IPv4-mapped one.
func parseIPv6(v string) (string, bool) {
	if v == "" {
		return "", true
	}
	ip := net.ParseIP(v)
	if ip == nil || !strings.Contains(v, ":") || ip.To4() != nil {
		return "", false
	}
	return ip.String(), true
}

// publicIPs returns the saved addresses, falling back per family to
// DefaultPublicIP while the setting was never saved.
func (s *Server) publicIPs() (v4, v6 string, err error) {
	return PublicIPs(s.store, s.cfg.DefaultPublicIP)
}

// PublicIPs returns the public_ipv4/public_ipv6 settings, falling back per
// family to fallback (MAILBAA_PUBLIC_IP, comma or space separated) while the
// setting was never saved.
func PublicIPs(st *store.Store, fallback string) (v4, v6 string, err error) {
	var def4, def6 string
	for _, f := range strings.FieldsFunc(fallback, func(r rune) bool { return r == ',' || r == ' ' }) {
		if ip, ok := parseIPv4(f); ok && def4 == "" {
			def4 = ip
		} else if ip, ok := parseIPv6(f); ok && def6 == "" {
			def6 = ip
		}
	}
	get := func(key, def string) (string, error) {
		v, err := st.GetSetting(key)
		if errors.Is(err, store.ErrNotFound) {
			return def, nil
		}
		return v, err
	}
	if v4, err = get("public_ipv4", def4); err != nil {
		return "", "", err
	}
	if v6, err = get("public_ipv6", def6); err != nil {
		return "", "", err
	}
	return v4, v6, nil
}

// serverTarget builds the wizard target for the hostname's A/AAAA records.
func (s *Server) serverTarget() (t dnsTarget, errKey string, err error) {
	t = dnsTarget{Key: "server", BackURL: "/settings", PreviewURL: "/settings/dns/preview", ApplyURL: "/settings/dns/apply"}
	host, err := s.store.GetSetting("hostname")
	if errors.Is(err, store.ErrNotFound) || (err == nil && strings.TrimSpace(host) == "") {
		return t, "dns.hostname_missing", nil
	}
	if err != nil {
		return t, "", err
	}
	host = strings.TrimSpace(host)
	t.Label, t.Title = host, host
	v4, v6, err := s.publicIPs()
	if err != nil {
		return t, "", err
	}
	var l4, l6 []string
	if v4 != "" {
		l4 = []string{v4}
	}
	if v6 != "" {
		l6 = []string{v6}
	}
	if len(l4)+len(l6) == 0 {
		return t, "dns.error.no_public_ip", nil
	}
	t.Groups = []wantGroup{{Name: host, Primary: true, Wants: dnsplan.ServerRecords(host, l4, l6)}}
	return t, "", nil
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, page settingsPage, keepForm bool) {
	host, err := s.store.GetSetting("hostname")
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	page.Hostname = host
	if page.Require2FA, err = s.require2FA(); err != nil {
		s.serverError(w, r, err)
		return
	}
	if !keepForm {
		if page.IPv4, page.IPv6, err = s.publicIPs(); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	a, _ := adminFrom(r)
	if page.Tokens, err = s.store.ListCFTokens(a.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if s.cfg.Proxy.Enabled {
		page.Proxy, page.CertsDir = true, s.cfg.Proxy.CertsDir
		v, err := s.store.GetSetting(ProxyCertTokenSetting)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		if id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			page.ProxyTokenID, page.ProxyTokenOther = id, true
			for _, t := range page.Tokens {
				if t.ID == id {
					page.ProxyTokenOther = false
				}
			}
			// Deleted token, or its owner no longer an active super
			// admin: an invalid choice, not another admin's token.
			if _, err := s.store.CFTokenSuperOwner(id); errors.Is(err, store.ErrNotFound) {
				page.ProxyTokenOther, page.ProxyTokenDangling = false, true
			} else if err != nil {
				s.serverError(w, r, err)
				return
			}
		}
	}
	t, errKey, err := s.serverTarget()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if errKey == "" {
		page.Manual = dnsplan.ManualLines(t.Groups[0].Wants)
	}
	rep, ok, err := s.store.LastServerDNSCheck()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if ok {
		page.Check = newCheckView(r, rep)
	}
	s.render(w, r, status, "settings", page)
}

// GET /settings
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	s.renderSettings(w, r, http.StatusOK, settingsPage{Saved: r.URL.Query().Get("saved") == "1", Warn: warnKey(r)}, false)
}

// POST /settings — public IPv4/IPv6 (empty clears).
func (s *Server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	in4 := strings.TrimSpace(r.PostForm.Get("public_ipv4"))
	in6 := strings.TrimSpace(r.PostForm.Get("public_ipv6"))
	v4, ok4 := parseIPv4(in4)
	v6, ok6 := parseIPv6(in6)
	if !ok4 || !ok6 {
		key := "error.invalid_ipv4"
		if ok4 {
			key = "error.invalid_ipv6"
		}
		s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsPage{IPv4: in4, IPv6: in6, Error: key}, true)
		return
	}
	if err := s.store.SetSetting("public_ipv4", v4); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.SetSetting("public_ipv6", v6); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/settings?saved=1")
}

// serverFlow checks the role and builds the server target.
func (s *Server) serverFlow(w http.ResponseWriter, r *http.Request) (dnsTarget, bool) {
	if !s.requireSuper(w, r) {
		return dnsTarget{}, false
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return dnsTarget{}, false
	}
	t, errKey, err := s.serverTarget()
	if err != nil {
		s.serverError(w, r, err)
		return dnsTarget{}, false
	}
	if errKey != "" {
		s.render(w, r, http.StatusUnprocessableEntity, "dns_preview", dnsPreviewPage{Target: t, Error: errKey})
		return dnsTarget{}, false
	}
	return t, true
}

// POST /settings/dns/preview
func (s *Server) handleServerDNSPreview(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.serverFlow(w, r); ok {
		s.dnsPreview(w, r, t)
	}
}

// POST /settings/dns/apply
func (s *Server) handleServerDNSApply(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.serverFlow(w, r); ok {
		s.dnsApply(w, r, t)
	}
}
