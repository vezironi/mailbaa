package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"mailbaa/internal/secret"
	"mailbaa/internal/store"
	"mailbaa/internal/tlscert"
)

// ParseTrustedProxies parses a comma or space separated list of CIDRs or
// bare addresses (a bare address is a /32 or /128). An empty list is an
// error: proxy mode without a trusted proxy would ignore every header.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q: %w", f, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", f, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, errors.New("no trusted proxy given")
	}
	return out, nil
}

// FormatPrefixes is the comma separated list of ps (for logs).
func FormatPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ",")
}

func trustedAddr(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedClient returns the client address a trusted proxy reported in
// its X-Forwarded-For headers: the right-most address that is not itself a
// trusted proxy (everything to its left was written by the client and can
// be forged). When every hop is trusted, the left-most one. ok is false when
// the headers are absent or any element is not an IP address.
func forwardedClient(xff []string, trusted []netip.Prefix) (netip.Addr, bool) {
	var hops []netip.Addr
	for _, h := range xff {
		for _, f := range strings.Split(h, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(f))
			if err != nil || a.Zone() != "" {
				return netip.Addr{}, false
			}
			hops = append(hops, a.Unmap())
		}
	}
	if len(hops) == 0 {
		return netip.Addr{}, false
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !trustedAddr(hops[i], trusted) {
			return hops[i], true
		}
	}
	return hops[0], true
}

// ProxyHeaders is the proxy-mode front of the panel (the panel listens on
// plain HTTP behind a reverse proxy such as nginx). For a request whose TCP
// peer is in trusted it replaces RemoteAddr with the client named in
// X-Forwarded-For (see forwardedClient), so every user of the client
// address (the guard's login and API buckets, logs) sees the real client.
// From any other peer the headers are ignored. A malformed header keeps the
// peer address. The panel's cookies are always Secure and its redirects
// relative, so X-Forwarded-Proto needs no handling: the outer site is
// HTTPS.
func ProxyHeaders(next http.Handler, trusted []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err == nil && trustedAddr(peer.Addr(), trusted) {
			if c, ok := forwardedClient(r.Header.Values("X-Forwarded-For"), trusted); ok {
				r2 := r.Clone(r.Context())
				r2.RemoteAddr = netip.AddrPortFrom(c, peer.Port()).String()
				r = r2
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ProxyConfig is set when the panel runs behind a reverse proxy (proxy
// mode). The certificate for Postfix/Dovecot then comes from ACME DNS-01
// with a super admin's Cloudflare token (setting ProxyCertTokenSetting) or
// from files placed in CertsDir by hand.
type ProxyConfig struct {
	Enabled  bool
	CertsDir string // fullchain.pem checked for the self-signed warning
	// OnCertTokenChanged, when set, runs after the token setting changed
	// (the ACME manager's Nudge); it must not block.
	OnCertTokenChanged func()
}

// ProxyCertTokenSetting holds the id of the Cloudflare token used for the
// DNS-01 certificate in proxy mode; empty or missing = manual files.
const ProxyCertTokenSetting = "proxy_cert_cf_token_id"

// ErrNoProxyCertToken (possibly wrapped) means no usable token is chosen.
var ErrNoProxyCertToken = errors.New("no Cloudflare token chosen for the proxy-mode certificate")

// ProxyCertToken returns the opened Cloudflare token chosen for the DNS-01
// certificate. A token is only used while its owner is an active super
// admin; otherwise, and when none is chosen, the error wraps
// ErrNoProxyCertToken. The token never appears in an error.
func ProxyCertToken(st *store.Store, key []byte) (string, error) {
	v, err := st.GetSetting(ProxyCertTokenSetting)
	if errors.Is(err, store.ErrNotFound) || (err == nil && strings.TrimSpace(v) == "") {
		return "", ErrNoProxyCertToken
	}
	if err != nil {
		return "", err
	}
	id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return "", fmt.Errorf("%w: setting %s is not a token id", ErrNoProxyCertToken, ProxyCertTokenSetting)
	}
	owner, err := st.CFTokenSuperOwner(id)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: token #%d no longer exists or its owner is not an active super admin", ErrNoProxyCertToken, id)
	}
	if err != nil {
		return "", err
	}
	sealed, err := st.CFTokenSealed(id, owner)
	if err != nil {
		return "", err
	}
	tok, err := secret.Open(key, sealed)
	if err != nil {
		return "", fmt.Errorf("token #%d cannot be decrypted (delete and add it again): %w", id, err)
	}
	return string(tok), nil
}

// proxyCertWarning is the i18n key of the certificate warning shown to
// super admins in proxy mode while the certificate is self-signed, "" when
// there is nothing to warn about.
func (s *Server) proxyCertWarning() string {
	if !s.cfg.Proxy.Enabled || !tlscert.SelfSignedInDir(s.cfg.Proxy.CertsDir) {
		return ""
	}
	if v, err := s.store.GetSetting(ProxyCertTokenSetting); err == nil && strings.TrimSpace(v) != "" {
		return "proxy.cert_warning_dns01"
	}
	return "proxy.cert_warning_manual"
}

// POST /settings/proxy-cert — choose one of the admin's own Cloudflare
// tokens for the DNS-01 certificate (empty = manual files). Proxy mode and
// super admins only.
func (s *Server) handleProxyCert(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Proxy.Enabled {
		http.NotFound(w, r)
		return
	}
	if !s.requireSuper(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	v := strings.TrimSpace(r.PostForm.Get("token_id"))
	if v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			a, _ := adminFrom(r)
			_, err = s.store.CFTokenSealed(id, a.ID)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, strconv.ErrSyntax) && !errors.Is(err, strconv.ErrRange) {
			s.serverError(w, r, err)
			return
		}
		if err != nil {
			s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsPage{Error: "proxy.cert_token_invalid"}, false)
			return
		}
		v = strconv.FormatInt(id, 10)
	}
	if err := s.store.SetSetting(ProxyCertTokenSetting, v); err != nil {
		s.serverError(w, r, err)
		return
	}
	if s.cfg.Proxy.OnCertTokenChanged != nil {
		s.cfg.Proxy.OnCertTokenChanged()
	}
	redirect(w, r, "/settings?saved=1")
}
