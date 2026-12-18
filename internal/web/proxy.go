package web

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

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

// InvalidXFFAddr is the client address given to a request whose
// X-Forwarded-For, sent by a trusted proxy, does not name a usable client
// (the first untrusted hop from the right is not an IP address, or the
// header is empty). It is in the discard-only prefix 100::/64 (RFC 6666),
// so it is never a real client and never exempt: the guard counts and
// blocks such requests together ("invalid-xff") instead of letting them
// fall back to the proxy's own (exempt) address.
var InvalidXFFAddr = netip.MustParseAddr("100::")

// parseHop parses one X-Forwarded-For element: an IP address, optionally
// with a port ("1.2.3.4:80", "[2001:db8::1]:80") or in brackets.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), ap.Addr().Zone() == ""
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// forwardedClient returns the client a trusted proxy reported in its
// X-Forwarded-For headers. The elements are read from the right: trusted
// proxies are skipped and the first other element is the client, whatever
// stands to its left (written by the client, so forgeable). If that element
// is not an IP address (an empty one included), the client is
// InvalidXFFAddr (valid false). When every hop is a trusted proxy, the
// left-most one. present is false when there is no X-Forwarded-For header.
func forwardedClient(xff []string, trusted []netip.Prefix) (client netip.Addr, valid, present bool) {
	if len(xff) == 0 {
		return netip.Addr{}, false, false
	}
	var elems []string
	for _, h := range xff {
		elems = append(elems, strings.Split(h, ",")...)
	}
	var left netip.Addr
	for i := len(elems) - 1; i >= 0; i-- {
		a, ok := parseHop(elems[i]) // an empty element fails too
		if !ok {
			return InvalidXFFAddr, false, true
		}
		if !trustedAddr(a, trusted) {
			return a, true, true
		}
		left = a
	}
	if !left.IsValid() {
		return InvalidXFFAddr, false, true
	}
	return left, true, true
}

// ProxyOptions configures ProxyHeaders.
type ProxyOptions struct {
	// Trusted are the reverse proxies whose X-Forwarded-* headers count.
	Trusted []netip.Prefix
	// Plain serves the requests a trusted proxy marks with
	// "X-Forwarded-Proto: http" (the outer site's port 80): only the
	// Thunderbird autoconfig paths, everything else redirected to HTTPS.
	// nil serves them like any other request.
	Plain http.Handler
	// Logf reports header problems (once each); defaults to log.Printf.
	Logf func(format string, args ...any)
}

// ProxyHeaders is the proxy-mode front of the panel (the panel listens on
// plain HTTP behind a reverse proxy such as nginx). For a request whose TCP
// peer is trusted it replaces RemoteAddr with the client named in
// X-Forwarded-For (see forwardedClient), so every user of the client
// address (the guard's login and API buckets, logs) sees the real client;
// a malformed header never falls back to the proxy's own address. A
// request a trusted proxy received over plain HTTP (X-Forwarded-Proto:
// http) goes to o.Plain. From any other peer the headers are ignored. The
// panel's cookies are always Secure: the outer site is HTTPS.
func ProxyHeaders(next http.Handler, o ProxyOptions) http.Handler {
	logf := o.Logf
	if logf == nil {
		logf = log.Printf
	}
	var noXFF, badXFF sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !trustedAddr(peer.Addr(), o.Trusted) {
			next.ServeHTTP(w, r)
			return
		}
		c, valid, present := forwardedClient(r.Header.Values("X-Forwarded-For"), o.Trusted)
		switch {
		case !present:
			noXFF.Do(func() {
				logf("proxy: a request from the trusted proxy %s has no X-Forwarded-For; such requests count as the proxy itself (set proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for)", peer.Addr())
			})
		default:
			if !valid {
				badXFF.Do(func() {
					logf("proxy: malformed X-Forwarded-For via %s; such requests share the client address %s (invalid-xff)", peer.Addr(), InvalidXFFAddr)
				})
			}
			r = r.Clone(r.Context())
			r.RemoteAddr = netip.AddrPortFrom(c, peer.Port()).String()
		}
		if o.Plain != nil && forwardedProto(r.Header.Values("X-Forwarded-Proto")) == "http" {
			o.Plain.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// forwardedProto is the scheme the nearest proxy reported (the last
// element), lowercased; "" when absent.
func forwardedProto(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	return strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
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
	if v == "" && r.PostForm.Get("clear") != "1" {
		// Another super admin's token is not in this admin's list, so the
		// form shows "none": keep it unless "clear" is ticked.
		cur, err := s.store.GetSetting(ProxyCertTokenSetting)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		if id, err := strconv.ParseInt(strings.TrimSpace(cur), 10, 64); err == nil {
			a, _ := adminFrom(r)
			_, err := s.store.CFTokenSealed(id, a.ID)
			if errors.Is(err, store.ErrNotFound) {
				// Another admin's (or a dangling) choice: kept; the
				// settings page offers the clear box for it.
				redirect(w, r, "/settings?saved=1")
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
		}
	}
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
