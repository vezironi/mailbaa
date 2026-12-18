package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// X-Forwarded-For is believed only when the TCP peer is a trusted proxy;
// the client is then the right-most element that is not itself trusted,
// whatever stands to its left. A malformed element in that position never
// falls back to the proxy's (exempt) address: it becomes InvalidXFFAddr,
// a fixed non-exempt key the guard can block.
func TestProxyModeTrustsXFFOnlyFromTrusted(t *testing.T) {
	trusted, err := ParseTrustedProxies("172.31.250.1/32, 10.9.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	var got string
	var logs []string
	h := ProxyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = clientIP(r) }),
		ProxyOptions{Trusted: trusted, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }})
	inv := InvalidXFFAddr.String()
	for _, c := range []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"untrusted peer ignores XFF", "198.51.100.9:4000", []string{"203.0.113.7"}, "198.51.100.9"},
		{"untrusted peer in a trusted-looking range", "172.31.250.2:4000", []string{"203.0.113.7"}, "172.31.250.2"},
		{"untrusted peer with garbage XFF", "198.51.100.9:4000", []string{"x"}, "198.51.100.9"},
		{"trusted peer, single address", "172.31.250.1:4000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"trusted peer takes the right-most untrusted", "172.31.250.1:4000", []string{"1.2.3.4, 203.0.113.7, 10.9.1.1"}, "203.0.113.7"},
		{"spoofed left part is not believed", "172.31.250.1:4000", []string{"9.9.9.9", "203.0.113.7"}, "203.0.113.7"},
		{"garbage left of the client is ignored", "172.31.250.1:4000", []string{"x, , not-an-ip, 203.0.113.7"}, "203.0.113.7"},
		{"IPv4 with port", "172.31.250.1:4000", []string{"203.0.113.7:5555"}, "203.0.113.7"},
		{"bracketed IPv6 with port", "172.31.250.1:4000", []string{"[2001:db8::7]:5555"}, "2001:db8::7"},
		{"bracketed IPv6", "172.31.250.1:4000", []string{"[2001:db8::7]"}, "2001:db8::7"},
		{"IPv6 client", "172.31.250.1:4000", []string{"2001:db8::7"}, "2001:db8::7"},
		{"garbage right of the client is invalid", "172.31.250.1:4000", []string{"203.0.113.7, not-an-ip"}, inv},
		{"garbage only is invalid", "172.31.250.1:4000", []string{"x"}, inv},
		{"empty header is invalid", "172.31.250.1:4000", []string{""}, inv},
		{"empty element right of the client is invalid", "172.31.250.1:4000", []string{"203.0.113.7,"}, inv},
		{"empty element between proxies is invalid", "172.31.250.1:4000", []string{"203.0.113.7, , 10.9.0.5"}, inv},
		{"zone is invalid", "172.31.250.1:4000", []string{"fe80::1%eth0"}, inv},
		{"every hop trusted: left-most", "172.31.250.1:4000", []string{"10.9.0.5, 10.9.0.6"}, "10.9.0.5"},
		{"trusted peer without XFF keeps the peer", "172.31.250.1:4000", nil, "172.31.250.1"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.remote
		for _, v := range c.xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		got = ""
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got != c.want {
			t.Errorf("%s: client %q, want %q", c.name, got, c.want)
		}
	}
	// Each problem is logged once, however often it happens.
	if len(logs) != 2 || !strings.Contains(logs[0]+logs[1], "invalid-xff") || !strings.Contains(logs[0]+logs[1], "no X-Forwarded-For") {
		t.Errorf("logs = %q", logs)
	}
	if InvalidXFFAddr.String() == "" || trustedAddr(InvalidXFFAddr, trusted) {
		t.Fatal("InvalidXFFAddr must be a fixed untrusted address")
	}
	for _, bad := range []string{"", "nonsense", "300.1.1.1/32", "10.0.0.0/33"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("ParseTrustedProxies(%q) accepted", bad)
		}
	}
	if p, err := ParseTrustedProxies("172.31.250.1"); err != nil || len(p) != 1 || p[0].Bits() != 32 {
		t.Errorf("bare address: %v %v", p, err)
	}
}

// Behind the proxy the guard counts failed panel logins per real client:
// a client that reaches the threshold is refused, another client behind
// the same proxy is not, and the proxy itself is never counted.
func TestProxyModeGuardSeesForwardedClient(t *testing.T) {
	e := newEnv(t)
	trusted, err := ParseTrustedProxies("172.31.250.1/32")
	if err != nil {
		t.Fatal(err)
	}
	h := ProxyHeaders(e.h, ProxyOptions{Trusted: trusted, Logf: func(string, ...any) {}})
	login := func(client string) int {
		c, tok := e.loginForm()
		f := url.Values{"username": {"admin"}, "password": {"wrong-password"}, "csrf": {tok}}
		req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(c)
		req.RemoteAddr = "172.31.250.1:5555"
		req.Header.Set("X-Forwarded-For", client)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 10; i++ {
		login("203.0.113.7")
	}
	if code := login("203.0.113.7"); code != http.StatusTooManyRequests {
		t.Fatalf("11th failure of 203.0.113.7: %d, want 429", code)
	}
	if code := login("198.51.100.4"); code == http.StatusTooManyRequests {
		t.Fatal("another client behind the proxy was refused")
	}
	g := e.h.(*Server).guard
	now := e.clock.Now()
	if !g.Check("login", "203.0.113.7", now).Blocked {
		t.Fatal("203.0.113.7 not blocked")
	}
	if g.Check("login", "172.31.250.1", now).Blocked || g.Check("login", "198.51.100.4", now).Blocked {
		t.Fatal("the proxy or the other client was blocked")
	}
}

// A malformed X-Forwarded-For cannot buy unlimited attempts: such requests
// share InvalidXFFAddr, which is blocked after the threshold, while the
// proxy itself stays unblocked and other clients are unaffected.
func TestProxyModeMalformedXFFIsBlocked(t *testing.T) {
	e := newEnv(t)
	trusted, err := ParseTrustedProxies("172.31.250.1/32")
	if err != nil {
		t.Fatal(err)
	}
	h := ProxyHeaders(e.h, ProxyOptions{Trusted: trusted, Logf: func(string, ...any) {}})
	login := func(xff string) int {
		c, tok := e.loginForm()
		f := url.Values{"username": {"admin"}, "password": {"wrong-password"}, "csrf": {tok}}
		req := httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(c)
		req.RemoteAddr = "172.31.250.1:5555"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 10; i++ {
		login(fmt.Sprintf("garbage-%d, 203.0.113.%d:1, x", i, i))
	}
	if code := login("x"); code != http.StatusTooManyRequests {
		t.Fatalf("malformed XFF after 10 failures: %d, want 429", code)
	}
	if code := login("198.51.100.4"); code == http.StatusTooManyRequests {
		t.Fatal("a well-formed client was refused")
	}
	g := e.h.(*Server).guard
	if g.Check("login", "172.31.250.1", e.clock.Now()).Blocked {
		t.Fatal("the proxy was blocked")
	}
}

// A request the trusted proxy received over plain HTTP (X-Forwarded-Proto:
// http) goes to the Plain handler (autoconfig only, HTTPS redirect
// otherwise); https, a missing header, or an untrusted peer reach the
// panel.
func TestProxyModeForwardedProtoHTTP(t *testing.T) {
	trusted, err := ParseTrustedProxies("172.31.250.1/32")
	if err != nil {
		t.Fatal(err)
	}
	var hit string
	h := ProxyHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = "panel" }), ProxyOptions{
		Trusted: trusted, Logf: func(string, ...any) {},
		Plain: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = "plain" }),
	})
	for _, c := range []struct {
		remote, proto, want string
	}{
		{"172.31.250.1:1", "http", "plain"},
		{"172.31.250.1:1", "HTTP", "plain"},
		{"172.31.250.1:1", "https, http", "plain"},
		{"172.31.250.1:1", "https", "panel"},
		{"172.31.250.1:1", "", "panel"},
		{"198.51.100.9:1", "http", "panel"},
	} {
		req := httptest.NewRequest("GET", "/login", nil)
		req.RemoteAddr = c.remote
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		if c.proto != "" {
			req.Header.Set("X-Forwarded-Proto", c.proto)
		}
		hit = ""
		h.ServeHTTP(httptest.NewRecorder(), req)
		if hit != c.want {
			t.Errorf("%s proto %q: %s, want %s", c.remote, c.proto, hit, c.want)
		}
	}
}
