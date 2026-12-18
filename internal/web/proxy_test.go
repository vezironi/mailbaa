package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// X-Forwarded-For is believed only when the TCP peer is a trusted proxy;
// the client is then the right-most address that is not itself trusted.
// A malformed header is ignored (the peer address is kept).
func TestProxyModeTrustsXFFOnlyFromTrusted(t *testing.T) {
	trusted, err := ParseTrustedProxies("172.31.250.1/32, 10.9.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	var got string
	h := ProxyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = clientIP(r) }), trusted)
	for _, c := range []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"untrusted peer ignores XFF", "198.51.100.9:4000", []string{"203.0.113.7"}, "198.51.100.9"},
		{"untrusted peer in a trusted-looking range", "172.31.250.2:4000", []string{"203.0.113.7"}, "172.31.250.2"},
		{"trusted peer, single address", "172.31.250.1:4000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"trusted peer takes the right-most untrusted", "172.31.250.1:4000", []string{"1.2.3.4, 203.0.113.7, 10.9.1.1"}, "203.0.113.7"},
		{"spoofed left part is not believed", "172.31.250.1:4000", []string{"9.9.9.9", "203.0.113.7"}, "203.0.113.7"},
		{"trusted peer without XFF", "172.31.250.1:4000", nil, "172.31.250.1"},
		{"malformed XFF falls back to the peer", "172.31.250.1:4000", []string{"203.0.113.7, not-an-ip"}, "172.31.250.1"},
		{"empty element is malformed", "172.31.250.1:4000", []string{"203.0.113.7,,"}, "172.31.250.1"},
		{"IPv6 client", "172.31.250.1:4000", []string{"2001:db8::7"}, "2001:db8::7"},
		{"every hop trusted: left-most", "172.31.250.1:4000", []string{"10.9.0.5, 10.9.0.6"}, "10.9.0.5"},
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
	h := ProxyHeaders(e.h, trusted)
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
