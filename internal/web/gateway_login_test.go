package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mailbaa/internal/guard"
	"mailbaa/internal/store"
)

const gwPeer = "172.31.250.1:6000"

func newGatewayGuard(t *testing.T) *guard.Guard {
	t.Helper()
	ex, err := guard.ServiceExempt("172.31.250")
	if err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(guard.Options{Exempt: ex, Gateway: netip.MustParseAddr("172.31.250.1")})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// postMeLoginFrom is postMeLogin from a given peer address.
func (e *env) postMeLoginFrom(addr, pass, from string) *http.Response {
	res := e.do(httptest.NewRequest("GET", "/me/login", nil))
	c := cookie(res, meLoginCSRFCookie)
	if c == nil {
		e.t.Fatal("no /me login csrf cookie")
	}
	tok := formCSRF(e.t, body(e.t, res))
	f := url.Values{"address": {addr}, "password": {pass}, "csrf": {tok}}
	req := httptest.NewRequest("POST", "/me/login", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c)
	req.RemoteAddr = from
	return e.do(req)
}

// Admin logins through the gateway: the gateway address is only delayed,
// but the targeted username is blocked after the threshold, even with the
// attempts sent in parallel. The same account from a real address and
// other accounts through the gateway still work.
func TestGatewayAdminLoginBlockedPerAccount(t *testing.T) {
	g := newGatewayGuard(t)
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	if _, err := e.st.CreateAdmin("other", "password456", "super", nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res := e.postLogin("admin", "wrong"+strconv.Itoa(i), gwPeer)
			mu.Lock()
			codes[res.StatusCode]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if codes[http.StatusOK] != 10 || codes[http.StatusTooManyRequests] != 15 {
		t.Fatalf("parallel gateway attempts: %v, want 10 checked and 15 refused", codes)
	}
	if res := e.postLogin("admin", "password123", gwPeer); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("blocked account through the gateway, right password: %d", res.StatusCode)
	}
	if res := e.postLogin("other", "password456", gwPeer); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("other account through the gateway: %d", res.StatusCode)
	}
	if res := e.postLogin("admin", "password123", "198.51.100.7:5555"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("same account from a real IPv4 address: %d", res.StatusCode)
	}
	bl := g.Blocked(e.clock.Now())
	if len(bl) != 1 || bl[0].Bucket != guard.PanelUser || bl[0].IP != "admin" {
		t.Fatalf("blocks: %+v", bl)
	}
}

// /me logins through the gateway count in the mail Gateway bucket: they
// block the mailbox through the gateway (for IMAP too), and a mail-side
// block closes /me.
func TestGatewayMeLoginSharesMailBlock(t *testing.T) {
	g := newGatewayGuard(t)
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	d, err := e.st.CreateDomain(store.Domain{Name: "ornek.test", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ali", "veli"} {
		if _, err := e.st.CreateMailbox(d.ID, n, n+"-pass-123", n, 0); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res := e.postMeLoginFrom("ali@ornek.test", "wrong"+strconv.Itoa(i), gwPeer)
			mu.Lock()
			codes[res.StatusCode]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if codes[http.StatusOK] != 10 || codes[http.StatusTooManyRequests] != 10 {
		t.Fatalf("parallel /me attempts: %v", codes)
	}
	if !g.CheckMail("172.31.250.1", "ali@ornek.test", e.clock.Now()).Blocked {
		t.Fatal("/me failures did not block the mailbox through the gateway")
	}
	if res := e.postMeLoginFrom("ali@ornek.test", "ali-pass-123", "198.51.100.8:5555"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("/me from a real IPv4 address: %d", res.StatusCode)
	}
	// Mail-side block of veli closes /me through the gateway.
	for i := 0; i < 10; i++ {
		g.FailMail("172.31.250.1", "veli@ornek.test", strconv.Itoa(i), e.clock.Now())
	}
	if res := e.postMeLoginFrom("veli@ornek.test", "veli-pass-123", gwPeer); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("/me after a mail-side gateway block: %d", res.StatusCode)
	}
}
