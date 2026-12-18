package web

import (
	"encoding/json"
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
)

// withGuard makes the panel use g (built by the test) and records sleeps.
func withGuard(g *guard.Guard, slept *[]time.Duration) func(*Config) {
	var mu sync.Mutex
	return func(c *Config) {
		c.Guard = g
		c.Sleep = func(d time.Duration) { mu.Lock(); *slept = append(*slept, d); mu.Unlock() }
	}
}

func newGuard(t *testing.T, exempt ...string) *guard.Guard {
	t.Helper()
	var ex []netip.Prefix
	for _, s := range exempt {
		ex = append(ex, netip.MustParsePrefix(s))
	}
	g, err := guard.New(guard.Options{Exempt: ex})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

const policyToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func policyReq(t *testing.T, h http.Handler, from, command, auth, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/auth-policy?command="+command, strings.NewReader(body))
	req.RemoteAddr = from
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var obj map[string]any
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil {
			t.Fatalf("response not JSON: %q", rec.Body.String())
		}
	}
	return rec.Code, obj
}

func TestPolicyProtocolAllowReport(t *testing.T) {
	g := newGuard(t, "172.31.250.1/32")
	clk := &testClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	h := PolicyHandler(g, netip.MustParseAddr("172.31.250.10"), policyToken, clk.Now)
	dv := "172.31.250.10:40000"
	auth := "Bearer " + policyToken
	// Body as Dovecot 2.4.1 sends it (captured); extra fields override.
	attrs := func(remote string, extra string) string {
		return `{"device_id":"","login":"veli@ornek.test","protocol":"imap","remote":"` + remote + `","session_id":"s1","tls":false` + extra + `}`
	}

	// Only Dovecot's address, only with the token.
	if code, _ := policyReq(t, h, "172.31.250.77:5000", "allow", auth, attrs("198.51.100.5", "")); code != 403 {
		t.Fatalf("other source: %d", code)
	}
	if code, _ := policyReq(t, h, dv, "allow", "", attrs("198.51.100.5", "")); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := policyReq(t, h, dv, "allow", "Bearer "+strings.Repeat("0", 64), attrs("198.51.100.5", "")); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := policyReq(t, h, dv, "nope", auth, attrs("198.51.100.5", "")); code != 400 {
		t.Fatalf("unknown command: %d", code)
	}
	if code, _ := policyReq(t, h, dv, "allow", auth, `{"remote":`); code != 400 {
		t.Fatalf("bad JSON: %d", code)
	}
	req := httptest.NewRequest("GET", "/auth-policy?command=allow", nil)
	req.RemoteAddr = dv
	req.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 405 {
		t.Fatalf("GET: %d", rec.Code)
	}

	// allow -> 0; successes do not count; 10 failed reports -> -1.
	code, obj := policyReq(t, h, dv, "allow", auth, attrs("198.51.100.5", ""))
	if code != 200 || obj["status"] != float64(0) {
		t.Fatalf("allow: %d %v", code, obj)
	}
	for i := 0; i < 20; i++ {
		if code, obj := policyReq(t, h, dv, "report", auth, attrs("198.51.100.5", `,"success":true,"policy_reject":false`)); code != 200 || obj["status"] != float64(0) {
			t.Fatalf("report success: %d %v", code, obj)
		}
	}
	// Internal errors, expired or disabled accounts are not brute force;
	// the same wrong password over and over counts once.
	for _, ft := range []string{"internal", "expired", "disabled", "policy"} {
		for i := 0; i < 12; i++ {
			policyReq(t, h, dv, "report", auth, attrs("198.51.100.5", `,"fail_type":"`+ft+`","pwhash":"`+strconv.Itoa(i)+`","success":false`))
		}
	}
	for i := 0; i < 20; i++ {
		policyReq(t, h, dv, "report", auth, attrs("198.51.100.5", `,"fail_type":"credentials","pwhash":"05b2","success":false`))
	}
	if _, obj := policyReq(t, h, dv, "allow", auth, attrs("198.51.100.5", "")); obj["status"] != float64(0) {
		t.Fatalf("internal/expired/repeated failures blocked: %v", obj)
	}
	for i := 1; i < 10; i++ { // 9 more distinct: 10 with "05b2"
		if _, obj := policyReq(t, h, dv, "allow", auth, attrs("198.51.100.5", "")); obj["status"] != float64(0) {
			t.Fatalf("allow before failure %d: %v", i+1, obj)
		}
		ft := "credentials"
		if i%2 == 0 {
			ft = "account"
		}
		policyReq(t, h, dv, "report", auth, attrs("198.51.100.5", `,"fail_type":"`+ft+`","pwhash":"h`+strconv.Itoa(i)+`","success":false,"policy_reject":false`))
	}
	code, obj = policyReq(t, h, dv, "allow", auth, attrs("198.51.100.5", ""))
	if code != 200 || obj["status"] != float64(-1) || obj["msg"] == "" {
		t.Fatalf("after 10 failures: %d %v", code, obj)
	}
	// IPv4-mapped form of the same client is the same client.
	if _, obj := policyReq(t, h, dv, "allow", auth, attrs("::ffff:198.51.100.5", "")); obj["status"] != float64(-1) {
		t.Fatalf("mapped address: %v", obj)
	}
	// Another client is unaffected; a missing remote is allowed.
	if _, obj := policyReq(t, h, dv, "allow", auth, attrs("198.51.100.6", "")); obj["status"] != float64(0) {
		t.Fatalf("other client: %v", obj)
	}
	if _, obj := policyReq(t, h, dv, "allow", auth, `{"login":"x"}`); obj["status"] != float64(0) {
		t.Fatalf("no remote: %v", obj)
	}

	// The gateway is never refused, only delayed (seconds, Dovecot's unit).
	for i := 0; i < 15; i++ {
		policyReq(t, h, dv, "report", auth, attrs("172.31.250.1", `,"login":"u`+strconv.Itoa(i)+`@x.test","pwhash":"1","fail_type":"credentials","success":false`))
	}
	if _, obj := policyReq(t, h, dv, "allow", auth, attrs("172.31.250.1", "")); obj["status"] != float64(2) {
		t.Fatalf("gateway: %v, want status 2 (seconds)", obj)
	}
	if g.LastPolicyRequest().IsZero() {
		t.Fatal("policy requests not noted")
	}
	// A block expires.
	clk.Add(31 * time.Minute)
	if _, obj := policyReq(t, h, dv, "allow", auth, attrs("198.51.100.5", "")); obj["status"] != float64(0) {
		t.Fatalf("after the block: %v", obj)
	}
}

func TestMailBlockRefusesPanelLogin(t *testing.T) {
	g := newGuard(t)
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	ip := "198.51.100.70"
	for i := 0; i < 10; i++ {
		g.Fail(guard.Mail, ip, e.clock.Now())
	}
	if res := e.postLogin("admin", "password123", ip+":5000"); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("panel login during a mail block: %d", res.StatusCode)
	}
	if res := e.postLogin("admin", "password123", "198.51.100.71:5000"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("other ip: %d", res.StatusCode)
	}
	// Panel login failures do not block mail.
	for i := 0; i < 10; i++ {
		e.postLogin("admin", "wrong", "198.51.100.72:5000")
	}
	if g.Check(guard.Mail, "198.51.100.72", e.clock.Now()).Blocked {
		t.Fatal("login failures blocked mail")
	}
	if !g.Check(guard.Login, "198.51.100.72", e.clock.Now()).Blocked {
		t.Fatal("login failures did not block login")
	}
}

func TestGatewayLoginDelayedNotBlocked(t *testing.T) {
	g := newGuard(t, "172.31.250.1/32")
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	gw := "172.31.250.1:6000"
	for i := 1; i <= 15; i++ {
		if res := e.postLogin("admin", "wrong", gw); res.StatusCode != 200 {
			t.Fatalf("gateway attempt %d: %d", i, res.StatusCode)
		}
	}
	if res := e.postLogin("admin", "password123", gw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("gateway correct password: %d", res.StatusCode)
	}
	if len(slept) == 0 {
		t.Fatal("gateway over the threshold was not delayed")
	}
	for _, d := range slept {
		if d <= 0 || d > 2*time.Second {
			t.Fatalf("delay %v", d)
		}
	}
}

func TestUnblockSuperOnly(t *testing.T) {
	g := newGuard(t)
	var slept []time.Duration
	e := newScopedWith(t, withGuard(g, &slept))
	ip := "198.51.100.80"
	for i := 0; i < 10; i++ {
		g.Fail(guard.Mail, ip, e.clock.Now())
	}
	da := e.loginAs("dadmin")
	expectStatus(t, e.get("/security", da.c), 403, "domain admin GET /security")
	expectStatus(t, e.post(da, "/security/unblock", url.Values{"bucket": {"mail"}, "ip": {ip}}), 403, "domain admin unblock")
	expectStatus(t, e.post(da, "/security/allowlist", url.Values{"allowlist": {"0.0.0.0/8"}}), 403, "domain admin allowlist")
	if !g.Check(guard.Mail, ip, e.clock.Now()).Blocked {
		t.Fatal("domain admin lifted the block")
	}
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/security", su.c), 200, "super GET /security")
	for _, want := range []string{ip, "mail", "2026-12-18 10:30"} {
		if !strings.Contains(b, want) {
			t.Errorf("security page lacks %q", want)
		}
	}
	// CSRF is required.
	req := httptest.NewRequest("POST", "/security/unblock", strings.NewReader(url.Values{"bucket": {"mail"}, "ip": {ip}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(su.c)
	expectStatus(t, e.do(req), 403, "unblock without csrf")
	expectStatus(t, e.post(su, "/security/unblock", url.Values{"bucket": {"nope"}, "ip": {ip}}), 400, "unknown bucket")
	res := e.post(su, "/security/unblock", url.Values{"bucket": {"mail"}, "ip": {ip}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/security" {
		t.Fatalf("unblock: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if g.Check(guard.Mail, ip, e.clock.Now()).Blocked {
		t.Fatal("still blocked after unblock")
	}
	if res := e.postLogin("admin", "password123", ip+":1"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("panel login after unblock: %d", res.StatusCode)
	}
}

func TestSecurityAllowlist(t *testing.T) {
	g := newGuard(t)
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	su := e.loginAs("admin")
	for _, bad := range []string{"10.0.0.0/33", "foo", "0.0.0.0/0"} {
		b := expectStatus(t, e.post(su, "/security/allowlist", url.Values{"allowlist": {bad}}), 400, "bad allowlist "+bad)
		if !strings.Contains(b, "security.error.allowlist") && !strings.Contains(b, bad) {
			t.Errorf("no error shown for %q", bad)
		}
	}
	if v, _ := e.st.GetSetting("guard_allowlist"); v != "" {
		t.Fatalf("bad allowlist stored: %q", v)
	}
	ip := "192.0.2.44"
	for i := 0; i < 10; i++ {
		g.Fail(guard.Mail, ip, e.clock.Now())
	}
	res := e.post(su, "/security/allowlist", url.Values{"allowlist": {"192.0.2.0/24, 2001:db8::/48"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save allowlist: %d %s", res.StatusCode, body(t, res))
	}
	if v, _ := e.st.GetSetting("guard_allowlist"); v != "192.0.2.0/24\n2001:db8::/48" {
		t.Fatalf("stored allowlist %q", v)
	}
	if g.Check(guard.Mail, ip, e.clock.Now()).Blocked {
		t.Fatal("allowlisted address still blocked")
	}
	b := expectStatus(t, e.get("/security", su.c), 200, "security page")
	if !strings.Contains(b, "2001:db8::/48") {
		t.Fatal("allowlist not shown")
	}
	// A new panel loads the stored allowlist into its guard.
	g2 := newGuard(t)
	New(Config{DB: e.db, PanelDB: e.pdb, Guard: g2, Now: e.clock.Now})
	for i := 0; i < 10; i++ {
		g2.Fail(guard.Mail, ip, e.clock.Now())
	}
	if g2.Check(guard.Mail, ip, e.clock.Now()).Blocked {
		t.Fatal("stored allowlist not applied at start")
	}
}

func TestPolicyGatewayAccountBlocked(t *testing.T) {
	gw := netip.MustParseAddr("172.31.250.1")
	g, err := guard.New(guard.Options{Exempt: []netip.Prefix{netip.PrefixFrom(gw, 32)}, Gateway: gw})
	if err != nil {
		t.Fatal(err)
	}
	h := PolicyHandler(g, netip.MustParseAddr("172.31.250.10"), policyToken, nil)
	auth := "Bearer " + policyToken
	for i := 0; i < 10; i++ {
		policyReq(t, h, "172.31.250.10:1", "report", auth, `{"remote":"172.31.250.1","login":"ali@ornek.test","pwhash":"`+strconv.Itoa(i)+`","fail_type":"credentials","success":false}`)
	}
	if _, obj := policyReq(t, h, "172.31.250.10:1", "allow", auth, `{"remote":"172.31.250.1","login":"ali@ornek.test"}`); obj["status"] != float64(-1) {
		t.Fatalf("gateway account: %v, want -1", obj)
	}
	if _, obj := policyReq(t, h, "172.31.250.10:1", "allow", auth, `{"remote":"172.31.250.1","login":"veli@ornek.test"}`); obj["status"] == float64(-1) {
		t.Fatalf("other account through the gateway refused: %v", obj)
	}
}

func TestInternalGuardEndpoints(t *testing.T) {
	g := newGuard(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		g.Fail(guard.Mail, "198.51.100.33", now)
	}
	h := PolicyHandler(g, netip.MustParseAddr("172.31.250.10"), policyToken, func() time.Time { return now })
	do := func(method, path, from, auth, form string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form))
		req.RemoteAddr = from
		if form != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	auth := "Bearer " + policyToken
	// Loopback only (not even Dovecot), token required.
	if c := do("GET", "/internal/guard/list", "172.31.250.10:1", auth, "").Code; c != 403 {
		t.Fatalf("list from dovecot: %d", c)
	}
	if c := do("GET", "/internal/guard/list", "127.0.0.1:1", "", "").Code; c != 401 {
		t.Fatalf("list without token: %d", c)
	}
	rec := do("GET", "/internal/guard/list", "127.0.0.1:1", auth, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ip":"198.51.100.33"`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	if c := do("POST", "/internal/guard/unblock", "[::1]:1", auth, "target=").Code; c != 400 {
		t.Fatalf("empty target: %d", c)
	}
	rec = do("POST", "/internal/guard/unblock", "[::1]:1", auth, "target=198.51.100.33")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"removed":1`) || g.Check(guard.Mail, "198.51.100.33", now).Blocked {
		t.Fatalf("unblock: %d %s", rec.Code, rec.Body.String())
	}
	for i := 0; i < 10; i++ {
		g.Fail(guard.Login, "198.51.100.34", now)
	}
	rec = do("POST", "/internal/guard/unblock", "127.0.0.1:1", auth, "target=all")
	if rec.Code != 200 || len(g.Blocked(now)) != 0 {
		t.Fatalf("unblock all: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSecurityShowsGatewayBlocks(t *testing.T) {
	gw := netip.MustParseAddr("172.31.250.1")
	g, err := guard.New(guard.Options{Exempt: []netip.Prefix{netip.PrefixFrom(gw, 32)}, Gateway: gw})
	if err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	e := newEnvWith(t, withGuard(g, &slept))
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/security", su.c), 200, "security page")
	if !strings.Contains(b, "koruma çalışmıyor olabilir") || strings.Contains(b, "userland-proxy") {
		t.Fatal("fresh page: want 'no policy request yet' and no gateway warning")
	}
	login := strings.Repeat("a", 70) + "@ornek.test"
	for i := 0; i < 10; i++ {
		g.FailMail("172.31.250.1", login, strconv.Itoa(i), e.clock.Now())
	}
	g.NotePolicyRequest(e.clock.Now())
	b = expectStatus(t, e.get("/security", su.c), 200, "security page")
	for _, want := range []string{login, "userland-proxy", "2026-12-18 10:00:00"} {
		if !strings.Contains(b, want) {
			t.Errorf("security page lacks %q", want)
		}
	}
	res := e.post(su, "/security/unblock", url.Values{"bucket": {"gateway"}, "ip": {login}})
	if res.StatusCode != http.StatusSeeOther || g.CheckMail("172.31.250.1", login, e.clock.Now()).Blocked {
		t.Fatalf("gateway unblock: %d", res.StatusCode)
	}
}
