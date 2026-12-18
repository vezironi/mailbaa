package policy

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mailbaa/internal/db"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// limits maps a login's domain to its hourly limit.
func limits(m map[string]int) LimitFunc {
	return func(login string) (int, error) {
		_, d, _ := strings.Cut(login, "@")
		return m[d], nil
	}
}

func newTestLimiter(t *testing.T, m map[string]int, st Store) (*Limiter, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 18, 10, 0, 30, 0, time.UTC)}
	l, err := NewLimiter(Options{Limit: limits(m), Store: st, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	return l, clk
}

func req(user string, rcpts int) map[string]string {
	return map[string]string{
		"request":         "smtpd_access_policy",
		"protocol_state":  "END-OF-MESSAGE",
		"sasl_username":   user,
		"recipient_count": strconv.Itoa(rcpts),
	}
}

func TestPolicyUnderLimitDunno(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 5}, nil)
	for i := 0; i < 2; i++ {
		if got := l.Decide(req("ali@a.com", 2)); got != ActionDunno {
			t.Fatalf("send %d: %q, want DUNNO", i+1, got)
		}
	}
	// 4 of 5 used: one more recipient still fits.
	if got := l.Decide(req("ALI@A.com", 1)); got != ActionDunno {
		t.Fatalf("5th recipient: %q, want DUNNO", got)
	}
	// Empty sasl_username (not authenticated) is never limited.
	if got := l.Decide(req("", 100)); got != ActionDunno {
		t.Fatalf("no sasl_username: %q", got)
	}
}

func TestPolicyOverLimitDefer(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 2}, nil)
	l.Decide(req("ali@a.com", 1))
	l.Decide(req("ali@a.com", 1))
	got := l.Decide(req("ali@a.com", 1))
	if got != "action=DEFER_IF_PERMIT 4.7.1 Saatlik gönderim limiti aşıldı" {
		t.Fatalf("3rd send: %q", got)
	}
	// Login is case-insensitive: the same counter.
	if got := l.Decide(req("Ali@A.COM", 1)); got != ActionDefer {
		t.Fatalf("mixed case: %q", got)
	}
	// Another user of the same domain has its own counter.
	if got := l.Decide(req("veli@a.com", 1)); got != ActionDunno {
		t.Fatalf("other user: %q", got)
	}
}

// R31: a message with more recipients than the whole limit can never go
// out, so it is rejected permanently (not deferred) and not counted.
func TestPolicyTooManyRecipientsReject(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 2}, nil)
	got := l.Decide(req("ali@a.com", 3))
	if got != "action=REJECT 5.7.1 Bu mesajın alıcı sayısı saatlik gönderim limitini aşıyor" {
		t.Fatalf("3 recipients over a limit of 2: %q", got)
	}
	// Nothing was counted: the full limit is still available.
	for i := 0; i < 2; i++ {
		if got := l.Decide(req("ali@a.com", 1)); got != ActionDunno {
			t.Fatalf("send %d after the reject: %q", i+1, got)
		}
	}
	// Exactly the limit in one message, once the window is used: defer.
	if got := l.Decide(req("ali@a.com", 2)); got != ActionDefer {
		t.Fatalf("2 recipients with 2 used: %q", got)
	}
}

func TestPolicySlidingWindow(t *testing.T) {
	l, clk := newTestLimiter(t, map[string]int{"a.com": 3}, nil)
	l.Decide(req("ali@a.com", 2)) // t=0
	clk.Add(30 * time.Minute)
	l.Decide(req("ali@a.com", 1)) // t=30m: 3 used
	if got := l.Decide(req("ali@a.com", 1)); got != ActionDefer {
		t.Fatalf("t=30m: %q, want defer", got)
	}
	clk.Add(29 * time.Minute) // t=59m: the first 2 are still in the window
	if got := l.Decide(req("ali@a.com", 1)); got != ActionDefer {
		t.Fatalf("t=59m: %q, want defer", got)
	}
	clk.Add(2 * time.Minute) // t=61m: the first 2 left the window, 1 remains
	if got := l.Decide(req("ali@a.com", 2)); got != ActionDunno {
		t.Fatalf("t=61m: %q, want DUNNO", got)
	}
	if got := l.Decide(req("ali@a.com", 1)); got != ActionDefer {
		t.Fatalf("t=61m after 3 more: %q, want defer", got)
	}
}

func TestPolicyUnlimitedZero(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 0}, nil)
	for i := 0; i < 1000; i++ {
		if got := l.Decide(req("ali@a.com", 50)); got != ActionDunno {
			t.Fatalf("send %d: %q", i, got)
		}
	}
	if l.Len() != 0 {
		t.Fatalf("unlimited domain tracked %d users", l.Len())
	}
	// Unknown domain: unlimited.
	if got := l.Decide(req("x@unknown.com", 5)); got != ActionDunno {
		t.Fatalf("unknown domain: %q", got)
	}
	// Other states and requests are not counted.
	l2, _ := newTestLimiter(t, map[string]int{"a.com": 1}, nil)
	r := req("ali@a.com", 5)
	r["protocol_state"] = "RCPT"
	if got := l2.Decide(r); got != ActionDunno {
		t.Fatalf("RCPT state: %q", got)
	}
	r = req("ali@a.com", 5)
	r["request"] = "junk"
	if got := l2.Decide(r); got != ActionDunno {
		t.Fatalf("other request: %q", got)
	}
}

// serve starts a policy server on loopback that accepts 127.0.0.1 only.
func serve(t *testing.T, l *Limiter, allowed netip.Addr) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Limiter: l, Allowed: func(a netip.Addr) bool { return a == allowed }}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func exchange(t *testing.T, rw *bufio.ReadWriter, request string) string {
	t.Helper()
	if _, err := rw.WriteString(request); err != nil {
		t.Fatal(err)
	}
	rw.Flush()
	var lines []string
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			t.Fatalf("read after %q: %v (got %q)", request, err, lines)
		}
		if line == "\n" {
			return strings.Join(lines, "")
		}
		lines = append(lines, line)
	}
}

func TestPolicyServerProtocol(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 1}, nil)
	addr := serve(t, l, netip.MustParseAddr("127.0.0.1"))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	r := "request=smtpd_access_policy\nprotocol_state=END-OF-MESSAGE\nsasl_username=ali@a.com\nrecipient_count=1\nsize=100\n\n"
	// Several requests on one connection.
	if got := exchange(t, rw, r); got != "action=DUNNO\n" {
		t.Fatalf("1st: %q", got)
	}
	if got := exchange(t, rw, r); got != "action=DEFER_IF_PERMIT 4.7.1 Saatlik gönderim limiti aşıldı\n" {
		t.Fatalf("2nd: %q", got)
	}
}

func TestPolicyServerRefusesOtherSources(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 1}, nil)
	addr := serve(t, l, netip.MustParseAddr("192.0.2.30"))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "request=smtpd_access_policy\nsasl_username=ali@a.com\n\n")
	b, err := io.ReadAll(c)
	if len(b) != 0 {
		t.Fatalf("answered a foreign source: %q (%v)", b, err)
	}
}

func TestPolicyMalformedRequest(t *testing.T) {
	l, _ := newTestLimiter(t, map[string]int{"a.com": 1}, nil)
	addr := serve(t, l, netip.MustParseAddr("127.0.0.1"))
	cases := map[string]string{
		"no equals sign":  "request=smtpd_access_policy\ngarbage\n\n",
		"line too long":   "request=smtpd_access_policy\nsasl_username=" + strings.Repeat("x", 2000) + "\n\n",
		"too many attrs":  strings.Repeat("a=b\n", 101) + "\n",
		"empty attr name": "=x\n\n",
	}
	for name, in := range cases {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, in)
		b, _ := io.ReadAll(c) // the server answers DUNNO and closes
		if string(b) != "action=DUNNO\n\n" {
			t.Errorf("%s: got %q, want DUNNO then close", name, b)
		}
		c.Close()
	}
	// The limiter counted nothing.
	if got := l.Decide(req("ali@a.com", 1)); got != ActionDunno {
		t.Fatalf("malformed requests were counted: %q", got)
	}
	// 100 attributes is fine.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	if got := exchange(t, rw, strings.Repeat("a=b\n", 100)+"\n"); got != "action=DUNNO\n" {
		t.Fatalf("100 attributes: %q", got)
	}
}

func openPanel(t *testing.T) *SQLStore {
	t.Helper()
	p, err := db.OpenPanel(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if err := db.MigratePanel(p); err != nil {
		t.Fatal(err)
	}
	return NewSQLStore(p)
}

func TestPolicyCountersSurviveRestart(t *testing.T) {
	st := openPanel(t)
	l, clk := newTestLimiter(t, map[string]int{"a.com": 3}, st)
	l.Decide(req("ali@a.com", 2))
	clk.Add(10 * time.Minute)
	l.Decide(req("ali@a.com", 1))
	l.Flush()
	// A new limiter (panel restart) on the same DB, 20 minutes later.
	clk2 := &clock{t: clk.Now().Add(20 * time.Minute)}
	l2, err := NewLimiter(Options{Limit: limits(map[string]int{"a.com": 3}), Store: st, Now: clk2.Now})
	if err != nil {
		t.Fatal(err)
	}
	if got := l2.Decide(req("ali@a.com", 1)); got != ActionDefer {
		t.Fatalf("after restart: %q, want defer (3 of 3 used)", got)
	}
	// 31 minutes later the first 2 have expired.
	clk2.Add(31 * time.Minute)
	if got := l2.Decide(req("ali@a.com", 2)); got != ActionDunno {
		t.Fatalf("after expiry: %q", got)
	}
	l2.Flush()
	// Expired minutes are deleted from the DB.
	var n int
	st.db.QueryRow(`SELECT count(*) FROM send_counts`).Scan(&n)
	if n != 2 {
		t.Fatalf("send_counts rows = %d, want 2 (expired minute removed)", n)
	}
}

func TestPolicyUserCap(t *testing.T) {
	clk := &clock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	l, err := NewLimiter(Options{Limit: limits(map[string]int{"a.com": 5}), Now: clk.Now, MaxUsers: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"a", "b", "c", "d", "e"} {
		l.Decide(req(u+"@a.com", 1))
		clk.Add(time.Second)
	}
	if l.Len() > 3 {
		t.Fatalf("tracked %d users, cap 3", l.Len())
	}
}
