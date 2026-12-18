package guard

import (
	"database/sql"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"mailbaa/internal/db"
)

var t0 = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

func newTestGuard(t *testing.T, st Store, exempt ...string) *Guard {
	t.Helper()
	var ex []netip.Prefix
	for _, s := range exempt {
		ex = append(ex, netip.MustParsePrefix(s))
	}
	g, err := New(Options{Store: st, Exempt: ex})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func failN(g *Guard, bucket, ip string, n int, at time.Time) {
	for i := 0; i < n; i++ {
		g.Fail(bucket, ip, at)
	}
}

func TestBlockAfterThreshold(t *testing.T) {
	g := newTestGuard(t, nil)
	ip := "198.51.100.7"
	failN(g, Mail, ip, 9, t0)
	if d := g.Check(Mail, ip, t0); d.Blocked {
		t.Fatal("blocked after 9 failures")
	}
	g.Fail(Mail, ip, t0.Add(time.Minute))
	d := g.Check(Mail, ip, t0.Add(time.Minute))
	if !d.Blocked {
		t.Fatal("not blocked after 10 failures")
	}
	if want := t0.Add(time.Minute + 30*time.Minute); !d.Until.Equal(want) {
		t.Fatalf("until %v, want %v", d.Until, want)
	}
	// Other IPs and other buckets are unaffected.
	if g.Check(Mail, "198.51.100.8", t0).Blocked || g.Check(API, ip, t0.Add(time.Minute)).Blocked {
		t.Fatal("block leaked to another IP or the API bucket")
	}
	// Ruling R27: a mail block also closes panel login from that IP.
	if !g.Check(Login, ip, t0.Add(2*time.Minute)).Blocked {
		t.Fatal("mail block does not block panel login")
	}
	if _, ok := g.Reserve(Login, ip, t0.Add(2*time.Minute)); ok {
		t.Fatal("login reserve allowed during a mail block")
	}
	// ...but login failures never block mail.
	ip2 := "198.51.100.9"
	failN(g, Login, ip2, 10, t0)
	if !g.Check(Login, ip2, t0).Blocked || g.Check(Mail, ip2, t0).Blocked {
		t.Fatal("login block must not spread to mail")
	}
	// Failures outside the window do not add up.
	ip3 := "198.51.100.10"
	failN(g, Mail, ip3, 9, t0)
	g.Fail(Mail, ip3, t0.Add(10*time.Minute+time.Second))
	if g.Check(Mail, ip3, t0.Add(10*time.Minute+time.Second)).Blocked {
		t.Fatal("failures older than 10 minutes counted")
	}
	// The block ends after 30 minutes.
	if g.Check(Mail, ip, t0.Add(31*time.Minute+time.Second)).Blocked {
		t.Fatal("still blocked after 30 minutes")
	}
}

func TestBackoffDoubles(t *testing.T) {
	g := newTestGuard(t, nil)
	ip := "203.0.113.50"
	now := t0
	want := 30 * time.Minute
	for i := 0; i < 8; i++ {
		failN(g, Mail, ip, 10, now)
		d := g.Check(Mail, ip, now)
		if !d.Blocked || d.Until.Sub(now) != want {
			t.Fatalf("block %d: blocked=%v length %v, want %v", i+1, d.Blocked, d.Until.Sub(now), want)
		}
		now = d.Until.Add(time.Second)
		want *= 2
		if want > 24*time.Hour {
			want = 24 * time.Hour
		}
	}
	// A day without a block resets the level.
	now = now.Add(24*time.Hour + time.Minute)
	failN(g, Mail, ip, 10, now)
	if d := g.Check(Mail, ip, now); d.Until.Sub(now) != 30*time.Minute {
		t.Fatalf("after a quiet day: %v, want 30m", d.Until.Sub(now))
	}
}

func TestGatewayNeverBlocked(t *testing.T) {
	ex, err := ServiceExempt("172.31.250")
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Options{Exempt: ex})
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"172.31.250.1", "172.31.250.10", "172.31.250.20", "172.31.250.30", "172.31.250.40", "::ffff:172.31.250.1"} {
		failN(g, Mail, ip, 50, t0)
		failN(g, Login, ip, 50, t0)
		d := g.Check(Mail, ip, t0)
		if d.Blocked {
			t.Fatalf("%s blocked", ip)
		}
		if d.Delay <= 0 || d.Delay > 2*time.Second {
			t.Fatalf("%s: delay %v, want (0, 2s]", ip, d.Delay)
		}
		tk, ok := g.Reserve(Login, ip, t0)
		if !ok {
			t.Fatalf("%s: login reserve refused", ip)
		}
		if tk.Delay <= 0 || tk.Delay > 2*time.Second {
			t.Fatalf("%s: login delay %v", ip, tk.Delay)
		}
		tk.Fail()
	}
	if n := len(g.Blocked(t0)); n != 0 {
		t.Fatalf("%d blocks listed for exempt addresses", n)
	}
	// Below the threshold an exempt address gets no delay either.
	if d := g.Check(Mail, "172.31.250.1", t0.Add(time.Hour)); d.Delay != 0 {
		t.Fatalf("delay without failures: %v", d.Delay)
	}
	// The tester-like address on the same network is not exempt.
	failN(g, Mail, "172.31.250.77", 10, t0)
	if !g.Check(Mail, "172.31.250.77", t0).Blocked {
		t.Fatal("non-service address on the internal network not blocked")
	}
	if _, err := ServiceExempt("172.31"); err == nil {
		t.Fatal("bad prefix accepted")
	}
}

func TestAllowlistCIDR(t *testing.T) {
	g := newTestGuard(t, nil)
	pfx, err := ParseAllowlist("192.0.2.0/24\n2001:db8::/32, 198.51.100.200")
	if err != nil {
		t.Fatal(err)
	}
	g.SetAllowlist(pfx)
	for _, ip := range []string{"192.0.2.99", "2001:db8:1::5", "198.51.100.200"} {
		failN(g, Mail, ip, 20, t0)
		if g.Check(Mail, ip, t0).Blocked {
			t.Fatalf("allowlisted %s blocked", ip)
		}
	}
	failN(g, Mail, "192.0.3.1", 10, t0)
	if !g.Check(Mail, "192.0.3.1", t0).Blocked {
		t.Fatal("address outside the allowlist not blocked")
	}
	for _, bad := range []string{"192.0.2.0/33", "nope", "10.0.0.0/8; rm", "0.0.0.0/0", "::/0"} {
		if _, err := ParseAllowlist(bad); err == nil {
			t.Errorf("ParseAllowlist(%q) accepted", bad)
		}
	}
	if got := FormatAllowlist(pfx); got != "192.0.2.0/24\n2001:db8::/32\n198.51.100.200/32" {
		t.Fatalf("format: %q", got)
	}
	// Adding an address to the allowlist lifts its block.
	g.SetAllowlist(append(pfx, netip.MustParsePrefix("192.0.3.0/24")))
	if g.Check(Mail, "192.0.3.1", t0).Blocked {
		t.Fatal("allowlisted address still blocked")
	}
}

func TestIPv6KeyedBy64(t *testing.T) {
	g := newTestGuard(t, nil)
	for i := 0; i < 10; i++ {
		g.Fail(Mail, netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i + 1)}).String(), t0)
	}
	if !g.Check(Mail, "2001:db8::ffff", t0).Blocked {
		t.Fatal("IPv6 /64 not blocked as one client")
	}
	if g.Check(Mail, "2001:db8:0:1::1", t0).Blocked {
		t.Fatal("neighbouring /64 blocked")
	}
	// Unparsable addresses are never blocked and never stored.
	failN(g, Mail, "", 20, t0)
	failN(g, Mail, "not-an-ip", 20, t0)
	if g.Check(Mail, "not-an-ip", t0).Blocked {
		t.Fatal("garbage address blocked")
	}
}

func TestReserveReleaseConcurrent(t *testing.T) {
	g := newTestGuard(t, nil)
	ip := "198.51.100.20"
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tk, ok := g.Reserve(Login, ip, t0)
			if !ok {
				return
			}
			mu.Lock()
			granted++
			mu.Unlock()
			tk.Fail()
		}()
	}
	wg.Wait()
	if granted != 10 {
		t.Fatalf("granted %d attempts, want 10", granted)
	}
	// Released reservations do not count.
	ip2 := "198.51.100.21"
	for i := 0; i < 30; i++ {
		tk, ok := g.Reserve(Login, ip2, t0)
		if !ok {
			t.Fatalf("reserve %d refused", i)
		}
		tk.Release()
	}
	if g.Check(Login, ip2, t0).Blocked {
		t.Fatal("released attempts counted")
	}
}

func openPanel(t *testing.T) *sql.DB {
	t.Helper()
	p, err := db.OpenPanel(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if err := db.MigratePanel(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPersistedAcrossRestart(t *testing.T) {
	p := openPanel(t)
	g := newTestGuard(t, NewSQLStore(p))
	failN(g, Mail, "198.51.100.40", 10, t0)
	// Counts are written at most once a minute per IP: the first failure
	// and the one a minute later reach the DB, the four between do not.
	failN(g, Login, "198.51.100.41", 5, t0)
	g.Fail(Login, "198.51.100.41", t0.Add(61*time.Second))
	g2 := newTestGuard(t, NewSQLStore(p))
	d := g2.Check(Mail, "198.51.100.40", t0.Add(time.Minute))
	if !d.Blocked || !d.Until.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("block not restored: %+v", d)
	}
	bl := g2.Blocked(t0.Add(time.Minute))
	if len(bl) != 1 || bl[0].Bucket != Mail || bl[0].IP != "198.51.100.40" || bl[0].Failures != 10 || bl[0].Level != 1 {
		t.Fatalf("blocked list: %+v", bl)
	}
	// Six failures were written; four more reach the threshold.
	failN(g2, Login, "198.51.100.41", 3, t0.Add(2*time.Minute))
	if g2.Check(Login, "198.51.100.41", t0.Add(2*time.Minute)).Blocked {
		t.Fatal("blocked after 9 restored+new failures")
	}
	g2.Fail(Login, "198.51.100.41", t0.Add(2*time.Minute))
	if !g2.Check(Login, "198.51.100.41", t0.Add(2*time.Minute)).Blocked {
		t.Fatal("failure count not restored")
	}
	// Unblock clears the block and its count, in the DB too.
	if !g2.Unblock(Mail, "198.51.100.40") {
		t.Fatal("unblock reported nothing to do")
	}
	g3 := newTestGuard(t, NewSQLStore(p))
	if g3.Check(Mail, "198.51.100.40", t0.Add(time.Minute)).Blocked {
		t.Fatal("unblock not persisted")
	}
	if g2.Unblock(Mail, "198.51.100.40") {
		t.Fatal("second unblock reported a change")
	}
}

func TestCountWritesThrottled(t *testing.T) {
	st := &countingStore{}
	g := newTestGuard(t, st)
	ip := "198.51.100.60"
	for i := 0; i < 5; i++ {
		g.Fail(Mail, ip, t0.Add(time.Duration(i)*time.Second))
	}
	if st.saves != 1 {
		t.Fatalf("%d saves for 5 failures within a minute, want 1", st.saves)
	}
	g.Fail(Mail, ip, t0.Add(61*time.Second))
	if st.saves != 2 {
		t.Fatalf("%d saves after a minute, want 2", st.saves)
	}
	failN(g, Mail, ip, 4, t0.Add(62*time.Second)) // the 10th failure blocks: written at once
	if st.saves != 3 {
		t.Fatalf("%d saves after the block, want 3", st.saves)
	}
}

type countingStore struct{ saves int }

func (c *countingStore) Load() ([]Record, error)     { return nil, nil }
func (c *countingStore) Save(Record) error           { c.saves++; return nil }
func (c *countingStore) Delete(string, string) error { return nil }
