package guard

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestCountWritesBatched(t *testing.T) {
	st := &countingStore{}
	g := newTestGuard(t, st)
	for i := 0; i < 5; i++ {
		g.Fail(Mail, "198.51.100.60", t0.Add(time.Duration(i)*time.Second))
		g.Fail(Mail, "198.51.100.61", t0.Add(time.Duration(i)*time.Second))
	}
	if st.writes != 0 {
		t.Fatalf("%d writes before Flush, want 0", st.writes)
	}
	g.Flush()
	if st.writes != 1 || st.saves != 2 {
		t.Fatalf("Flush: %d writes, %d saves; want 1 transaction with 2 records", st.writes, st.saves)
	}
	g.Flush()
	if st.writes != 1 {
		t.Fatal("Flush with nothing changed wrote")
	}
	failN(g, Mail, "198.51.100.60", 5, t0.Add(10*time.Second)) // the 10th failure blocks: written at once
	if st.writes != 2 || st.saves != 3 {
		t.Fatalf("block: %d writes, %d saves", st.writes, st.saves)
	}
	g.Unblock(Mail, "198.51.100.60")
	if st.writes != 3 || st.deletes != 1 {
		t.Fatalf("unblock: %d writes, %d deletes", st.writes, st.deletes)
	}
}

type countingStore struct {
	mu                     sync.Mutex
	writes, saves, deletes int
	delay                  time.Duration
}

func (c *countingStore) Load() ([]Record, error) { return nil, nil }
func (c *countingStore) Write(s []Record, d []Key) error {
	time.Sleep(c.delay)
	c.mu.Lock()
	c.writes++
	c.saves += len(s)
	c.deletes += len(d)
	c.mu.Unlock()
	return nil
}

// Store writes (300ms each here) never hold up checks of other clients.
func TestSlowStoreDoesNotBlockChecks(t *testing.T) {
	st := &countingStore{delay: 300 * time.Millisecond}
	g := newTestGuard(t, st)
	for i := 0; i < 200; i++ {
		g.Fail(Mail, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String(), t0)
	}
	done := make(chan struct{}, 2)
	go func() { g.Flush(); done <- struct{}{} }()
	go func() { failN(g, Mail, "203.0.113.9", 10, t0); done <- struct{}{} }() // a block: written at once
	time.Sleep(20 * time.Millisecond)
	var worst time.Duration
	for i := 0; i < 200; i++ {
		start := time.Now()
		g.CheckMail("192.0.2.1", "a@b.c", t0)
		g.FailMail("192.0.2.2", "a@b.c", strconv.Itoa(i%9), t0)
		if d := time.Since(start); d > worst {
			worst = d
		}
	}
	if worst > 50*time.Millisecond {
		t.Fatalf("a check took %v while the store was writing", worst)
	}
	<-done
	<-done
}

func TestSameWrongPasswordCountsOnce(t *testing.T) {
	g := newTestGuard(t, nil)
	ip := "198.51.100.90"
	// A phone retrying a stale password: 20 times the same hash.
	for i := 0; i < 20; i++ {
		g.FailMail(ip, "ali@ornek.test", "05b2", t0.Add(time.Duration(i)*time.Second))
	}
	if g.CheckMail(ip, "ali@ornek.test", t0.Add(time.Minute)).Blocked {
		t.Fatal("the same wrong password 20 times blocked the address")
	}
	// The same password for other accounts counts (password spraying).
	for i := 0; i < 9; i++ {
		g.FailMail(ip, "user"+strconv.Itoa(i)+"@ornek.test", "05b2", t0.Add(time.Minute))
	}
	if !g.CheckMail(ip, "x@ornek.test", t0.Add(time.Minute)).Blocked {
		t.Fatal("10 distinct (login, password) failures did not block")
	}
	// Distinct passwords for one account count.
	ip2 := "198.51.100.91"
	for i := 0; i < 10; i++ {
		g.FailMail(ip2, "ali@ornek.test", strconv.Itoa(1000+i), t0)
	}
	if !g.CheckMail(ip2, "ali@ornek.test", t0).Blocked {
		t.Fatal("10 distinct passwords did not block")
	}
	// Panel login (untagged) still counts every failure.
	failN(g, Login, "198.51.100.92", 10, t0)
	if !g.Check(Login, "198.51.100.92", t0).Blocked {
		t.Fatal("untagged failures not counted")
	}
}

func TestGatewayBlocksPerLogin(t *testing.T) {
	ex, _ := ServiceExempt("172.31.250")
	g, err := New(Options{Exempt: ex, Gateway: netip.MustParseAddr("172.31.250.1")})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		g.FailMail("172.31.250.1", "Ali@Ornek.TEST", strconv.Itoa(i), t0)
	}
	if g.CheckMail("172.31.250.1", "ali@ornek.test", t0).Blocked {
		t.Fatal("blocked after 9")
	}
	for i := 0; i < 5; i++ { // repeats do not count
		g.FailMail("172.31.250.1", "ali@ornek.test", "3", t0)
	}
	if g.CheckMail("172.31.250.1", "ali@ornek.test", t0).Blocked {
		t.Fatal("repeated hash counted")
	}
	g.FailMail("::ffff:172.31.250.1", "ali@ornek.test", "x", t0)
	d := g.CheckMail("172.31.250.1", "ALI@ornek.test", t0)
	if !d.Blocked || d.Until.Sub(t0) != 30*time.Minute {
		t.Fatalf("gateway account not blocked: %+v", d)
	}
	// Only that account, only through the gateway; the gateway itself is
	// never blocked (other accounts get at most the delay).
	if d := g.CheckMail("172.31.250.1", "veli@ornek.test", t0); d.Blocked || d.Delay > MaxExemptDelay {
		t.Fatalf("other account through the gateway: %+v", d)
	}
	if g.CheckMail("198.51.100.5", "ali@ornek.test", t0).Blocked {
		t.Fatal("account blocked from a real client address")
	}
	if g.Check(Mail, "172.31.250.1", t0).Blocked || g.Check(Login, "172.31.250.1", t0).Blocked {
		t.Fatal("gateway address blocked")
	}
	bl := g.Blocked(t0)
	if len(bl) != 1 || bl[0].Bucket != Gateway || bl[0].IP != "ali@ornek.test" {
		t.Fatalf("blocked list: %+v", bl)
	}
	if g.GatewayFailureSeen().IsZero() {
		t.Fatal("gateway failures not noted")
	}
	// Escalation: the next block of the account doubles.
	next := t0.Add(31 * time.Minute)
	for i := 0; i < 10; i++ {
		g.FailMail("172.31.250.1", "ali@ornek.test", "n"+strconv.Itoa(i), next)
	}
	if d := g.CheckMail("172.31.250.1", "ali@ornek.test", next); d.Until.Sub(next) != time.Hour {
		t.Fatalf("second gateway block %v, want 1h", d.Until.Sub(next))
	}
	if n := g.UnblockClient("ALI@ornek.test"); n != 1 || g.CheckMail("172.31.250.1", "ali@ornek.test", next).Blocked {
		t.Fatalf("unblock by login: %d", n)
	}
	// Service addresses are not the gateway: no per-account counting.
	for i := 0; i < 20; i++ {
		g.FailMail("172.31.250.20", "ali@ornek.test", strconv.Itoa(i), next)
	}
	if g.CheckMail("172.31.250.1", "ali@ornek.test", next).Blocked {
		t.Fatal("failures from a service address counted for the gateway account")
	}
	// An allowlisted gateway is the admin's choice: no per-account blocks.
	g.SetAllowlist([]netip.Prefix{netip.MustParsePrefix("172.31.250.0/24")})
	for i := 0; i < 20; i++ {
		g.FailMail("172.31.250.1", "veli@ornek.test", strconv.Itoa(i), next)
	}
	if g.CheckMail("172.31.250.1", "veli@ornek.test", next).Blocked {
		t.Fatal("allowlisted gateway blocked an account")
	}
}

func TestMemoryCaps(t *testing.T) {
	gw := netip.MustParseAddr("172.31.250.1")
	g, err := New(Options{Exempt: []netip.Prefix{netip.PrefixFrom(gw, 32)}, Gateway: gw, MaxEntries: 100, MaxGatewayLogins: 20})
	if err != nil {
		t.Fatal(err)
	}
	// A blocked account survives a flood of new logins through the gateway.
	for i := 0; i < 10; i++ {
		g.FailMail("172.31.250.1", "victim@x.test", strconv.Itoa(i), t0)
	}
	for i := 0; i < 500; i++ {
		g.FailMail("172.31.250.1", "u"+strconv.Itoa(i)+"@x.test", "1", t0.Add(time.Duration(i)*time.Millisecond))
	}
	if !g.CheckMail("172.31.250.1", "victim@x.test", t0).Blocked {
		t.Fatal("blocked gateway account evicted before unblocked ones")
	}
	g.mu.Lock()
	gwn := g.gwCount
	g.mu.Unlock()
	if gwn > 20 {
		t.Fatalf("%d gateway logins kept, cap 20", gwn)
	}
	// The global cap: a flood of addresses keeps a block.
	failN(g, Mail, "198.51.100.1", 10, t0)
	for i := 0; i < 1000; i++ {
		g.Fail(Mail, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String(), t0)
	}
	if n := g.Len(); n > 100 {
		t.Fatalf("%d entries, cap 100", n)
	}
	if !g.Check(Mail, "198.51.100.1", t0).Blocked {
		t.Fatal("block evicted before unblocked entries")
	}
}

func TestUnblockClientAndAll(t *testing.T) {
	g := newTestGuard(t, nil)
	failN(g, Mail, "198.51.100.1", 10, t0)
	failN(g, Login, "198.51.100.1", 10, t0)
	failN(g, API, "198.51.100.2", 10, t0)
	for i := 0; i < 10; i++ {
		g.Fail(Mail, "2001:db8::"+strconv.Itoa(i+1), t0)
	}
	if n := g.UnblockClient("198.51.100.1"); n != 2 {
		t.Fatalf("unblock ip: %d records, want 2", n)
	}
	if g.Check(Login, "198.51.100.1", t0).Blocked || !g.Check(API, "198.51.100.2", t0).Blocked {
		t.Fatal("unblock ip hit the wrong clients")
	}
	if n := g.UnblockClient("2001:db8::77"); n != 1 || g.Check(Mail, "2001:db8::1", t0).Blocked {
		t.Fatalf("unblock IPv6 address of the /64: %d", n)
	}
	if n := g.UnblockAll(); n != 1 || len(g.Blocked(t0)) != 0 {
		t.Fatalf("unblock all: %d", n)
	}
}

func TestPersistTagsAndGateway(t *testing.T) {
	p := openPanel(t)
	gw := netip.MustParseAddr("172.31.250.1")
	opts := Options{Store: NewSQLStore(p), Exempt: []netip.Prefix{netip.PrefixFrom(gw, 32)}, Gateway: gw}
	g, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		g.FailMail("198.51.100.3", "a@x.test", strconv.Itoa(i), t0)
	}
	for i := 0; i < 10; i++ {
		g.FailMail("172.31.250.1", "b@x.test", strconv.Itoa(i), t0)
	}
	g.Flush()
	g2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	// The restored tags still deduplicate: a repeat does not block...
	g2.FailMail("198.51.100.3", "a@x.test", "0", t0)
	if g2.CheckMail("198.51.100.3", "a@x.test", t0).Blocked {
		t.Fatal("restored tag not deduplicated")
	}
	// ...a new password does.
	g2.FailMail("198.51.100.3", "a@x.test", "new", t0)
	if !g2.CheckMail("198.51.100.3", "a@x.test", t0).Blocked {
		t.Fatal("restored count lost")
	}
	if !g2.CheckMail("172.31.250.1", "b@x.test", t0).Blocked {
		t.Fatal("gateway account block not restored")
	}
}
