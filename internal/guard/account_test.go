package guard

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

func newGatewayGuard(t *testing.T) *Guard {
	t.Helper()
	ex, _ := ServiceExempt("172.31.250")
	g, err := New(Options{Exempt: ex, Gateway: netip.MustParseAddr("172.31.250.1")})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// Panel logins through the gateway are counted per account too: the
// gateway address is never blocked, but the account is.
func TestReserveAccountThroughGateway(t *testing.T) {
	g := newGatewayGuard(t)
	gw := "172.31.250.1"
	for i := 0; i < 10; i++ {
		tk, ok := g.ReserveAccount(Login, gw, PanelUser, "Admin", g.SecretTag("wrong"+strconv.Itoa(i)), t0)
		if !ok {
			t.Fatalf("attempt %d refused", i)
		}
		tk.Fail()
	}
	if _, ok := g.ReserveAccount(Login, gw, PanelUser, "admin", g.SecretTag("password123"), t0); ok {
		t.Fatal("blocked account still reservable through the gateway")
	}
	// Another account through the gateway, and the same account from a
	// real client address, are unaffected.
	if tk, ok := g.ReserveAccount(Login, gw, PanelUser, "other", g.SecretTag("x"), t0); !ok {
		t.Fatal("other account refused")
	} else {
		tk.Release()
	}
	if tk, ok := g.ReserveAccount(Login, "198.51.100.9", PanelUser, "admin", g.SecretTag("x"), t0); !ok || tk.Delay != 0 {
		t.Fatal("same account from a real address refused or delayed")
	} else {
		tk.Release()
	}
	bl := g.Blocked(t0)
	if len(bl) != 1 || bl[0].Bucket != PanelUser || bl[0].IP != "admin" {
		t.Fatalf("blocked list: %+v", bl)
	}
	if n := g.UnblockClient("ADMIN"); n != 1 {
		t.Fatalf("unblock by login: %d", n)
	}
	if tk, ok := g.ReserveAccount(Login, gw, PanelUser, "admin", g.SecretTag("x"), t0); !ok {
		t.Fatal("still refused after unblock")
	} else {
		tk.Release()
	}
}

// The same wrong password repeated counts once (as for mail).
func TestReserveAccountSamePasswordCountsOnce(t *testing.T) {
	g := newGatewayGuard(t)
	for i := 0; i < 30; i++ {
		tk, ok := g.ReserveAccount(Login, "172.31.250.1", PanelUser, "admin", g.SecretTag("stale"), t0)
		if !ok {
			t.Fatalf("repeat %d refused", i)
		}
		tk.Fail()
	}
}

// /me shares the Gateway bucket with mail: a mail-side block closes /me
// through the gateway and /me failures count towards the mail block.
func TestReserveAccountSharesMailGatewayBucket(t *testing.T) {
	g := newGatewayGuard(t)
	gw := "172.31.250.1"
	for i := 0; i < 10; i++ {
		g.FailMail(gw, "ali@ornek.test", strconv.Itoa(i), t0)
	}
	if _, ok := g.ReserveAccount(Login, gw, Gateway, "ALI@ornek.test", g.SecretTag("pw"), t0); ok {
		t.Fatal("mail-side block did not close /me")
	}
	for i := 0; i < 10; i++ {
		tk, ok := g.ReserveAccount(Login, gw, Gateway, "veli@ornek.test", g.SecretTag("p"+strconv.Itoa(i)), t0)
		if !ok {
			t.Fatalf("attempt %d refused", i)
		}
		tk.Fail()
	}
	if !g.CheckMail(gw, "veli@ornek.test", t0).Blocked {
		t.Fatal("/me failures did not block mail through the gateway")
	}
}

// Reservations are atomic: parallel attempts cannot exceed the threshold.
func TestReserveAccountParallel(t *testing.T) {
	g := newGatewayGuard(t)
	var mu sync.Mutex
	granted := 0
	var wg sync.WaitGroup
	start := make(chan struct{})
	var tickets []*Ticket
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if tk, ok := g.ReserveAccount(Login, "172.31.250.1", PanelUser, "admin", g.SecretTag(strconv.Itoa(i)), t0); ok {
				mu.Lock()
				granted++
				tickets = append(tickets, tk)
				mu.Unlock()
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if granted != Policies[PanelUser].Threshold {
		t.Fatalf("%d parallel attempts granted, want %d", granted, Policies[PanelUser].Threshold)
	}
	for _, tk := range tickets {
		tk.Fail()
	}
	if _, ok := g.ReserveAccount(Login, "172.31.250.1", PanelUser, "admin", g.SecretTag("z"), t0.Add(time.Second)); ok {
		t.Fatal("not blocked after parallel failures")
	}
}

// A released account reservation frees its slot.
func TestReserveAccountRelease(t *testing.T) {
	g := newGatewayGuard(t)
	for i := 0; i < 30; i++ {
		tk, ok := g.ReserveAccount(Login, "172.31.250.1", PanelUser, "admin", g.SecretTag(strconv.Itoa(i)), t0)
		if !ok {
			t.Fatalf("attempt %d refused", i)
		}
		tk.Release()
	}
}
