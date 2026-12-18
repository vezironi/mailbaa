package tlscert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func leafName(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	if c == nil || c.Leaf == nil {
		t.Fatalf("no leaf in %+v", c)
	}
	return c.Leaf.DNSNames[0]
}

func TestCertSourceSNI(t *testing.T) {
	dir := t.TempDir()
	mainCert, mainKey := caSignedPairFor(t, "mail.example.com", time.Now().Add(80*24*time.Hour))
	if err := WritePair(dir, mainCert, mainKey); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "extra")
	for name, notAfter := range map[string]time.Time{
		"autoconfig.ornek.com":   time.Now().Add(80 * 24 * time.Hour),
		"autodiscover.eski.com":  time.Now().Add(-time.Hour), // expired
		"autodiscover.ornek.com": time.Now().Add(80 * 24 * time.Hour),
	} {
		c, k := caSignedPairFor(t, name, notAfter)
		if err := WritePair(filepath.Join(extra, name), c, k); err != nil {
			t.Fatal(err)
		}
	}
	// A pair whose certificate does not name the directory it sits in.
	c, k := caSignedPairFor(t, "autoconfig.baska.com", time.Now().Add(80*24*time.Hour))
	if err := WritePair(filepath.Join(extra, "autoconfig.yanlis.com"), c, k); err != nil {
		t.Fatal(err)
	}

	src := NewCertSource(dir)
	get := func(sni string) string {
		c, err := src.GetCertificate(&tls.ClientHelloInfo{ServerName: sni})
		if err != nil {
			t.Fatalf("%q: %v", sni, err)
		}
		return leafName(t, c)
	}
	for sni, want := range map[string]string{
		"autoconfig.ornek.com":       "autoconfig.ornek.com",
		"AutoConfig.Ornek.COM":       "autoconfig.ornek.com",
		"autodiscover.ornek.com":     "autodiscover.ornek.com",
		"autodiscover.eski.com":      "mail.example.com", // expired → main
		"autoconfig.yanlis.com":      "mail.example.com", // name mismatch → main
		"autoconfig.yok.com":         "mail.example.com", // no pair
		"mail.example.com":           "mail.example.com",
		"":                           "mail.example.com",
		"autoconfig.ornek.com/../..": "mail.example.com",
		"..":                         "mail.example.com",
		"other.ornek.com":            "mail.example.com",
	} {
		if got := get(sni); got != want {
			t.Errorf("SNI %q → %s, want %s", sni, got, want)
		}
	}
	if c, err := src.GetCertificate(nil); err != nil || leafName(t, c) != "mail.example.com" {
		t.Fatalf("nil hello: %v", err)
	}
	// Cached per name: the same pointer while the file is unchanged.
	a, _ := src.GetCertificate(&tls.ClientHelloInfo{ServerName: "autoconfig.ornek.com"})
	b, _ := src.GetCertificate(&tls.ClientHelloInfo{ServerName: "autoconfig.ornek.com"})
	if a != b {
		t.Error("extra certificate not cached")
	}
	// Replaced pair is picked up.
	nc, nk := caSignedPairFor(t, "autoconfig.ornek.com", time.Now().Add(85*24*time.Hour))
	if err := WritePair(filepath.Join(extra, "autoconfig.ornek.com"), nc, nk); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	os.Chtimes(filepath.Join(extra, "autoconfig.ornek.com", FullchainFile), future, future)
	if c, _ := src.GetCertificate(&tls.ClientHelloInfo{ServerName: "autoconfig.ornek.com"}); c == a {
		t.Error("replaced extra pair not reloaded")
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	if ips, ok := f[name]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

type fakeACME struct {
	t     *testing.T
	mu    sync.Mutex
	calls []string
	fail  map[string]bool
}

func (f *fakeACME) Obtain(_ context.Context, name string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	if f.fail[name] {
		return nil, nil, errors.New("acme: rate limited")
	}
	c, k := caSignedPairFor(f.t, name, testNow.Add(80*24*time.Hour))
	return c, k, nil
}

func (f *fakeACME) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

func newExtra(t *testing.T, acme *fakeACME, now *time.Time, ips []string) (*ExtraManager, *strings.Builder) {
	var logs strings.Builder
	var mu sync.Mutex
	e := &ExtraManager{
		Dir:       filepath.Join(t.TempDir(), "extra"),
		Domains:   func() ([]string, error) { return []string{"ornek.com", "takma.com"}, nil },
		PublicIPs: func() ([]string, error) { return ips, nil },
		Resolver: fakeResolver{
			"autoconfig.ornek.com":   {"203.0.113.5"},
			"autodiscover.ornek.com": {"198.51.100.9"}, // elsewhere
			"autoconfig.takma.com":   {"2001:db8::0:1"},
		},
		ACME: acme,
		Now:  func() time.Time { return *now },
		Logf: func(f string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintf(&logs, f+"\n", a...)
		},
	}
	return e, &logs
}

func TestExtraNamesOnlyResolvable(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, _ := newExtra(t, acme, &now, []string{"203.0.113.5", "2001:db8::1"})
	want := []string{"autoconfig.ornek.com", "autoconfig.takma.com", "autodiscover.ornek.com", "autodiscover.takma.com"}
	if got := e.Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Names = %v, want %v", got, want)
	}
	e.CheckOnce(context.Background())
	if got := acme.take(); !reflect.DeepEqual(got, []string{"autoconfig.ornek.com", "autoconfig.takma.com"}) {
		t.Fatalf("obtained %v", got)
	}
	for _, name := range []string{"autoconfig.ornek.com", "autoconfig.takma.com"} {
		if _, err := tls.LoadX509KeyPair(filepath.Join(e.Dir, name, FullchainFile), filepath.Join(e.Dir, name, PrivkeyFile)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if runtime.GOOS != "windows" {
			fi, _ := os.Stat(filepath.Join(e.Dir, name))
			if fi.Mode().Perm() != 0o750 {
				t.Errorf("%s dir mode %v", name, fi.Mode().Perm())
			}
		}
	}
	if _, err := os.Stat(filepath.Join(e.Dir, "autodiscover.ornek.com")); !os.IsNotExist(err) {
		t.Errorf("unresolvable name got a directory: %v", err)
	}
	// Valid certificates are not requested again.
	now = now.Add(12 * time.Hour)
	e.CheckOnce(context.Background())
	if got := acme.take(); len(got) != 0 {
		t.Fatalf("re-obtained %v", got)
	}
	// Within 30 days of expiry they are renewed.
	now = testNow.Add(60 * 24 * time.Hour)
	e.CheckOnce(context.Background())
	if got := acme.take(); len(got) != 2 {
		t.Fatalf("renewal obtained %v", got)
	}
}

func TestExtraFailureBackoff(t *testing.T) {
	acme := &fakeACME{t: t, fail: map[string]bool{"autoconfig.ornek.com": true}}
	now := testNow
	e, logs := newExtra(t, acme, &now, []string{"203.0.113.5", "2001:db8::1"})
	e.CheckOnce(context.Background())
	// The failure does not stop the other name.
	if got := acme.take(); !reflect.DeepEqual(got, []string{"autoconfig.ornek.com", "autoconfig.takma.com"}) {
		t.Fatalf("obtained %v", got)
	}
	if !strings.Contains(logs.String(), "autoconfig.ornek.com") || !strings.Contains(logs.String(), "rate limited") {
		t.Errorf("failure not logged: %s", logs.String())
	}
	now = now.Add(5 * time.Hour)
	e.CheckOnce(context.Background())
	if got := acme.take(); len(got) != 0 {
		t.Fatalf("retried within 6h: %v", got)
	}
	now = now.Add(time.Hour + time.Minute)
	acme.fail = nil
	e.CheckOnce(context.Background())
	if got := acme.take(); !reflect.DeepEqual(got, []string{"autoconfig.ornek.com"}) {
		t.Fatalf("after 6h obtained %v", got)
	}
}

func TestExtraNoPublicIPs(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, logs := newExtra(t, acme, &now, nil)
	e.CheckOnce(context.Background())
	if got := acme.take(); len(got) != 0 {
		t.Fatalf("obtained %v without public IPs", got)
	}
	if !strings.Contains(logs.String(), "public IP") {
		t.Errorf("no log line: %q", logs.String())
	}
}

func TestExtraPrunesStaleNames(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, _ := newExtra(t, acme, &now, []string{"203.0.113.5"})
	certsDir := filepath.Dir(e.Dir)
	mc, mk := caSignedPairFor(t, "mail.example.com", time.Now().Add(80*24*time.Hour))
	if err := WritePair(certsDir, mc, mk); err != nil {
		t.Fatal(err)
	}
	src := NewCertSource(certsDir)
	e.Source = src
	sc, sk := caSignedPairFor(t, "autoconfig.eski.com", time.Now().Add(80*24*time.Hour))
	if err := WritePair(filepath.Join(e.Dir, "autoconfig.eski.com"), sc, sk); err != nil {
		t.Fatal(err)
	}
	if c, _ := src.GetCertificate(&tls.ClientHelloInfo{ServerName: "autoconfig.eski.com"}); leafName(t, c) != "autoconfig.eski.com" {
		t.Fatal("setup: stale pair not served")
	}
	// Directories that are not extra names are never touched.
	if err := os.MkdirAll(filepath.Join(e.Dir, "notes"), 0o750); err != nil {
		t.Fatal(err)
	}
	e.CheckOnce(context.Background())
	if _, err := os.Stat(filepath.Join(e.Dir, "autoconfig.eski.com")); !os.IsNotExist(err) {
		t.Fatalf("stale name not pruned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.Dir, "notes")); err != nil {
		t.Fatalf("unrelated dir removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.Dir, "autoconfig.ornek.com")); err != nil {
		t.Fatalf("current name removed: %v", err)
	}
	src.mu.Lock()
	_, cached := src.extra["autoconfig.eski.com"]
	src.mu.Unlock()
	if cached {
		t.Error("pruned name still cached")
	}
	if c, _ := src.GetCertificate(&tls.ClientHelloInfo{ServerName: "autoconfig.eski.com"}); leafName(t, c) != "mail.example.com" {
		t.Error("pruned name still served")
	}

	// A failing domain listing must not prune anything.
	e.Domains = func() ([]string, error) { return nil, errors.New("db locked") }
	e.CheckOnce(context.Background())
	if _, err := os.Stat(filepath.Join(e.Dir, "autoconfig.ornek.com")); err != nil {
		t.Fatalf("pruned on listing error: %v", err)
	}
}

func TestExtraOrderCapPerRun(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, _ := newExtra(t, acme, &now, []string{"203.0.113.5"})
	var domains []string
	res := fakeResolver{}
	for i := range 30 {
		d := fmt.Sprintf("d%02d.com", i)
		domains = append(domains, d)
		res["autoconfig."+d] = []string{"203.0.113.5"}
		res["autodiscover."+d] = []string{"203.0.113.5"}
	}
	e.Domains = func() ([]string, error) { return domains, nil }
	e.Resolver = res
	e.CheckOnce(context.Background())
	if got := len(acme.take()); got != 50 {
		t.Fatalf("first run ordered %d, want 50", got)
	}
	e.CheckOnce(context.Background())
	if got := len(acme.take()); got != 10 {
		t.Fatalf("second run ordered %d, want 10", got)
	}
}

func TestExtraRequiresAllAddressesOurs(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, _ := newExtra(t, acme, &now, []string{"203.0.113.5"})
	e.Domains = func() ([]string, error) { return []string{"ornek.com"}, nil }
	e.Resolver = fakeResolver{
		"autoconfig.ornek.com":   {"203.0.113.5", "198.51.100.9"}, // partly elsewhere
		"autodiscover.ornek.com": {"203.0.113.5"},
	}
	e.CheckOnce(context.Background())
	if got := acme.take(); !reflect.DeepEqual(got, []string{"autodiscover.ornek.com"}) {
		t.Fatalf("obtained %v", got)
	}
}

func TestExtraNudgeTriggersCheck(t *testing.T) {
	acme := &fakeACME{t: t}
	now := testNow
	e, _ := newExtra(t, acme, &now, []string{"203.0.113.5"})
	var mu sync.Mutex
	var domains []string
	e.Domains = func() ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), domains...), nil
	}
	e.Resolver = fakeResolver{"autoconfig.ornek.com": {"203.0.113.5"}}
	checked := make(chan struct{}, 10)
	e.afterCheck = func() { checked <- struct{}{} }
	var nilManager *ExtraManager
	nilManager.Nudge() // nil-safe

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	wait := func(what string) {
		t.Helper()
		select {
		case <-checked:
		case <-time.After(5 * time.Second):
			t.Fatalf("no check %s", what)
		}
	}
	wait("at start")
	if got := acme.take(); len(got) != 0 {
		t.Fatalf("obtained %v without domains", got)
	}
	// A new domain: without a nudge the next check is 12 hours away.
	mu.Lock()
	domains = []string{"ornek.com"}
	mu.Unlock()
	e.Nudge()
	e.Nudge() // a second nudge while one is pending never blocks
	wait("after nudge")
	if got := acme.take(); !reflect.DeepEqual(got, []string{"autoconfig.ornek.com"}) {
		t.Fatalf("after nudge obtained %v", got)
	}
	cancel()
	<-done
}
