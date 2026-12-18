package tlscert

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-acme/lego/v4/challenge"
)

type nopDNS struct{}

func (nopDNS) Present(_, _, _ string) error { return nil }
func (nopDNS) CleanUp(_, _, _ string) error { return nil }

// fakeCA counts requests and answers none of them usefully.
func fakeCA(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "no", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// In DNS-01 mode without a configured provider (no Cloudflare token chosen)
// no order starts: the CA is never contacted, the self-signed fallback is
// kept so the mail daemons start, and the check counts as done (no hourly
// retry). The reason is logged.
func TestManagerDNSModeWithoutProviderSkipsOrder(t *testing.T) {
	ca, hits := fakeCA(t)
	var logs strings.Builder
	dir := filepath.Join(t.TempDir(), "certs")
	m := &Manager{Dir: dir, Hostname: "mail.example.com", CADirURL: ca.URL,
		DNSProvider: func() (challenge.Provider, error) { return nil, fmt.Errorf("%w: none chosen", ErrNoDNSProvider) },
		Logf:        func(f string, a ...any) { fmt.Fprintf(&logs, f+"\n", a...) }}
	if !m.checkOnce(context.Background()) {
		t.Fatal("checkOnce = false, want true (nothing to retry)")
	}
	if hits.Load() != 0 {
		t.Fatalf("CA contacted %d times", hits.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, FullchainFile)); err != nil {
		t.Fatalf("no fallback certificate: %v", err)
	}
	if !strings.Contains(logs.String(), "none chosen") {
		t.Fatalf("reason not logged:\n%s", logs.String())
	}
}

// In DNS-01 mode the provider is asked before every order (it can change
// at run time) and HTTP-01 is never offered: the challenge handler has no
// token to answer.
func TestManagerDNSModeAsksProvider(t *testing.T) {
	ca, _ := fakeCA(t)
	var asked atomic.Int32
	m := &Manager{Dir: t.TempDir(), Hostname: "mail.example.com", CADirURL: ca.URL,
		DNSProvider: func() (challenge.Provider, error) { asked.Add(1); return nopDNS{}, nil },
		Logf:        func(string, ...any) {}}
	// lego refuses the plain-HTTP test directory: the order got as far as
	// the CA only after the provider was asked.
	if _, _, err := m.Obtain(context.Background(), "mail.example.com"); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("Obtain error = %v, want a directory error", err)
	}
	if asked.Load() != 1 {
		t.Fatalf("provider asked %d times, want 1", asked.Load())
	}
	boom := errors.New("token unreadable")
	m.DNSProvider = func() (challenge.Provider, error) { return nil, boom }
	if _, _, err := m.Obtain(context.Background(), "mail.example.com"); !errors.Is(err, boom) {
		t.Fatalf("Obtain error = %v, want %v", err, boom)
	}
	rec := httptest.NewRecorder()
	m.ChallengeHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/acme-challenge/x", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("challenge handler answered %d", rec.Code)
	}
}

// ExtraManager in DNS-01 mode without a provider skips quietly: no name is
// put into the failure backoff, so choosing a token later takes effect at
// the next check.
func TestExtraSkipsWithoutDNSProvider(t *testing.T) {
	var calls atomic.Int32
	e := &ExtraManager{
		Dir:       filepath.Join(t.TempDir(), ExtraDirName),
		Domains:   func() ([]string, error) { return []string{"example.org"}, nil },
		PublicIPs: func() ([]string, error) { return []string{"203.0.113.5"}, nil },
		Resolver:  fakeResolver{"autoconfig.example.org": {"203.0.113.5"}, "autodiscover.example.org": {"203.0.113.5"}},
		ACME: obtainFunc(func(context.Context, string) ([]byte, []byte, error) {
			calls.Add(1)
			return nil, nil, fmt.Errorf("%w: none chosen", ErrNoDNSProvider)
		}),
		Logf: func(string, ...any) {},
	}
	e.CheckOnce(context.Background())
	if calls.Load() != 1 {
		t.Fatalf("obtain calls = %d, want 1 (stop after the first)", calls.Load())
	}
	if len(e.failed) != 0 {
		t.Fatalf("names in backoff: %v", e.failed)
	}
}

type obtainFunc func(context.Context, string) ([]byte, []byte, error)

func (f obtainFunc) Obtain(ctx context.Context, name string) ([]byte, []byte, error) {
	return f(ctx, name)
}

func TestSelfSignedInDir(t *testing.T) {
	dir := t.TempDir()
	if !SelfSignedInDir(dir) {
		t.Fatal("missing file: want true")
	}
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	if !SelfSignedInDir(dir) {
		t.Fatal("self-signed: want true")
	}
}
