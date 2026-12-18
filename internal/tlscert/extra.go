package tlscert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ExtraDirName is the subdirectory of the certificate directory that holds
// one pair per client auto-configuration name (<certs-dir>/extra/<name>/).
// Only the panel serves these; Postfix and Dovecot keep using the main pair.
const ExtraDirName = "extra"

const (
	extraCheckInterval = 12 * time.Hour
	extraFailBackoff   = 6 * time.Hour
	extraLookupTimeout = 5 * time.Second
	// extraMaxOrders caps the ACME orders of one check; the rest wait for
	// the next check (Let's Encrypt allows 300 new orders per 3 hours).
	extraMaxOrders = 50
)

// Obtainer gets a certificate for one name (ACME HTTP-01 in production).
type Obtainer interface {
	Obtain(ctx context.Context, name string) (certPEM, keyPEM []byte, err error)
}

// HostResolver is the lookup ExtraManager needs; *net.Resolver and
// dnscheck.Resolver satisfy it.
type HostResolver interface {
	LookupHost(ctx context.Context, name string) ([]string, error)
}

// ExtraManager keeps a certificate for autoconfig.<d> and autodiscover.<d>
// of every hosted domain. A name is only requested once all its addresses
// are the server's public IPs, so domains whose DNS is not set up yet never
// cost an ACME order. At most 50 orders run per check. After a failed order the name waits 6 hours, which
// keeps a broken name well below Let's Encrypt's failed-validation limit.
type ExtraManager struct {
	Dir       string                   // <certs-dir>/extra
	Domains   func() ([]string, error) // hosted domains, punycode
	PublicIPs func() ([]string, error) // the server's public addresses
	Resolver  HostResolver
	ACME      Obtainer
	Logf      func(format string, args ...any) // defaults to log.Printf
	Now       func() time.Time                 // defaults to time.Now
	// Source, when set, forgets the cached pairs of pruned names.
	Source *CertSource

	mu     sync.Mutex
	failed map[string]time.Time // name -> time of the last failed order

	nudgeOnce sync.Once
	nudge     chan struct{} // buffered (1): a check is wanted now
	// afterCheck, when set (tests), runs after every check of Run.
	afterCheck func()
}

func (e *ExtraManager) nudgeChan() chan struct{} {
	e.nudgeOnce.Do(func() { e.nudge = make(chan struct{}, 1) })
	return e.nudge
}

// Nudge asks Run for a check now (a domain or its DNS changed) instead of
// at the next 12-hour tick. It never blocks; nudges that arrive while one
// is pending are merged. Backoff, the order cap and the DNS check still
// apply. Safe on a nil manager (ACME off).
func (e *ExtraManager) Nudge() {
	if e == nil {
		return
	}
	select {
	case e.nudgeChan() <- struct{}{}:
	default:
	}
}

func (e *ExtraManager) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (e *ExtraManager) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Names returns the sorted auto-configuration names of every hosted domain
// (nil, logged, when the domains cannot be listed).
func (e *ExtraManager) Names() []string {
	names, err := e.names()
	if err != nil {
		e.logf("tls: listing domains for extra certificates failed: %v", err)
	}
	return names
}

func (e *ExtraManager) names() ([]string, error) {
	domains, err := e.Domains()
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		for _, p := range []string{"autoconfig.", "autodiscover."} {
			if n := p + d; validExtraName(n) {
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// prune removes the pairs of extra names that are no longer wanted. Only
// directories named like an extra name are considered.
func (e *ExtraManager) prune(keep []string) {
	want := make(map[string]bool, len(keep))
	for _, n := range keep {
		want[n] = true
	}
	entries, err := os.ReadDir(e.Dir)
	if err != nil {
		return // missing directory: nothing to prune
	}
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() || !validExtraName(name) || want[name] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(e.Dir, name)); err != nil {
			e.logf("tls: removing stale certificate for %s failed: %v", name, err)
			continue
		}
		if e.Source != nil {
			e.Source.forgetExtra(name)
		}
		e.mu.Lock()
		delete(e.failed, name)
		e.mu.Unlock()
		e.logf("tls: removed certificate for %s (domain no longer hosted)", name)
	}
}

// Run checks at start, every 12 hours and after each Nudge until ctx is
// cancelled.
func (e *ExtraManager) Run(ctx context.Context) {
	nudge := e.nudgeChan()
	for {
		// This check covers any nudge already pending.
		select {
		case <-nudge:
		default:
		}
		e.CheckOnce(ctx)
		if e.afterCheck != nil {
			e.afterCheck()
		}
		t := time.NewTimer(extraCheckInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-nudge:
			t.Stop()
		}
	}
}

// CheckOnce prunes the pairs of names no longer hosted, then obtains, one
// name at a time and at most 50 per call, every missing or expiring
// certificate whose name points at this server. Failures are logged per name
// and never stop the others.
func (e *ExtraManager) CheckOnce(ctx context.Context) {
	names, err := e.names()
	if err != nil {
		// Never prune on a failed listing: it would drop every certificate.
		e.logf("tls: listing domains for extra certificates failed: %v", err)
		return
	}
	e.prune(names)
	if len(names) == 0 {
		return
	}
	ips, err := e.PublicIPs()
	if err != nil {
		e.logf("tls: reading public IPs failed: %v", err)
		return
	}
	pubs := map[string]bool{}
	for _, s := range ips {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			pubs[ip.String()] = true
		}
	}
	if len(pubs) == 0 {
		e.logf("tls: no public IP configured; skipping autoconfig/autodiscover certificates")
		return
	}
	orders := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return
		}
		if orders >= extraMaxOrders {
			e.logf("tls: %d certificate orders this check; the rest wait for the next check", orders)
			return
		}
		now := e.now()
		dir := filepath.Join(e.Dir, name)
		if certPEM, err := os.ReadFile(filepath.Join(dir, FullchainFile)); err == nil && !renewalDue(certPEM, name, now) {
			continue
		}
		e.mu.Lock()
		last, failed := e.failed[name]
		e.mu.Unlock()
		if failed && now.Sub(last) < extraFailBackoff {
			continue
		}
		if !e.pointsHere(ctx, name, pubs) {
			continue
		}
		orders++
		if err := e.obtain(ctx, name, dir); errors.Is(err, ErrNoDNSProvider) {
			// DNS-01 mode without a token: nothing to do until one is chosen;
			// no backoff, so the next check (or a Nudge) tries again.
			return
		} else if err != nil {
			e.mu.Lock()
			if e.failed == nil {
				e.failed = map[string]time.Time{}
			}
			e.failed[name] = now
			e.mu.Unlock()
			e.logf("acme: certificate for %s failed (next try in %v): %v", name, extraFailBackoff, err)
			continue
		}
		e.mu.Lock()
		delete(e.failed, name)
		e.mu.Unlock()
		e.logf("acme: certificate for %s obtained", name)
	}
}

// pointsHere reports whether name resolves, and resolves only, to public IPs
// of this server: an address elsewhere could fail HTTP-01 validation.
func (e *ExtraManager) pointsHere(ctx context.Context, name string, pubs map[string]bool) bool {
	lctx, cancel := context.WithTimeout(ctx, extraLookupTimeout)
	defer cancel()
	addrs, err := e.Resolver.LookupHost(lctx, name)
	if err != nil {
		return false
	}
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip == nil || !pubs[ip.String()] {
			return false
		}
	}
	return true
}

func (e *ExtraManager) obtain(ctx context.Context, name, dir string) error {
	certPEM, keyPEM, err := e.ACME.Obtain(ctx, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return WritePair(dir, certPEM, keyPEM)
}

// validExtraName accepts autoconfig./autodiscover. names made of lowercase
// LDH labels only, so a TLS ServerName can never escape the extra directory.
func validExtraName(name string) bool {
	rest, ok := strings.CutPrefix(name, "autoconfig.")
	if !ok {
		if rest, ok = strings.CutPrefix(name, "autodiscover."); !ok {
			return false
		}
	}
	if len(name) > 253 || !strings.Contains(rest, ".") {
		return false
	}
	for _, label := range strings.Split(rest, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// forgetExtra drops a cached extra pair.
func (s *CertSource) forgetExtra(name string) {
	s.mu.Lock()
	delete(s.extra, name)
	s.mu.Unlock()
}

// cachedPair is a loaded pair and the fullchain.pem stat it was loaded from.
type cachedPair struct {
	cert    *tls.Certificate
	modTime time.Time
	size    int64
}

// extraCertificate returns the usable extra pair for serverName, or nil.
// Only names that load successfully are cached, so random SNI values cannot
// grow the cache.
func (s *CertSource) extraCertificate(serverName string) *tls.Certificate {
	name := strings.ToLower(strings.TrimSuffix(serverName, "."))
	if !validExtraName(name) {
		return nil
	}
	dir := filepath.Join(s.dir, ExtraDirName, name)
	full := filepath.Join(dir, FullchainFile)
	fi, err := os.Stat(full)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	cp, ok := s.extra[name]
	s.mu.Unlock()
	if !ok || !fi.ModTime().Equal(cp.modTime) || fi.Size() != cp.size {
		c, err := tls.LoadX509KeyPair(full, filepath.Join(dir, PrivkeyFile))
		if err != nil || len(c.Certificate) == 0 {
			return nil
		}
		if c.Leaf == nil {
			if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
				return nil
			}
		}
		if c.Leaf.VerifyHostname(name) != nil {
			return nil
		}
		cp = cachedPair{cert: &c, modTime: fi.ModTime(), size: fi.Size()}
		s.mu.Lock()
		if s.extra == nil {
			s.extra = map[string]cachedPair{}
		}
		s.extra[name] = cp
		s.mu.Unlock()
	}
	if now := time.Now(); now.After(cp.cert.Leaf.NotAfter) || now.Before(cp.cert.Leaf.NotBefore) {
		return nil
	}
	return cp.cert
}
