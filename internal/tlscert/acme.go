package tlscert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

const (
	challengePrefix = "/.well-known/acme-challenge/"
	renewInterval   = 12 * time.Hour
	retryInterval   = time.Hour
)

// ErrNoDNSProvider (possibly wrapped) is what Manager.DNSProvider returns
// when no DNS-01 provider is configured: no order is started and the
// certificate files in Dir are used as they are.
var ErrNoDNSProvider = errors.New("no DNS-01 provider configured")

// Manager obtains and renews the certificate for Hostname via ACME HTTP-01
// or, when DNSProvider is set, DNS-01. HTTP-01 challenges are answered by
// ChallengeHandler, which the caller mounts on its own :80 server; lego
// never binds a port itself.
type Manager struct {
	Dir      string // certificate directory (fullchain.pem, privkey.pem, acme/)
	Hostname string
	Email    string // optional ACME account contact
	Staging  bool   // use the Let's Encrypt staging directory
	// CADirURL overrides the ACME directory (tests); empty = Let's Encrypt.
	CADirURL string
	// DNSProvider, when set, switches every order to DNS-01 (proxy mode:
	// port 80 belongs to another web server, so HTTP-01 cannot reach us).
	// It is asked before each order, so a changed setting takes effect at
	// the next one; ErrNoDNSProvider skips the order without an error.
	DNSProvider func() (challenge.Provider, error)

	// Logf reports renewal outcomes; defaults to log.Printf.
	Logf func(format string, args ...any)

	mu     sync.Mutex
	tokens map[string]string // token -> key authorization

	obtainMu sync.Mutex // one ACME order at a time (also guards account.key creation)

	nudgeOnce sync.Once
	nudge     chan struct{} // buffered (1): a check is wanted now
}

func (m *Manager) nudgeChan() chan struct{} {
	m.nudgeOnce.Do(func() { m.nudge = make(chan struct{}, 1) })
	return m.nudge
}

// Nudge asks Run for a check now (the DNS-01 token setting changed). It
// never blocks; safe on a nil manager.
func (m *Manager) Nudge() {
	if m == nil {
		return
	}
	select {
	case m.nudgeChan() <- struct{}{}:
	default:
	}
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// ChallengeHandler answers GET /.well-known/acme-challenge/<token> with the
// key authorization of a pending challenge, 404 otherwise.
func (m *Manager) ChallengeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.URL.Path, challengePrefix)
		if !ok || token == "" {
			http.NotFound(w, r)
			return
		}
		m.mu.Lock()
		keyAuth, found := m.tokens[token]
		m.mu.Unlock()
		if !found {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(keyAuth))
	})
}

// httpProvider implements lego's challenge.Provider on the Manager's
// in-memory token map.
type httpProvider struct{ m *Manager }

func (m *Manager) provider() httpProvider { return httpProvider{m} }

func (p httpProvider) Present(_, token, keyAuth string) error {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	if p.m.tokens == nil {
		p.m.tokens = make(map[string]string)
	}
	p.m.tokens[token] = keyAuth
	return nil
}

func (p httpProvider) CleanUp(_, token, _ string) error {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	delete(p.m.tokens, token)
	return nil
}

// Run checks the certificate at start and every 12 hours (1 hour after a
// failed attempt). Each check first repairs the self-signed fallback if
// needed (EnsureSelfSigned), then obtains a new certificate when
// renewalDue says so. Failures are logged and leave the existing files
// untouched. A Nudge starts the next check at once. Run returns when ctx is
// cancelled.
func (m *Manager) Run(ctx context.Context) {
	nudge := m.nudgeChan()
	for {
		select {
		case <-nudge:
		default:
		}
		wait := renewInterval
		if !m.checkOnce(ctx) {
			wait = retryInterval
		}
		t := time.NewTimer(wait)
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

// checkOnce reports false when an ACME attempt was needed and failed.
func (m *Manager) checkOnce(ctx context.Context) bool {
	if created, err := EnsureSelfSigned(m.Dir, m.Hostname, time.Now()); err != nil {
		m.logf("tls: self-signed fallback for %s failed: %v", m.Hostname, err)
	} else if created {
		m.logf("tls: wrote self-signed fallback certificate for %s", m.Hostname)
	}
	certPEM, err := os.ReadFile(filepath.Join(m.Dir, FullchainFile))
	if err == nil && !renewalDue(certPEM, m.Hostname, time.Now()) {
		return true
	}
	if err := m.ObtainHTTP01(ctx); errors.Is(err, ErrNoDNSProvider) {
		m.logf("tls: %v; using the certificate files in %s as they are (self-signed until a certificate is placed there or a Cloudflare token is chosen in Settings)", err, m.Dir)
		return true
	} else if err != nil {
		m.logf("acme: obtaining certificate for %s failed (retry in %v): %v", m.Hostname, retryInterval, err)
		return false
	}
	m.logf("acme: certificate for %s obtained", m.Hostname)
	return true
}

// ObtainHTTP01 obtains a certificate for Hostname (over DNS-01 when
// DNSProvider is set) and writes it with WritePair.
func (m *Manager) ObtainHTTP01(ctx context.Context) error {
	certPEM, keyPEM, err := m.Obtain(ctx, m.Hostname)
	if err != nil {
		return err
	}
	return WritePair(m.Dir, certPEM, keyPEM)
}

// Obtain registers (or reuses) the ACME account and obtains a certificate
// for name over HTTP-01, answered by ChallengeHandler, or over DNS-01 with
// the provider DNSProvider returns (asked first: ErrNoDNSProvider never
// contacts the CA). It implements
// Obtainer, so ExtraManager shares this account and challenge handler.
// Orders run one at a time. lego's calls are not context-aware; ctx is only
// checked before starting.
func (m *Manager) Obtain(ctx context.Context, name string) (certPEM, keyPEM []byte, err error) {
	m.obtainMu.Lock()
	defer m.obtainMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var dns challenge.Provider
	if m.DNSProvider != nil {
		p, err := m.DNSProvider()
		if err != nil {
			return nil, nil, err
		}
		if p == nil {
			return nil, nil, ErrNoDNSProvider
		}
		dns = p
	}
	key, err := m.accountKey()
	if err != nil {
		return nil, nil, err
	}
	user := &acmeUser{email: m.Email, key: key}
	cfg := lego.NewConfig(user)
	if m.Staging {
		cfg.CADirURL = lego.LEDirectoryStaging
	}
	if m.CADirURL != "" {
		cfg.CADirURL = m.CADirURL
	}
	cfg.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, err
	}
	if dns != nil {
		// lego creates and removes the _acme-challenge TXT record itself.
		if err := client.Challenge.SetDNS01Provider(dns); err != nil {
			return nil, nil, err
		}
	} else if err := client.Challenge.SetHTTP01Provider(m.provider()); err != nil {
		return nil, nil, err
	}
	// The account key is persistent, so the account registered on the first
	// run is looked up again instead of creating a new one.
	reg, err := client.Registration.ResolveAccountByKey()
	if err != nil {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("acme registration: %w", err)
		}
	}
	user.reg = reg
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{name},
		Bundle:  true,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err := tls.X509KeyPair(res.Certificate, res.PrivateKey); err != nil {
		return nil, nil, fmt.Errorf("acme returned an unusable pair: %w", err)
	}
	return res.Certificate, res.PrivateKey, nil
}

var _ Obtainer = (*Manager)(nil)

// accountKey loads <Dir>/acme/account.key, creating it (0600) if missing.
func (m *Manager) accountKey() (crypto.PrivateKey, error) {
	dir := filepath.Join(m.Dir, "acme")
	path := filepath.Join(dir, "account.key")
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("acme: account.key is not PEM")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

type acmeUser struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *acmeUser) GetEmail() string                        { return u.email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// renewalDue decides whether checkOnce must obtain a new certificate: when
// NeedsRenewal says so (unparseable, self-signed, expiring) or when the leaf
// is not valid for hostname (e.g. the hostname was changed).
func renewalDue(certPEM []byte, hostname string, now time.Time) bool {
	need, err := NeedsRenewal(certPEM, now)
	if err != nil || need {
		return true
	}
	leaf, err := leafCert(certPEM)
	return err != nil || leaf.VerifyHostname(hostname) != nil
}
