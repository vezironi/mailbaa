// Package tlscert manages the shared TLS certificate used by the panel,
// Postfix and Dovecot. The panel is the only writer: it creates a
// self-signed fallback on first start and replaces it with an ACME
// (Let's Encrypt, HTTP-01) certificate when one can be obtained. Postfix and
// Dovecot watch fullchain.pem and reload when it changes.
package tlscert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	FullchainFile = "fullchain.pem"
	PrivkeyFile   = "privkey.pem"

	selfSignedValidity = 90 * 24 * time.Hour
	renewBefore        = 30 * 24 * time.Hour
)

// EnsureSelfSigned makes sure dir holds a usable certificate pair. It writes
// an ECDSA P-256 self-signed certificate for hostname (valid 90 days) when
// the pair is missing, unreadable or mismatched (e.g. a crash between the
// two renames), when the certificate is not valid for hostname, when it has
// expired, or when it is self-signed and within 30 days of expiry. A valid
// CA-issued pair for hostname is never touched: renewing it is the ACME
// manager's job. created reports whether files were
// written.
func EnsureSelfSigned(dir, hostname string, now time.Time) (created bool, err error) {
	if pairUsable(dir, hostname, now) {
		return false, nil
	}
	certPEM, keyPEM, err := selfSigned(hostname, now)
	if err != nil {
		return false, err
	}
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		return false, err
	}
	return true, nil
}

// pairUsable reports whether dir holds a matching pair that EnsureSelfSigned
// should leave alone.
func pairUsable(dir, hostname string, now time.Time) bool {
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, FullchainFile), filepath.Join(dir, PrivkeyFile))
	if err != nil || len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return false
	}
	if leaf.VerifyHostname(hostname) != nil || now.After(leaf.NotAfter) {
		return false
	}
	if isSelfSigned(leaf) && leaf.NotAfter.Sub(now) < renewBefore {
		return false
	}
	return true
}

func selfSigned(hostname string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname},
		DNSNames:              []string{hostname},
		NotBefore:             now.Add(-time.Hour), // tolerate clock skew
		NotAfter:              now.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

// WritePair atomically replaces privkey.pem (0640) and then fullchain.pem
// (0644) in dir. The key goes first because consumers watch fullchain.pem:
// by the time it changes, the matching key is already in place.
func WritePair(dir string, certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("tlscert: refusing to write mismatched pair: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, PrivkeyFile), keyPEM, 0o640); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, FullchainFile), certPEM, 0o644)
}

// writeAtomic writes data to a temp file in the target's directory and
// renames it over the target, so readers never see a partial file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// NeedsRenewal reports whether the leaf (first certificate) in certPEM is
// self-signed or expires within 30 days of now. Unparseable input returns
// (true, err): a broken certificate should be replaced.
func NeedsRenewal(certPEM []byte, now time.Time) (bool, error) {
	cert, err := leafCert(certPEM)
	if err != nil {
		return true, err
	}
	if isSelfSigned(cert) {
		return true, nil
	}
	return cert.NotAfter.Sub(now) < renewBefore, nil
}

// leafCert parses the first CERTIFICATE block of certPEM.
// SelfSignedInDir reports whether dir's fullchain.pem is missing,
// unreadable or self-signed: no certificate a mail client would trust.
func SelfSignedInDir(dir string) bool {
	certPEM, err := os.ReadFile(filepath.Join(dir, FullchainFile))
	if err != nil {
		return true
	}
	leaf, err := leafCert(certPEM)
	return err != nil || isSelfSigned(leaf)
}

func leafCert(certPEM []byte) (*x509.Certificate, error) {
	var block *pem.Block
	rest := certPEM
	for {
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("tlscert: no CERTIFICATE block found")
		}
		if block.Type == "CERTIFICATE" {
			break
		}
	}
	return x509.ParseCertificate(block.Bytes)
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	// CheckSignatureFrom would demand CA basic constraints; verify directly.
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// CertSource serves the certificate pair from dir for tls.Config's
// GetCertificate, reloading it whenever fullchain.pem's mtime or size changes.
// A ServerName with a usable pair under dir/extra/<name>/ (see ExtraManager)
// gets that pair instead.
type CertSource struct {
	dir string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	size    int64
	extra   map[string]cachedPair // by lowercase server name
}

func NewCertSource(dir string) *CertSource { return &CertSource{dir: dir} }

// GetCertificate implements tls.Config.GetCertificate. If a changed pair
// fails to load (e.g. caught between the two renames), the previously loaded
// certificate keeps being served. An extra pair is used only while it
// loads, names the server name and is within its validity period.
func (s *CertSource) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && hello.ServerName != "" {
		if c := s.extraCertificate(hello.ServerName); c != nil {
			return c, nil
		}
	}
	full := filepath.Join(s.dir, FullchainFile)
	fi, err := os.Stat(full)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if s.cert != nil {
			return s.cert, nil
		}
		return nil, err
	}
	if s.cert != nil && fi.ModTime().Equal(s.modTime) && fi.Size() == s.size {
		return s.cert, nil
	}
	c, err := tls.LoadX509KeyPair(full, filepath.Join(s.dir, PrivkeyFile))
	if err != nil {
		if s.cert != nil {
			return s.cert, nil
		}
		return nil, err
	}
	if c.Leaf == nil && len(c.Certificate) > 0 {
		c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
	}
	s.cert, s.modTime, s.size = &c, fi.ModTime(), fi.Size()
	return s.cert, nil
}
