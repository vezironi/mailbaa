package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func TestEnsureSelfSignedCreates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("created = false, want true")
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")); err != nil {
		t.Fatalf("key pair does not load: %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cert := parseLeaf(t, certPEM)
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "mail.example.com" {
		t.Errorf("DNSNames = %v", cert.DNSNames)
	}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Errorf("public key type %T, want ECDSA", cert.PublicKey)
	}
	if got := cert.NotAfter.Sub(testNow); got < 89*24*time.Hour || got > 91*24*time.Hour {
		t.Errorf("validity from now = %v, want ~90 days", got)
	}
	if !cert.NotBefore.Before(testNow) {
		t.Errorf("NotBefore %v not before now", cert.NotBefore)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{"privkey.pem": 0o640, "fullchain.pem": 0o644} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != want {
				t.Errorf("%s mode = %v, want %v", name, fi.Mode().Perm(), want)
			}
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("dir has %d entries, want 2 (no temp leftovers)", len(entries))
	}
}

func TestEnsureSelfSignedKeepsExisting(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(dir, "fullchain.pem")
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(full, old, old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(full)
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("created = true for existing cert")
	}
	fi, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(old) {
		t.Errorf("mtime changed: %v -> %v", old, fi.ModTime())
	}
	after, _ := os.ReadFile(full)
	if string(before) != string(after) {
		t.Error("content changed")
	}
}

func TestEnsureSelfSignedRegeneratesMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash between the two renames: a new key next to the old cert.
	_, otherKey := selfSignedPEM(t, "mail.example.com")
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), otherKey, 0o640); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("mismatched pair not regenerated")
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")); err != nil {
		t.Fatalf("pair still broken: %v", err)
	}
}

func TestEnsureSelfSignedRegeneratesMissingKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil || !created {
		t.Fatalf("got (%v, %v), want (true, nil)", created, err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")); err != nil {
		t.Fatalf("pair still broken: %v", err)
	}
}

func TestEnsureSelfSignedRegeneratesExpiringSelfSigned(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	later := testNow.Add(70 * 24 * time.Hour) // 20 days left
	created, err := EnsureSelfSigned(dir, "mail.example.com", later)
	if err != nil || !created {
		t.Fatalf("got (%v, %v), want (true, nil)", created, err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if got := parseLeaf(t, certPEM).NotAfter; got.Sub(later) < 89*24*time.Hour {
		t.Errorf("NotAfter %v not ~90 days after %v", got, later)
	}
	// Expired fallback is replaced too.
	expired := later.Add(200 * 24 * time.Hour)
	if created, err := EnsureSelfSigned(dir, "mail.example.com", expired); err != nil || !created {
		t.Fatalf("expired: got (%v, %v), want (true, nil)", created, err)
	}
}

func TestEnsureSelfSignedKeepsCAIssued(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := caSignedPair(t, testNow.Add(20*24*time.Hour))
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil || created {
		t.Fatalf("got (%v, %v), want (false, nil): CA-issued pair is ACME's job", created, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(certPEM) {
		t.Error("CA-issued cert was replaced")
	}
}

func TestEnsureSelfSignedRegeneratesSelfSignedOtherHost(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "other.example.com", testNow)
	if err != nil || !created {
		t.Fatalf("got (%v, %v), want (true, nil)", created, err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err := parseLeaf(t, certPEM).VerifyHostname("other.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureSelfSignedReplacesCAIssuedOtherHost(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := caSignedPairFor(t, "old.example.com", testNow.Add(60*24*time.Hour))
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil || !created {
		t.Fatalf("got (%v, %v), want (true, nil): wrong-hostname cert must be replaced", created, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	leaf := parseLeaf(t, after)
	if !isSelfSigned(leaf) || leaf.VerifyHostname("mail.example.com") != nil {
		t.Fatalf("not a self-signed cert for mail.example.com: %v", leaf.DNSNames)
	}
}

func TestEnsureSelfSignedReplacesExpiredCAIssued(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := caSignedPair(t, testNow.Add(-24*time.Hour))
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil || !created {
		t.Fatalf("got (%v, %v), want (true, nil): expired cert must be replaced", created, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if leaf := parseLeaf(t, after); !isSelfSigned(leaf) || !testNow.Before(leaf.NotAfter) {
		t.Fatal("expired CA cert not replaced by a valid self-signed one")
	}
}

func TestEnsureSelfSignedKeepsValidCAIssued(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := caSignedPair(t, testNow.Add(60*24*time.Hour))
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	created, err := EnsureSelfSigned(dir, "mail.example.com", testNow)
	if err != nil || created {
		t.Fatalf("got (%v, %v), want (false, nil)", created, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(certPEM) {
		t.Error("valid CA-issued cert was replaced")
	}
}

func TestRenewalDue(t *testing.T) {
	right := caSignedPEM(t, testNow.Add(60*24*time.Hour))
	other, _ := caSignedPairFor(t, "old.example.com", testNow.Add(60*24*time.Hour))
	expiring := caSignedPEM(t, testNow.Add(20*24*time.Hour))
	for _, tc := range []struct {
		name string
		pem  []byte
		want bool
	}{
		{"valid, right hostname", right, false},
		{"valid, other hostname", other, true},
		{"expiring", expiring, true},
		{"garbage", []byte("x"), true},
	} {
		if got := renewalDue(tc.pem, "mail.example.com", testNow); got != tc.want {
			t.Errorf("%s: renewalDue = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNeedsRenewalSelfSigned(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "mail.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	need, err := NeedsRenewal(certPEM, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !need {
		t.Error("self-signed cert: NeedsRenewal = false, want true")
	}
}

func TestNeedsRenewalFresh(t *testing.T) {
	certPEM := caSignedPEM(t, testNow.Add(60*24*time.Hour))
	need, err := NeedsRenewal(certPEM, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if need {
		t.Error("60 days left: NeedsRenewal = true, want false")
	}
}

func TestNeedsRenewalExpiring(t *testing.T) {
	certPEM := caSignedPEM(t, testNow.Add(20*24*time.Hour))
	need, err := NeedsRenewal(certPEM, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !need {
		t.Error("20 days left: NeedsRenewal = false, want true")
	}
}

func TestNeedsRenewalGarbage(t *testing.T) {
	need, err := NeedsRenewal([]byte("not a cert"), testNow)
	if err == nil || !need {
		t.Errorf("got (%v, %v), want (true, error)", need, err)
	}
}

func TestChallengeHandler(t *testing.T) {
	m := &Manager{}
	p := m.provider()
	if err := p.Present("mail.example.com", "tok123", "tok123.keyauth"); err != nil {
		t.Fatal(err)
	}
	h := m.ChallengeHandler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "tok123.keyauth" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/unknown", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown token: got %d, want 404", rec.Code)
	}

	if err := p.CleanUp("mail.example.com", "tok123", "tok123.keyauth"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok123", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("after cleanup: got %d, want 404", rec.Code)
	}
}

func TestWritePairAndCertSource(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, "a.example.com", testNow); err != nil {
		t.Fatal(err)
	}
	src := NewCertSource(dir)
	c1, err := src.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	c1again, _ := src.GetCertificate(nil)
	if c1 != c1again {
		t.Error("certificate not cached when file unchanged")
	}

	// Replace the pair with a new one and bump mtime; source must reload.
	certPEM, keyPEM := selfSignedPEM(t, "b.example.com")
	if err := WritePair(dir, certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "fullchain.pem"), future, future); err != nil {
		t.Fatal(err)
	}
	c2, err := src.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Leaf == nil || c2.Leaf.DNSNames[0] != "b.example.com" {
		t.Errorf("reloaded cert has wrong leaf: %+v", c2.Leaf)
	}
}

func parseLeaf(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	if b == nil {
		t.Fatal("no PEM block")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func selfSignedPEM(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

// caSignedPEM builds a test CA and returns a leaf (plus CA cert) chain whose
// leaf expires at notAfter.
func caSignedPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	certPEM, _ := caSignedPair(t, notAfter)
	return certPEM
}

// caSignedPair is caSignedPEM plus the leaf's private key.
func caSignedPair(t *testing.T, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	return caSignedPairFor(t, "mail.example.com", notAfter)
}

// caSignedPairFor is caSignedPair with the leaf issued for host.
func caSignedPairFor(t *testing.T, host string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             testNow.Add(-365 * 24 * time.Hour),
		NotAfter:              testNow.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	kder, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return out, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}
