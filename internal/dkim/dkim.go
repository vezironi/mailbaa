// Package dkim generates DKIM keys and writes the files Rspamd signs with.
package dkim

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"mailbaa/internal/store"
)

// Generate creates an RSA 2048 key. publicB64 is the base64 PKIX DER public
// key (no line breaks); privatePEM is PKCS#8.
func Generate(domainID int64, now time.Time) (selector, privatePEM, publicB64 string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", "", err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", "", err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", "", err
	}
	privatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
	return "mb" + now.Format("20060102"), privatePEM, base64.StdEncoding.EncodeToString(pub), nil
}

// TXTValue is the value of the <selector>._domainkey TXT record.
func TXTValue(publicB64 string) string {
	return "v=DKIM1; k=rsa; p=" + publicB64
}

// EnsureForDomain creates a key if the domain has no active one, then
// refreshes the files.
func EnsureForDomain(s *store.Store, dir string, domainID int64) error {
	if _, _, err := s.ActiveDKIMKey(domainID); errors.Is(err, store.ErrNotFound) {
		base, priv, pub, err := Generate(domainID, time.Now())
		if err != nil {
			return err
		}
		sel, err := freeSelector(s, domainID, base)
		if err != nil {
			return err
		}
		if err := s.AddDKIMKey(domainID, sel, priv, pub); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return WriteFiles(dir, s)
}

// writeAtomic writes via a temp file in the same directory and renames it.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, perm)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}

// writeMu serializes WriteFiles: concurrent runs would race on the same
// files (and the stale-file sweep).
var writeMu sync.Mutex

// WriteFiles writes <domain>.<selector>.key for every domain with an active
// key (inactive domains included: signing is harmless) plus a copy for each
// active domain alias of such a domain, then selectors.map, and finally
// deletes .key files that are no longer wanted. Only active keys are
// written: pending keys (maybe not in DNS yet) and retired keys never are. The map is written last
// among the writes so it never references a missing key file.
func WriteFiles(dir string, s *store.Store) error {
	writeMu.Lock()
	defer writeMu.Unlock()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	domains, err := s.ListDomains(nil)
	if err != nil {
		return err
	}
	selectors := map[string]string{} // domain name -> selector
	wanted := map[string]bool{}
	write := func(name, selector, pemData string) error {
		file := name + "." + selector + ".key"
		wanted[file] = true
		selectors[name] = selector
		return writeAtomic(filepath.Join(dir, file), []byte(pemData), 0o640)
	}
	for _, d := range domains {
		sel, priv, err := s.ActiveDKIMPrivate(d.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := write(d.Name, sel, priv); err != nil {
			return err
		}
		aliases, err := s.ListDomainAliases(d.ID)
		if err != nil {
			return err
		}
		for _, a := range aliases {
			if !a.Active {
				continue
			}
			if err := write(a.Name, sel, priv); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(selectors))
	for n := range selectors {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s %s\n", n, selectors[n])
	}
	if err := writeAtomic(filepath.Join(dir, "selectors.map"), []byte(b.String()), 0o640); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".key") && !wanted[e.Name()] {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrNoSelector is returned when every selector of the day (mb<date>,
// mb<date>b … mb<date>z) is already used by the domain.
var ErrNoSelector = errors.New("dkim: no free selector for today")

// freeSelector returns base, or base with the first free suffix b..z.
func freeSelector(s *store.Store, domainID int64, base string) (string, error) {
	for c := 'a'; c <= 'z'; c++ {
		sel := base
		if c != 'a' {
			sel += string(c)
		}
		used, err := s.DKIMSelectorUsed(domainID, sel)
		if err != nil {
			return "", err
		}
		if !used {
			return sel, nil
		}
	}
	return "", ErrNoSelector
}

// Rotate creates the domain's pending key and returns its selector. A
// pending key is never written to the signing files: it becomes the signing
// key only through store.ActivateDKIMKey (after its DNS record is seen) and
// WriteFiles. If a pending key already exists it is returned unchanged.
// The domain must have an active key (store.ErrNotFound otherwise).
func Rotate(s *store.Store, domainID int64, now time.Time) (string, error) {
	if sel, _, ok, err := s.PendingDKIMKey(domainID); err != nil || ok {
		return sel, err
	}
	if _, _, err := s.ActiveDKIMKey(domainID); err != nil {
		return "", err
	}
	base, priv, pub, err := Generate(domainID, now)
	if err != nil {
		return "", err
	}
	for {
		sel, err := freeSelector(s, domainID, base)
		if err != nil {
			return "", err
		}
		switch err := s.AddPendingDKIMKey(domainID, sel, priv, pub); {
		case err == nil:
			return sel, nil
		case errors.Is(err, store.ErrDKIMPending): // a concurrent Rotate won
			sel, _, _, err := s.PendingDKIMKey(domainID)
			return sel, err
		case errors.Is(err, store.ErrExists): // taken meanwhile: next suffix
			continue
		default:
			return "", err
		}
	}
}
