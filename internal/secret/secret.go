// Package secret provides the panel's symmetric encryption (AES-256-GCM) and
// the on-disk key used to protect stored API tokens.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// KeySize is the AES-256 key length in bytes.
const KeySize = 32

// ErrDecrypt is returned when sealed data cannot be decoded or authenticated.
var ErrDecrypt = errors.New("secret: cannot decrypt")

// LoadOrCreateKey reads the key at path, or creates a fresh random one
// (atomically, mode 0600) when the file does not exist. An existing file of
// the wrong length is an error and is never replaced: regenerating would
// orphan everything sealed with the old key.
func LoadOrCreateKey(path string) ([]byte, error) {
	b, err := readKey(path)
	if err == nil {
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".secret-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(key); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if beforeLink != nil {
		beforeLink()
	}
	// Link (unlike Rename) fails when path already exists, so a concurrent
	// creator's key is never replaced.
	err = os.Link(tmp.Name(), path)
	if err == nil {
		return key, nil
	}
	if errors.Is(err, os.ErrExist) {
		return readKey(path)
	}
	// Hard links unsupported here: fall back to an exclusive create.
	f, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(ferr, os.ErrExist) {
		return readKey(path)
	}
	if ferr != nil {
		return nil, err
	}
	if _, werr := f.Write(key); werr != nil {
		f.Close()
		os.Remove(path)
		return nil, werr
	}
	if cerr := f.Close(); cerr != nil {
		os.Remove(path)
		return nil, cerr
	}
	return key, nil
}

// beforeLink is a test seam invoked between key generation and publication.
var beforeLink func()

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("secret key file %s has %d bytes, want %d", path, len(b), KeySize)
	}
	return b, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secret: key must be %d bytes", KeySize)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Seal encrypts plaintext and returns base64url(nonce || ciphertext).
func Seal(key, plaintext []byte) (string, error) {
	g, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, plaintext, nil)), nil
}

// Open reverses Seal. Any malformed, tampered or wrong-key input yields
// ErrDecrypt.
func Open(key []byte, sealed string) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < g.NonceSize()+g.Overhead() {
		return nil, ErrDecrypt
	}
	pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
