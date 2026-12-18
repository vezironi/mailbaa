package secret

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func testKey() []byte { return bytes.Repeat([]byte{7}, 32) }

func TestSealOpenRoundTrip(t *testing.T) {
	s, err := Seal(testKey(), []byte("cf-token-123"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(testKey(), s)
	if err != nil || string(got) != "cf-token-123" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestOpenTampered(t *testing.T) {
	s, _ := Seal(testKey(), []byte("secret"))
	b := []byte(s)
	if b[len(b)-3] == 'A' {
		b[len(b)-3] = 'B'
	} else {
		b[len(b)-3] = 'A'
	}
	if _, err := Open(testKey(), string(b)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
	if _, err := Open(testKey(), "!!notbase64"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
	if _, err := Open(testKey(), ""); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt for short input, got %v", err)
	}
	other := bytes.Repeat([]byte{9}, 32)
	if _, err := Open(other, s); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key: want ErrDecrypt, got %v", err)
	}
}

func TestSealNonceUnique(t *testing.T) {
	a, _ := Seal(testKey(), []byte("same"))
	b, _ := Seal(testKey(), []byte("same"))
	if a == b {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestSealBadKeyLength(t *testing.T) {
	if _, err := Seal([]byte("short"), []byte("x")); err == nil {
		t.Fatal("want error for bad key length")
	}
}

func TestLoadOrCreateKeyPersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "secret.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil || len(k1) != 32 {
		t.Fatalf("len=%d err=%v", len(k1), err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("second call differs: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
}

func TestLoadKeyWrongLength(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(p, []byte("tooshort"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(p); err == nil {
		t.Fatal("want error for wrong-length key")
	}
	if b, _ := os.ReadFile(p); string(b) != "tooshort" {
		t.Fatal("key file must not be overwritten")
	}
}

func TestLoadOrCreateKeyRaceKeepsExisting(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.key")
	winner := bytes.Repeat([]byte{5}, 32)
	beforeLink = func() {
		if err := os.WriteFile(p, winner, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { beforeLink = nil }()
	k, err := LoadOrCreateKey(p)
	if err != nil || !bytes.Equal(k, winner) {
		t.Fatalf("got %x, %v; want existing key", k, err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, winner) {
		t.Fatal("existing key file was modified")
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func TestOpenShortCiphertext(t *testing.T) {
	// valid 12-byte nonce but fewer than 16 bytes (the GCM tag) of ciphertext
	raw := make([]byte, 12+5)
	if _, err := Open(testKey(), base64.RawURLEncoding.EncodeToString(raw)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
}
