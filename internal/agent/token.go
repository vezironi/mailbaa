package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReadToken reads the shared agent token (surrounding whitespace ignored).
// A token shorter than 32 characters is refused.
func ReadToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) < 32 {
		return "", fmt.Errorf("%s: token too short", path)
	}
	return tok, nil
}

// validToken reports whether tok is what EnsureToken writes: 64 lowercase
// hex characters.
func validToken(tok string) bool {
	return len(tok) == 64 && strings.Trim(tok, "0123456789abcdef") == ""
}

// EnsureToken makes sure path holds a valid token (32 random bytes as hex,
// mode 0600: only the panel user and root, i.e. the agents, may read it).
// A missing file is created without ever replacing a file another process
// wrote meanwhile; an existing file that is not a valid token (short,
// garbage, unreadable) is replaced atomically and logged. The directory is
// created 0700 when missing.
func EnsureToken(path string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	_, statErr := os.Lstat(path)
	if statErr == nil {
		if b, err := os.ReadFile(path); err == nil && validToken(strings.TrimSpace(string(b))) {
			return nil
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".token-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(hex.EncodeToString(b) + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if statErr != nil {
		// Missing: link, so a token written by someone else meanwhile wins.
		if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		return nil
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	logf("agent token at %s was not a valid token; replaced it with a new one", path)
	return nil
}
