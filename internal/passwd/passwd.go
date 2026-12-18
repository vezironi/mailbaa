// Package passwd produces and checks Dovecot-compatible {BLF-CRYPT} hashes.
package passwd

import (
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	scheme    = "{BLF-CRYPT}"
	cost      = 10
	minLength = 8
	maxBytes  = 72 // bcrypt silently ignores anything beyond this
)

// ErrTooShort is returned when a password has fewer than 8 characters.
var ErrTooShort = errors.New("password too short")

// ErrTooLong is returned when a password exceeds bcrypt's 72-byte limit.
var ErrTooLong = errors.New("password too long")

// Hash returns "{BLF-CRYPT}$2y$10$..." for the given plain password.
func Hash(plain string) (string, error) {
	if len([]rune(plain)) < minLength {
		return "", ErrTooShort
	}
	if len(plain) > maxBytes {
		return "", ErrTooLong
	}
	b, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return "", err
	}
	h := string(b)
	if strings.HasPrefix(h, "$2a$") {
		h = "$2y$" + h[4:]
	}
	return scheme + h, nil
}

// Verify reports whether plain matches hash. The scheme prefix is optional
// and both $2y$ and $2a$ hashes are accepted.
func Verify(hash, plain string) bool {
	h := strings.TrimPrefix(hash, scheme)
	if strings.HasPrefix(h, "$2y$") {
		h = "$2a$" + h[4:]
	}
	return bcrypt.CompareHashAndPassword([]byte(h), []byte(plain)) == nil
}
