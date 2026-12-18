// Package addr normalizes and validates mail domains and local parts. It is
// shared by the panel's store and by mailbaa-agent, which must not import
// the store (or any database code).
package addr

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

var (
	ErrInvalidDomain  = errors.New("invalid domain")
	ErrInvalidAddress = errors.New("invalid address")
)

// NormalizeDomain trims, lowercases, drops a trailing dot and converts to
// punycode. It returns the ASCII and Unicode forms. The ASCII form contains
// only [a-z0-9-] labels separated by single dots, so it is safe as a path
// element.
func NormalizeDomain(in string) (ascii, unicode string, err error) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in)), ".")
	if s == "" || !strings.Contains(s, ".") {
		return "", "", ErrInvalidDomain
	}
	ascii, err = idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" || !strings.Contains(ascii, ".") {
		return "", "", ErrInvalidDomain
	}
	ascii = strings.ToLower(ascii)
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", "", ErrInvalidDomain
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", "", ErrInvalidDomain
			}
		}
	}
	if len(ascii) > 253 {
		return "", "", ErrInvalidDomain
	}
	unicode, err = idna.Lookup.ToUnicode(ascii)
	if err != nil {
		unicode = ascii
	}
	return ascii, unicode, nil
}

var localPartRe = regexp.MustCompile(`^[a-z0-9._+-]{1,64}$`)

// NormalizeLocal trims and lowercases a local part and validates it: 1-64 of
// [a-z0-9._+-], not starting or ending with a dot. No "/" or NUL can pass,
// and "." / ".." are rejected by the dot rule.
func NormalizeLocal(in string) (string, error) {
	lp := strings.ToLower(strings.TrimSpace(in))
	if !localPartRe.MatchString(lp) || lp[0] == '.' || lp[len(lp)-1] == '.' {
		return "", ErrInvalidAddress
	}
	return lp, nil
}

// ParseAddress splits and normalizes "local@domain": the local part is
// lowercased and validated, the domain is converted to punycode.
func ParseAddress(in string) (local, domain string, err error) {
	parts := strings.Split(strings.TrimSpace(in), "@")
	if len(parts) != 2 {
		return "", "", ErrInvalidAddress
	}
	if local, err = NormalizeLocal(parts[0]); err != nil {
		return "", "", err
	}
	if domain, _, err = NormalizeDomain(parts[1]); err != nil {
		return "", "", ErrInvalidAddress
	}
	return local, domain, nil
}
