// Package totp implements RFC 6238 time-based one-time passwords (HMAC-SHA1,
// 6 digits, 30 second steps) as used by authenticator apps.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strings"
	"time"
)

const (
	// Period is the length of one time step.
	Period = 30
	// Digits is the length of a code.
	Digits = 6
	// SecretSize is the size of a generated secret in bytes (160 bits, the
	// HMAC-SHA1 block recommendation of RFC 4226).
	SecretSize = 20
	// skew is how many steps before and after the current one are accepted.
	skew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Step returns the RFC 6238 time step counter for t.
func Step(t time.Time) int64 { return t.Unix() / Period }

// code computes the HOTP value (RFC 4226) for counter with the given number
// of digits.
func code(secret []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	s := make([]byte, digits)
	v %= mod
	for i := digits - 1; i >= 0; i-- {
		s[i] = byte('0' + v%10)
		v /= 10
	}
	return string(s)
}

// Code returns the 6 digit code for t.
func Code(secret []byte, t time.Time) string { return code(secret, Step(t), Digits) }

// Verify checks a user supplied code against the steps around now (±1).
// Steps at or before lastStep (the last one accepted for this secret) are
// rejected, so a code cannot be used twice. Spaces in the input are ignored.
// On success it returns the matched step, which the caller must store as
// the new lastStep.
func Verify(secret []byte, input string, now time.Time, lastStep int64) (int64, bool) {
	input = strings.ReplaceAll(input, " ", "")
	if len(input) != Digits {
		return 0, false
	}
	for _, c := range input {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	cur := Step(now)
	var matched int64
	ok := 0
	for s := cur - skew; s <= cur+skew; s++ {
		eq := subtle.ConstantTimeCompare([]byte(code(secret, s, Digits)), []byte(input))
		if eq == 1 && s > lastStep && ok == 0 {
			matched, ok = s, 1
		}
	}
	return matched, ok == 1
}

// NewSecret returns a random 20 byte secret and its unpadded base32 form.
func NewSecret() ([]byte, string, error) {
	raw := make([]byte, SecretSize)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	return raw, b32.EncodeToString(raw), nil
}

// DecodeSecret parses an unpadded base32 secret (case and spaces ignored).
func DecodeSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	return b32.DecodeString(strings.TrimRight(s, "="))
}

// URI returns the otpauth:// key URI authenticator apps import (by QR code).
func URI(issuer, account, secretB32 string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	return "otpauth://totp/" + label + "?secret=" + secretB32 +
		"&issuer=" + url.QueryEscape(issuer) + "&algorithm=SHA1&digits=6&period=30"
}
