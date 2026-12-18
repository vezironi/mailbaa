package totp

import (
	"strings"
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

// RFC 6238 Appendix B, SHA1 column (8 digits).
func TestRFC6238Vectors(t *testing.T) {
	for _, tc := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		at := time.Unix(tc.unix, 0)
		if got := code(rfcSecret, Step(at), 8); got != tc.want {
			t.Errorf("T=%d: got %s want %s", tc.unix, got, tc.want)
		}
		// The 6-digit code is the same value mod 10^6.
		if got := Code(rfcSecret, at); got != tc.want[2:] {
			t.Errorf("T=%d 6 digits: got %s want %s", tc.unix, got, tc.want[2:])
		}
	}
}

func TestTOTPSkewWindow(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		c := Code(rfcSecret, now.Add(d))
		step, ok := Verify(rfcSecret, c, now, 0)
		if !ok || step != Step(now.Add(d)) {
			t.Errorf("skew %v rejected (step %d ok %v)", d, step, ok)
		}
	}
	for _, d := range []time.Duration{-60 * time.Second, 60 * time.Second} {
		if _, ok := Verify(rfcSecret, Code(rfcSecret, now.Add(d)), now, 0); ok {
			t.Errorf("skew %v accepted", d)
		}
	}
}

func TestTOTPReplayRejected(t *testing.T) {
	now := time.Unix(1234567890, 0)
	c := Code(rfcSecret, now)
	step, ok := Verify(rfcSecret, c, now, 0)
	if !ok {
		t.Fatal("first use rejected")
	}
	if _, ok := Verify(rfcSecret, c, now, step); ok {
		t.Fatal("same step accepted twice")
	}
	// An earlier step's code is rejected once a later one was used.
	prev := Code(rfcSecret, now.Add(-30*time.Second))
	if _, ok := Verify(rfcSecret, prev, now, step); ok {
		t.Fatal("earlier step accepted after a later one")
	}
	// The next step is still fine.
	if _, ok := Verify(rfcSecret, Code(rfcSecret, now.Add(30*time.Second)), now.Add(30*time.Second), step); !ok {
		t.Fatal("next step rejected")
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	now := time.Unix(1234567890, 0)
	for _, c := range []string{"", "12345", "1234567", "abcdef", " 89005924"} {
		if _, ok := Verify(rfcSecret, c, now, 0); ok {
			t.Errorf("%q accepted", c)
		}
	}
	// Spaces inside a code are tolerated ("890 059").
	if _, ok := Verify(rfcSecret, "005 924", now, 0); !ok {
		t.Error("spaced code rejected")
	}
}

func TestSecretAndURI(t *testing.T) {
	raw, b32, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 20 || len(b32) != 32 || strings.Contains(b32, "=") {
		t.Fatalf("secret %d bytes, base32 %q", len(raw), b32)
	}
	back, err := DecodeSecret(strings.ToLower(b32))
	if err != nil || string(back) != string(raw) {
		t.Fatalf("decode: %v", err)
	}
	u := URI("mailbaa", "ali veli", b32)
	want := "otpauth://totp/mailbaa:ali%20veli?secret=" + b32 + "&issuer=mailbaa&algorithm=SHA1&digits=6&period=30"
	if u != want {
		t.Fatalf("URI\n got %s\nwant %s", u, want)
	}
}
