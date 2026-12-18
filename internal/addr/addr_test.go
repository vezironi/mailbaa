package addr

import (
	"errors"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	ok := map[string]string{
		" Ornek.TEST. ": "ornek.test",
		"bücher.de":     "xn--bcher-kva.de",
		"a-b.c0.test":   "a-b.c0.test",
	}
	for in, want := range ok {
		got, _, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "localhost", "../x", "/etc", "a/b.test", "a..b", "-a.test", "a.test\x00", ".trash", "a b.test"} {
		if _, _, err := NormalizeDomain(in); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("NormalizeDomain(%q) err = %v; want ErrInvalidDomain", in, err)
		}
	}
}

func TestNormalizeLocal(t *testing.T) {
	if got, err := NormalizeLocal(" Ali.Veli+x "); err != nil || got != "ali.veli+x" {
		t.Fatalf("NormalizeLocal = %q, %v", got, err)
	}
	for _, in := range []string{"", ".", "..", "../x", "a/b", "/etc", ".a", "a.", "a\x00b", "a b"} {
		if _, err := NormalizeLocal(in); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("NormalizeLocal(%q) err = %v; want ErrInvalidAddress", in, err)
		}
	}
}

func TestParseAddress(t *testing.T) {
	l, d, err := ParseAddress("Ali@Bücher.DE")
	if err != nil || l != "ali" || d != "xn--bcher-kva.de" {
		t.Fatalf("ParseAddress = %q, %q, %v", l, d, err)
	}
	for _, in := range []string{"ali", "a@b@c.test", "@ornek.test", "ali@localhost"} {
		if _, _, err := ParseAddress(in); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("ParseAddress(%q) err = %v", in, err)
		}
	}
}
