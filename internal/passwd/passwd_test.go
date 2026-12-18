package passwd

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashPrefix(t *testing.T) {
	h, err := Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "{BLF-CRYPT}$2y$10$") {
		t.Fatalf("unexpected prefix: %s", h)
	}
}

func TestVerify(t *testing.T) {
	h, _ := Hash("correct horse")
	if !Verify(h, "correct horse") {
		t.Error("correct password rejected")
	}
	if Verify(h, "wrong horse!") {
		t.Error("wrong password accepted")
	}
}

func TestTooShort(t *testing.T) {
	if _, err := Hash("1234567"); err != ErrTooShort {
		t.Fatalf("got %v, want ErrTooShort", err)
	}
}

func TestVerifyAccepts2a(t *testing.T) {
	b, err := bcrypt.GenerateFromPassword([]byte("correct horse"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "$2a$") {
		t.Fatalf("expected $2a$ hash, got %s", b)
	}
	if !Verify(string(b), "correct horse") {
		t.Error("$2a$ hash rejected")
	}
	if !Verify("{BLF-CRYPT}"+string(b), "correct horse") {
		t.Error("prefixed $2a$ hash rejected")
	}
}
