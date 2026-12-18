package store

import (
	"errors"
	"testing"
)

func TestCFTokenOwnership(t *testing.T) {
	s := newTestStore(t)
	a1, _ := s.CreateAdmin("a1", "password-one-123", "domain", nil)
	a2, _ := s.CreateAdmin("a2", "password-two-123", "domain", nil)
	tok, err := s.AddCFToken(a1.ID, "main", "ENC", "abcd")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.CFTokenSealed(tok.ID, a1.ID); err != nil || got != "ENC" {
		t.Fatalf("owner: %q %v", got, err)
	}
	if _, err := s.CFTokenSealed(tok.ID, a2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other admin get: %v", err)
	}
	if err := s.DeleteCFToken(tok.ID, a2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other admin delete: %v", err)
	}
	if err := s.DeleteCFToken(tok.ID, a1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CFTokenSealed(tok.ID, a1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestCFTokenListHasNoSecret(t *testing.T) {
	s := newTestStore(t)
	a1, _ := s.CreateAdmin("a1", "password-one-123", "domain", nil)
	a2, _ := s.CreateAdmin("a2", "password-two-123", "domain", nil)
	if _, err := s.AddCFToken(a1.ID, "  prod  ", "ENC1", "wxyz"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddCFToken(a2.ID, "other", "ENC2", "1234"); err != nil {
		t.Fatal(err)
	}
	l, err := s.ListCFTokens(a1.ID)
	if err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	if l[0].Label != "prod" || l[0].Last4 != "wxyz" || l[0].AdminID != a1.ID || l[0].CreatedAt == "" {
		t.Fatalf("%+v", l[0])
	}
}

func TestCFTokenLabelValidation(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("a1", "password-one-123", "domain", nil)
	for _, l := range []string{"", "   "} {
		if _, err := s.AddCFToken(a.ID, l, "ENC", "abcd"); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("label %q: %v", l, err)
		}
	}
	long := ""
	for i := 0; i < 65; i++ {
		long += "ş"
	}
	if _, err := s.AddCFToken(a.ID, long, "ENC", "abcd"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("long: %v", err)
	}
}

func TestCFTokenLast4Validation(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("a1", "password-one-123", "domain", nil)
	for _, l4 := range []string{"", "abcde"} {
		if _, err := s.AddCFToken(a.ID, "x", "ENC", l4); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("last4 %q: %v", l4, err)
		}
	}
}
