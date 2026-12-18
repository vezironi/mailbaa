package store

import (
	"regexp"
	"testing"
	"time"
)

func TestAPIKeys(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateAdmin("ali", "password123", "super", nil)
	b, _ := s.CreateAdmin("veli", "password123", "super", nil)
	k, raw, err := s.CreateAPIKey(a.ID, " ci ")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^mb_[0-9a-f]{32}$`).MatchString(raw) || k.Label != "ci" || k.Prefix != raw[:7] {
		t.Fatalf("key %q %+v", raw, k)
	}
	var n int
	s.PanelDB.QueryRow(`SELECT count(*) FROM api_keys WHERE key_hash=?`, raw).Scan(&n)
	if n != 0 {
		t.Fatal("raw key stored")
	}
	if _, _, err := s.CreateAPIKey(a.ID, "  "); err != ErrInvalidName {
		t.Fatalf("empty label: %v", err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	id, err := s.LookupAPIKey(raw, now)
	if err != nil || id != a.ID {
		t.Fatalf("lookup %d %v", id, err)
	}
	keys, _ := s.ListAPIKeys(a.ID)
	if len(keys) != 1 || keys[0].LastUsedAt != "2026-12-18T10:00:00Z" {
		t.Fatalf("list %+v", keys)
	}
	if _, err := s.LookupAPIKey("mb_00000000000000000000000000000000", now); err != ErrNotFound {
		t.Fatalf("unknown key: %v", err)
	}
	// Another admin cannot delete it.
	if err := s.DeleteAPIKey(k.ID, b.ID); err != ErrNotFound {
		t.Fatalf("foreign delete: %v", err)
	}
	if err := s.DeleteAPIKey(k.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAPIKey(raw, now); err != ErrNotFound {
		t.Fatalf("deleted key: %v", err)
	}
}
