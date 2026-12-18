package store

import (
	"errors"
	"testing"
	"time"
)

func TestMarkDKIMCleaned(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{Name: "own.example", Active: true})
	if err := s.AddDKIMKey(d.ID, "mbold", "p", "PUBOLD"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPendingDKIMKey(d.ID, "mbnew", "p", "PUBNEW"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	// Only retired keys can be marked.
	if err := s.MarkDKIMCleaned(d.ID, "mbold", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mark active: %v", err)
	}
	if err := s.ActivateDKIMKey(d.ID, "mbnew", now); err != nil {
		t.Fatal(err)
	}
	ret, err := s.RetiredDKIMKeys(d.ID)
	if err != nil || len(ret) != 1 || !ret[0].CleanedAt.IsZero() {
		t.Fatalf("retired = %+v, %v", ret, err)
	}
	later := now.Add(8 * 24 * time.Hour)
	if err := s.MarkDKIMCleaned(d.ID, "mbold", later); err != nil {
		t.Fatal(err)
	}
	ret, _ = s.RetiredDKIMKeys(d.ID)
	if !ret[0].CleanedAt.Equal(later) || !ret[0].RetiredAt.Equal(now) {
		t.Fatalf("retired = %+v", ret)
	}
	if err := s.MarkDKIMCleaned(d.ID+1, "mbold", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mark other domain: %v", err)
	}
}
