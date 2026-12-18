package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// APIKey is the public view of an API key; the key itself is never stored,
// only its SHA-256.
type APIKey struct {
	ID, AdminID int64
	Label       string
	Prefix      string // "mb_" and the first 4 hex digits, to tell keys apart
	CreatedAt   string
	LastUsedAt  string // "" when never used
}

const (
	apiKeyPrefix   = "mb_"
	maxAPIKeyLabel = 64
	// lastUsedEvery limits last_used_at writes to one per key per minute.
	lastUsedEvery = time.Minute
	timeFormat    = "2006-01-02T15:04:05Z"
)

// HashAPIKey is the stored form of a raw key.
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// CreateAPIKey creates a key for adminID and returns it with the raw key
// ("mb_" + 32 hex digits), which is not retrievable later. The label is
// trimmed and must be 1..64 runes (else ErrInvalidName).
func (s *Store) CreateAPIKey(adminID int64, label string) (APIKey, string, error) {
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > maxAPIKeyLabel {
		return APIKey{}, "", ErrInvalidName
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return APIKey{}, "", err
	}
	raw := apiKeyPrefix + hex.EncodeToString(b)
	res, err := s.PanelDB.Exec(`INSERT INTO api_keys(admin_id, label, key_hash, prefix) VALUES(?,?,?,?)`,
		adminID, label, HashAPIKey(raw), raw[:len(apiKeyPrefix)+4])
	if err != nil {
		return APIKey{}, "", err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return APIKey{}, "", err
	}
	k, err := scanAPIKey(s.PanelDB.QueryRow(`SELECT `+apiKeyCols+` FROM api_keys WHERE id=?`, id))
	return k, raw, err
}

const apiKeyCols = `id, admin_id, label, prefix, created_at, coalesce(last_used_at, '')`

func scanAPIKey(r scanner) (APIKey, error) {
	var k APIKey
	err := r.Scan(&k.ID, &k.AdminID, &k.Label, &k.Prefix, &k.CreatedAt, &k.LastUsedAt)
	return k, err
}

// ListAPIKeys returns the admin's keys, oldest first.
func (s *Store) ListAPIKeys(adminID int64) ([]APIKey, error) {
	rows, err := s.PanelDB.Query(`SELECT `+apiKeyCols+` FROM api_keys WHERE admin_id=? ORDER BY id`, adminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIKey{}
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DeleteAPIKey deletes one of adminID's keys; another admin's key is
// ErrNotFound.
func (s *Store) DeleteAPIKey(id, adminID int64) error {
	res, err := s.PanelDB.Exec(`DELETE FROM api_keys WHERE id=? AND admin_id=?`, id, adminID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// LookupAPIKey returns the owner of a raw key and records the use (at most
// once a minute), or ErrNotFound. The caller must still check that the owner is active.
func (s *Store) LookupAPIKey(raw string, now time.Time) (int64, error) {
	if !strings.HasPrefix(raw, apiKeyPrefix) {
		return 0, ErrNotFound
	}
	h := HashAPIKey(raw)
	var id, adminID int64
	err := s.PanelDB.QueryRow(`SELECT id, admin_id FROM api_keys WHERE key_hash=?`, h).Scan(&id, &adminID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if _, err := s.PanelDB.Exec(`UPDATE api_keys SET last_used_at=? WHERE id=? AND (last_used_at IS NULL OR last_used_at<=?)`,
		now.UTC().Format(timeFormat), id, now.UTC().Add(-lastUsedEvery).Format(timeFormat)); err != nil {
		return 0, err
	}
	return adminID, nil
}
