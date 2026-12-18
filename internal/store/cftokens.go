package store

import (
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"
)

// CFToken is the public view of a stored Cloudflare API token. The encrypted
// value is deliberately not part of it; use CFTokenSealed to fetch it.
type CFToken struct {
	ID, AdminID int64
	Label       string
	Last4       string
	CreatedAt   string
}

const maxCFLabelRunes = 64

// AddCFToken stores an already-encrypted token for adminID. The label is
// trimmed and must be 1..64 runes and last4 1..4 runes (else ErrInvalidName).
func (s *Store) AddCFToken(adminID int64, label, tokenEnc, last4 string) (CFToken, error) {
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > maxCFLabelRunes {
		return CFToken{}, ErrInvalidName
	}
	if n := utf8.RuneCountInString(last4); n < 1 || n > 4 {
		return CFToken{}, ErrInvalidName
	}
	res, err := s.PanelDB.Exec(`INSERT INTO cf_tokens(admin_id, label, token_enc, last4) VALUES(?,?,?,?)`,
		adminID, label, tokenEnc, last4)
	if err != nil {
		return CFToken{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return CFToken{}, err
	}
	var t CFToken
	err = s.PanelDB.QueryRow(`SELECT id, admin_id, label, last4, created_at FROM cf_tokens WHERE id=?`, id).
		Scan(&t.ID, &t.AdminID, &t.Label, &t.Last4, &t.CreatedAt)
	return t, err
}

// ListCFTokens returns the admin's tokens (no secrets), oldest first.
func (s *Store) ListCFTokens(adminID int64) ([]CFToken, error) {
	rows, err := s.PanelDB.Query(`SELECT id, admin_id, label, last4, created_at FROM cf_tokens WHERE admin_id=? ORDER BY id`, adminID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CFToken{}
	for rows.Next() {
		var t CFToken
		if err := rows.Scan(&t.ID, &t.AdminID, &t.Label, &t.Last4, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CFTokenSealed returns the encrypted token value, or ErrNotFound when it
// does not exist or belongs to another admin.
func (s *Store) CFTokenSealed(id, adminID int64) (string, error) {
	var enc string
	err := s.PanelDB.QueryRow(`SELECT token_enc FROM cf_tokens WHERE id=? AND admin_id=?`, id, adminID).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return enc, err
}

// DeleteCFToken removes the admin's token; another admin's id is ErrNotFound.
func (s *Store) DeleteCFToken(id, adminID int64) error {
	res, err := s.PanelDB.Exec(`DELETE FROM cf_tokens WHERE id=? AND admin_id=?`, id, adminID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CFTokenSuperOwner returns the owner of token id when that owner is an
// active super admin, ErrNotFound otherwise (deleted token, demoted or
// disabled owner).
func (s *Store) CFTokenSuperOwner(id int64) (int64, error) {
	var owner int64
	err := s.PanelDB.QueryRow(`SELECT t.admin_id FROM cf_tokens t JOIN admins a ON a.id = t.admin_id
		WHERE t.id=? AND a.role='super' AND a.active=1`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return owner, err
}
