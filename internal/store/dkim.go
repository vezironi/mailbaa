package store

import (
	"database/sql"
	"errors"
	"time"
)

// AddDKIMKey stores a new key directly in state active (a domain's first
// key; later keys go through AddPendingDKIMKey and ActivateDKIMKey). A
// selector already used by the domain is ErrExists.
func (s *Store) AddDKIMKey(domainID int64, selector, privPEM, pubB64 string) error {
	_, err := s.PanelDB.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state, activated_at)
		VALUES(?,?,?,?,'active',strftime('%Y-%m-%dT%H:%M:%SZ','now'))`, domainID, selector, privPEM, pubB64)
	if isUnique(err) {
		return ErrExists
	}
	return err
}

// ActiveDKIMKey returns the newest active key of the domain, or ErrNotFound.
func (s *Store) ActiveDKIMKey(domainID int64) (selector, pubB64 string, err error) {
	err = s.PanelDB.QueryRow(`SELECT selector, public_b64 FROM dkim_keys
		WHERE domain_id = ? AND state = 'active' ORDER BY id DESC LIMIT 1`, domainID).Scan(&selector, &pubB64)
	if err == sql.ErrNoRows {
		err = ErrNotFound
	}
	return
}

// ActiveDKIMPrivate returns the newest active key's selector and private PEM.
func (s *Store) ActiveDKIMPrivate(domainID int64) (selector, privPEM string, err error) {
	err = s.PanelDB.QueryRow(`SELECT selector, private_pem FROM dkim_keys
		WHERE domain_id = ? AND state = 'active' ORDER BY id DESC LIMIT 1`, domainID).Scan(&selector, &privPEM)
	if err == sql.ErrNoRows {
		err = ErrNotFound
	}
	return
}

// ErrDKIMPending is returned when a domain already has a pending key.
var ErrDKIMPending = errors.New("domain already has a pending DKIM key")

// dkimTime is the stored form of DKIM key timestamps.
const dkimTime = "2006-01-02T15:04:05Z"

// AddPendingDKIMKey stores a new key in state pending: it is shown for
// publishing in DNS but never written for signing. A domain has at most one
// pending key (ErrDKIMPending); a selector already used by the domain, in
// any state, is ErrExists.
func (s *Store) AddPendingDKIMKey(domainID int64, selector, privPEM, pubB64 string) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM dkim_keys WHERE domain_id = ? AND state = 'pending'`, domainID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrDKIMPending
	}
	_, err = tx.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state)
		VALUES(?,?,?,?,'pending')`, domainID, selector, privPEM, pubB64)
	if isUnique(err) {
		return ErrExists
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// PendingDKIMKey returns the domain's pending key; ok is false when there
// is none.
func (s *Store) PendingDKIMKey(domainID int64) (selector, pubB64 string, ok bool, err error) {
	err = s.PanelDB.QueryRow(`SELECT selector, public_b64 FROM dkim_keys
		WHERE domain_id = ? AND state = 'pending' ORDER BY id DESC LIMIT 1`, domainID).Scan(&selector, &pubB64)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	return selector, pubB64, err == nil, err
}

// DKIMSelectorUsed reports whether the domain has a key with selector in
// any state.
func (s *Store) DKIMSelectorUsed(domainID int64, selector string) (bool, error) {
	var n int
	err := s.PanelDB.QueryRow(`SELECT count(*) FROM dkim_keys WHERE domain_id = ? AND selector = ?`, domainID, selector).Scan(&n)
	return n > 0, err
}

// ActivateDKIMKey makes the pending key selector the domain's active key
// and retires the previous active key(s), in one transaction. When
// selector is not the domain's pending key nothing changes (ErrNotFound).
func (s *Store) ActivateDKIMKey(domainID int64, selector string, now time.Time) error {
	at := now.UTC().Format(dkimTime)
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE dkim_keys SET state = 'active', activated_at = ?
		WHERE domain_id = ? AND selector = ? AND state = 'pending'`, at, domainID, selector)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE dkim_keys SET state = 'retired', retired_at = ?
		WHERE domain_id = ? AND state = 'active' AND selector <> ?`, at, domainID, selector); err != nil {
		return err
	}
	return tx.Commit()
}

// DKIMKeyInfo is a retired key: its selector, public key (to recognise its
// DNS record), when it was retired and when its records were cleaned up
// (zero: not yet).
type DKIMKeyInfo struct {
	Selector  string
	PublicB64 string
	RetiredAt time.Time
	CleanedAt time.Time
}

// RetiredDKIMKeys lists the domain's retired keys, oldest retirement first.
func (s *Store) RetiredDKIMKeys(domainID int64) ([]DKIMKeyInfo, error) {
	rows, err := s.PanelDB.Query(`SELECT selector, public_b64, COALESCE(retired_at, ''), COALESCE(cleaned_at, '') FROM dkim_keys
		WHERE domain_id = ? AND state = 'retired' ORDER BY retired_at, id`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DKIMKeyInfo
	for rows.Next() {
		var k DKIMKeyInfo
		var at, cleaned string
		if err := rows.Scan(&k.Selector, &k.PublicB64, &at, &cleaned); err != nil {
			return nil, err
		}
		// An unparsable time stays zero; callers treat zero as "just retired".
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			k.RetiredAt = t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, cleaned); err == nil {
			k.CleanedAt = t.UTC()
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// MarkDKIMCleaned records that the DNS records of the domain's retired key
// selector were removed. ErrNotFound if it is not a retired key.
func (s *Store) MarkDKIMCleaned(domainID int64, selector string, now time.Time) error {
	res, err := s.PanelDB.Exec(`UPDATE dkim_keys SET cleaned_at = ?
		WHERE domain_id = ? AND selector = ? AND state = 'retired'`, now.UTC().Format(dkimTime), domainID, selector)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrNotFound
	}
	return nil
}
