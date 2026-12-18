package store

import "database/sql"

// AddDKIMKey stores a new key in state active (rotation with pending/retired
// keys comes later). A selector already used by the domain is ErrExists.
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
