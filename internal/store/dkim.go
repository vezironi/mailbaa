package store

import "database/sql"

// AddDKIMKey stores a new active key. A selector already used by the domain
// is ErrExists.
func (s *Store) AddDKIMKey(domainID int64, selector, privPEM, pubB64 string) error {
	_, err := s.DB.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, active)
		VALUES(?,?,?,?,1)`, domainID, selector, privPEM, pubB64)
	if isUnique(err) {
		return ErrExists
	}
	return err
}

// ActiveDKIMKey returns the newest active key of the domain, or ErrNotFound.
func (s *Store) ActiveDKIMKey(domainID int64) (selector, pubB64 string, err error) {
	err = s.DB.QueryRow(`SELECT selector, public_b64 FROM dkim_keys
		WHERE domain_id = ? AND active = 1 ORDER BY id DESC LIMIT 1`, domainID).Scan(&selector, &pubB64)
	if err == sql.ErrNoRows {
		err = ErrNotFound
	}
	return
}

// ActiveDKIMPrivate returns the newest active key's selector and private PEM.
func (s *Store) ActiveDKIMPrivate(domainID int64) (selector, privPEM string, err error) {
	err = s.DB.QueryRow(`SELECT selector, private_pem FROM dkim_keys
		WHERE domain_id = ? AND active = 1 ORDER BY id DESC LIMIT 1`, domainID).Scan(&selector, &privPEM)
	if err == sql.ErrNoRows {
		err = ErrNotFound
	}
	return
}
