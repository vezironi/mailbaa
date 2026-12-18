package store

import (
	"database/sql"
	"errors"
)

// HostedDomains returns the punycode names of every active domain and every
// active alias of an active domain, sorted.
func (s *Store) HostedDomains() ([]string, error) {
	rows, err := s.DB.Query(`SELECT DISTINCT name FROM v_domains ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// HostedLoginDomain returns the domain whose mailboxes log in for name: name
// itself for an active domain, the target for an active alias of an active
// domain. ok is false for anything not hosted (including invalid names).
func (s *Store) HostedLoginDomain(name string) (login string, ok bool, err error) {
	ascii, _, err := NormalizeDomain(name)
	if err != nil {
		return "", false, nil
	}
	err = s.DB.QueryRow(`SELECT name FROM domains WHERE name=? AND active=1
		UNION ALL
		SELECT d.name FROM domain_aliases da JOIN domains d ON d.id = da.target_domain_id
		WHERE da.alias_name=? AND da.active=1 AND d.active=1
		LIMIT 1`, ascii, ascii).Scan(&login)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return login, true, nil
}
