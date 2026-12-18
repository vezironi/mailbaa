package store

// IsHostedDomain reports whether name (any case, Unicode or punycode) is an
// active domain or an active alias of an active domain, the same set
// Postfix sees through v_domains. Invalid names are simply not hosted.
func (s *Store) IsHostedDomain(name string) (bool, error) {
	ascii, _, err := NormalizeDomain(name)
	if err != nil {
		return false, nil
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM v_domains WHERE name=?`, ascii).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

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
