package store

import (
	"sort"

	"golang.org/x/net/idna"
)

// JunkDomainNames lists, sorted, the names whose mail must never be
// rejected for spam: every domain with spam action SpamJunk and every alias
// of such a domain, each in its ASCII (punycode) and, when different,
// Unicode form (SMTPUTF8 envelopes carry the Unicode form). Inactive
// domains and aliases are listed too: they receive no mail anyway.
func (s *Store) JunkDomainNames() ([]string, error) {
	rows, err := s.DB.Query(`SELECT name FROM domains WHERE spam_action = ?
		UNION SELECT da.alias_name FROM domain_aliases da
		JOIN domains d ON d.id = da.target_domain_id WHERE d.spam_action = ?`, SpamJunk, SpamJunk)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		seen[n] = true
		if u, err := idna.Lookup.ToUnicode(n); err == nil && u != "" {
			seen[u] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}
