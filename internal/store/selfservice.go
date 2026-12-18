package store

import (
	"database/sql"
	"errors"
	"sort"
	"strings"

	"mailbaa/internal/passwd"
)

// CheckMailboxLogin verifies a mailbox user's credentials for the
// self-service page. The address is normalized like everywhere else
// (lowercase local part, punycode domain). Unknown address, wrong password,
// inactive mailbox and inactive domain all return ErrNotFound; a dummy
// comparison equalizes timing for unknown addresses.
func (s *Store) CheckMailboxLogin(address, password string) (Mailbox, error) {
	local, domain, err := ParseAddress(strings.TrimSpace(address))
	var id int64
	var hash string
	var active int
	found := false
	if err == nil {
		err = s.DB.QueryRow(`SELECT m.id, m.password_hash, m.active AND d.active
			FROM mailboxes m JOIN domains d ON d.id = m.domain_id
			WHERE m.local_part=? AND d.name=?`, local, domain).Scan(&id, &hash, &active)
		if err == nil {
			found = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return Mailbox{}, err
		}
	}
	if !found {
		dummyOnce.Do(func() { dummyHash, _ = passwd.Hash("mailbaa-dummy-password") })
		passwd.Verify(dummyHash, password)
		return Mailbox{}, ErrNotFound
	}
	if !passwd.Verify(hash, password) || active == 0 {
		return Mailbox{}, ErrNotFound
	}
	return s.GetMailbox(id)
}

// CheckMailboxPassword reports whether password is the mailbox's current
// password.
func (s *Store) CheckMailboxPassword(id int64, password string) (bool, error) {
	var hash string
	err := s.DB.QueryRow(`SELECT password_hash FROM mailboxes WHERE id=?`, id).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	return passwd.Verify(hash, password), nil
}

// MailboxUsable reports whether the mailbox and its domain are active.
func (s *Store) MailboxUsable(id int64) (bool, error) {
	var ok int
	err := s.DB.QueryRow(`SELECT m.active AND d.active FROM mailboxes m JOIN domains d ON d.id = m.domain_id
		WHERE m.id=?`, id).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok != 0, err
}

// MailboxAddresses returns every address that delivers to the mailbox: its
// own address first, then the aliases (other than its own forwarding row
// and catch-alls) that list it as a target, and the same local part under
// the domain's aliases. The vacation reply answers mail sent to any of
// them.
func (s *Store) MailboxAddresses(m Mailbox) ([]string, error) {
	out := []string{m.Address}
	seen := map[string]bool{m.Address: true}
	add := func(a string) {
		if a != "" && !strings.HasPrefix(a, "@") && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	rows, err := s.DB.Query(`SELECT source, goto FROM aliases WHERE active=1 AND source<>?`, m.Address)
	if err != nil {
		return nil, err
	}
	var extra []string
	for rows.Next() {
		var src, gotos string
		if err := rows.Scan(&src, &gotos); err != nil {
			rows.Close()
			return nil, err
		}
		for _, g := range strings.Split(gotos, ",") {
			if strings.TrimSpace(g) == m.Address {
				extra = append(extra, src)
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	das, err := s.ListDomainAliases(m.DomainID)
	if err != nil {
		return nil, err
	}
	for _, da := range das {
		if da.Active {
			extra = append(extra, m.LocalPart+"@"+da.Name)
		}
	}
	sort.Strings(extra)
	for _, a := range extra {
		add(a)
	}
	return out, nil
}

// DeleteMailboxSessions ends the self-service sessions of a mailbox except
// the one whose token hash is keep ("" ends all).
func (s *Store) DeleteMailboxSessions(mailboxID int64, keep string) error {
	_, err := s.PanelDB.Exec(`DELETE FROM sessions WHERE kind='mailbox' AND mailbox_id=? AND token_hash<>?`, mailboxID, keep)
	return err
}
