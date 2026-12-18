package store

import (
	"database/sql"
	"errors"

	"mailbaa/internal/addr"
	"mailbaa/internal/passwd"
)

// Mailbox is a virtual mailbox. Address is local_part@domain (punycode).
type Mailbox struct {
	ID, DomainID       int64
	LocalPart, Address string
	DisplayName        string
	Quota              int64
	Active             bool
}

func normalizeLocal(in string) (string, error) { return addr.NormalizeLocal(in) }

// ParseAddress splits and normalizes "local@domain": the local part is
// lowercased and validated, the domain is converted to punycode.
func ParseAddress(in string) (local, domain string, err error) { return addr.ParseAddress(in) }

const mailboxSelect = `SELECT m.id, m.domain_id, m.local_part, m.local_part || '@' || d.name,
	COALESCE(m.display_name, ''), m.quota, m.active
	FROM mailboxes m JOIN domains d ON d.id = m.domain_id`

func scanMailbox(r scanner) (Mailbox, error) {
	var m Mailbox
	var active int
	if err := r.Scan(&m.ID, &m.DomainID, &m.LocalPart, &m.Address, &m.DisplayName, &m.Quota, &active); err != nil {
		return Mailbox{}, err
	}
	m.Active = active != 0
	return m, nil
}

// checkQuota enforces the domain's per-mailbox and total quota limits. The
// mailbox excludeID (0 for none) is left out of the total.
func checkQuota(tx *sql.Tx, d Domain, quota, excludeID int64) error {
	if d.MaxMailboxQuota > 0 && quota > d.MaxMailboxQuota {
		return ErrLimitExceeded
	}
	if d.MaxTotalQuota > 0 {
		var sum int64
		if err := tx.QueryRow(`SELECT COALESCE(SUM(quota),0) FROM mailboxes WHERE domain_id=? AND id<>?`,
			d.ID, excludeID).Scan(&sum); err != nil {
			return err
		}
		if sum+quota > d.MaxTotalQuota {
			return ErrLimitExceeded
		}
	}
	return nil
}

func txDomain(tx *sql.Tx, id int64) (Domain, error) {
	d, err := scanDomain(tx.QueryRow(`SELECT `+domainCols+` FROM domains WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

// CreateMailbox adds a mailbox after enforcing the domain limits, all in one
// transaction. quota 0 means the domain's default quota. Password errors
// (passwd.ErrTooShort / ErrTooLong) are returned unwrapped.
func (s *Store) CreateMailbox(domainID int64, localPart, password, displayName string, quota int64) (Mailbox, error) {
	lp, err := normalizeLocal(localPart)
	if err != nil {
		return Mailbox{}, err
	}
	hash, err := passwd.Hash(password)
	if err != nil {
		return Mailbox{}, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return Mailbox{}, err
	}
	defer tx.Rollback()
	d, err := txDomain(tx, domainID)
	if err != nil {
		return Mailbox{}, err
	}
	if quota <= 0 {
		quota = d.DefaultQuota
	}
	if d.MaxMailboxes > 0 {
		var n int64
		if err := tx.QueryRow(`SELECT count(*) FROM mailboxes WHERE domain_id=?`, domainID).Scan(&n); err != nil {
			return Mailbox{}, err
		}
		if n >= d.MaxMailboxes {
			return Mailbox{}, ErrLimitExceeded
		}
	}
	if err := checkQuota(tx, d, quota, 0); err != nil {
		return Mailbox{}, err
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM aliases WHERE source=?`, lp+"@"+d.Name).Scan(&n); err != nil {
		return Mailbox{}, err
	}
	if n > 0 {
		return Mailbox{}, ErrExists
	}
	res, err := tx.Exec(`INSERT INTO mailboxes(domain_id, local_part, password_hash, quota, display_name, active)
		VALUES(?,?,?,?,?,1)`, domainID, lp, hash, quota, displayName)
	if err != nil {
		if isUnique(err) {
			return Mailbox{}, ErrExists
		}
		return Mailbox{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Mailbox{}, err
	}
	if err := tx.Commit(); err != nil {
		return Mailbox{}, err
	}
	return s.GetMailbox(id)
}

// GetMailbox returns a mailbox by id or ErrNotFound.
func (s *Store) GetMailbox(id int64) (Mailbox, error) {
	m, err := scanMailbox(s.DB.QueryRow(mailboxSelect+` WHERE m.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Mailbox{}, ErrNotFound
	}
	return m, err
}

// ListMailboxes returns the mailboxes of a domain ordered by local part.
func (s *Store) ListMailboxes(domainID int64) ([]Mailbox, error) {
	rows, err := s.DB.Query(mailboxSelect+` WHERE m.domain_id=? ORDER BY m.local_part`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Mailbox{}
	for rows.Next() {
		m, err := scanMailbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// UpdateMailbox changes display name, quota (0 = domain default) and active.
// The domain quota limits are re-checked only when the quota grows.
func (s *Store) UpdateMailbox(m Mailbox) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var domainID, oldQuota int64
	if err := tx.QueryRow(`SELECT domain_id, quota FROM mailboxes WHERE id=?`, m.ID).Scan(&domainID, &oldQuota); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	d, err := txDomain(tx, domainID)
	if err != nil {
		return err
	}
	if m.Quota <= 0 {
		m.Quota = d.DefaultQuota
	}
	// Only a quota increase is checked: if a super admin lowered the domain
	// limits below current usage, deactivating, renaming or shrinking a
	// mailbox must still work.
	if m.Quota > oldQuota {
		if err := checkQuota(tx, d, m.Quota, m.ID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE mailboxes SET display_name=?, quota=?, active=? WHERE id=?`,
		m.DisplayName, m.Quota, b2i(m.Active), m.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// SetMailboxPassword replaces the password hash and ends the mailbox's
// self-service sessions.
func (s *Store) SetMailboxPassword(id int64, password string) error {
	return s.SetMailboxPasswordKeep(id, password, "")
}

// SetMailboxPasswordKeep replaces the password hash and ends the mailbox's
// self-service sessions except the one whose token hash is keepSession.
func (s *Store) SetMailboxPasswordKeep(id int64, password, keepSession string) error {
	hash, err := passwd.Hash(password)
	if err != nil {
		return err
	}
	res, err := s.DB.Exec(`UPDATE mailboxes SET password_hash=? WHERE id=?`, hash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if s.PanelDB == nil {
		return nil
	}
	return s.DeleteMailboxSessions(id, keepSession)
}

// DeleteMailbox removes the DB record and its forwarding alias, if any, and
// ends its self-service sessions; the Maildir stays on disk.
func (s *Store) DeleteMailbox(id int64) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM aliases WHERE source = (SELECT m.local_part || '@' || d.name
		FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE m.id=?)`, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM mailboxes WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.PanelDB == nil {
		return nil
	}
	// Its self-service sessions end too (the id may be reused later).
	return s.DeleteMailboxSessions(id, "")
}

// MailboxStat is a domain's mailbox count and the sum of their quotas.
type MailboxStat struct {
	Count int64
	Quota int64
}

// MailboxStats returns per-domain mailbox counts and quota sums; domains
// without mailboxes are absent (the zero value).
func (s *Store) MailboxStats() (map[int64]MailboxStat, error) {
	rows, err := s.DB.Query(`SELECT domain_id, count(*), COALESCE(SUM(quota),0) FROM mailboxes GROUP BY domain_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]MailboxStat{}
	for rows.Next() {
		var id int64
		var st MailboxStat
		if err := rows.Scan(&id, &st.Count, &st.Quota); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}
