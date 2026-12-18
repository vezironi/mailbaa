package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"

	"mailbaa/internal/addr"

	"golang.org/x/net/idna"
	"modernc.org/sqlite"
)

// Store is the data-access layer; the panel is the only writer of both
// databases. DB is the mail DB that Postfix and Dovecot also open (domains,
// mailboxes, aliases, domain aliases). PanelDB is the panel-only DB (admins,
// admin_domains, sessions, settings, DKIM keys, Cloudflare tokens, DNS
// check results).
type Store struct {
	DB      *sql.DB
	PanelDB *sql.DB
}

// New wraps the open, migrated mail and panel databases.
func New(mailDB, panelDB *sql.DB) *Store { return &Store{DB: mailDB, PanelDB: panelDB} }

// Domain is a hosted mail domain. Name is punycode; DisplayName is derived.
type Domain struct {
	ID               int64
	Name             string
	DisplayName      string
	Active           bool
	MaxMailboxes     int64
	MaxTotalQuota    int64
	MaxMailboxQuota  int64
	DefaultQuota     int64
	SendLimitPerHour int
	// SpamAction is SpamReject or SpamJunk (what happens to mail at or
	// above rspamd's reject score); empty is SpamReject on write.
	SpamAction string
}

// Spam actions of a domain (domains.spam_action).
const (
	SpamReject = "reject"
	SpamJunk   = "junk"
)

// normSpamAction maps "" to SpamReject and refuses unknown values.
func normSpamAction(a string) (string, error) {
	switch a {
	case "", SpamReject:
		return SpamReject, nil
	case SpamJunk:
		return SpamJunk, nil
	}
	return "", ErrInvalidSpamAction
}

// NormalizeDomain trims, lowercases, drops a trailing dot and converts to
// punycode. It returns the ASCII and Unicode forms (see addr.NormalizeDomain).
func NormalizeDomain(in string) (ascii, unicode string, err error) {
	return addr.NormalizeDomain(in)
}

const domainCols = `id, name, active, max_mailboxes, max_total_quota, max_mailbox_quota, default_quota, send_limit_per_hour, spam_action`

type scanner interface{ Scan(...any) error }

func scanDomain(r scanner) (Domain, error) {
	var d Domain
	var active int
	if err := r.Scan(&d.ID, &d.Name, &active, &d.MaxMailboxes, &d.MaxTotalQuota,
		&d.MaxMailboxQuota, &d.DefaultQuota, &d.SendLimitPerHour, &d.SpamAction); err != nil {
		return Domain{}, err
	}
	d.Active = active != 0
	if u, err := idna.Lookup.ToUnicode(d.Name); err == nil {
		d.DisplayName = u
	} else {
		d.DisplayName = d.Name
	}
	return d, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// isUnique reports a SQLite UNIQUE/PRIMARY KEY constraint violation.
func isUnique(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		c := se.Code()
		return c == 2067 || c == 1555 // SQLITE_CONSTRAINT_UNIQUE / _PRIMARYKEY
	}
	return false
}

// CreateDomain inserts a domain; d.Name is normalized to punycode.
func (s *Store) CreateDomain(d Domain) (Domain, error) {
	ascii, _, err := NormalizeDomain(d.Name)
	if err != nil {
		return Domain{}, err
	}
	if d.DefaultQuota == 0 {
		d.DefaultQuota = 1073741824
	}
	if d.SpamAction, err = normSpamAction(d.SpamAction); err != nil {
		return Domain{}, err
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM domain_aliases WHERE alias_name=?`, ascii).Scan(&n); err != nil {
		return Domain{}, err
	}
	if n > 0 {
		return Domain{}, ErrExists
	}
	res, err := s.DB.Exec(`INSERT INTO domains(name, active, max_mailboxes, max_total_quota, max_mailbox_quota, default_quota, send_limit_per_hour, spam_action)
		VALUES(?,?,?,?,?,?,?,?)`, ascii, b2i(d.Active), d.MaxMailboxes, d.MaxTotalQuota,
		d.MaxMailboxQuota, d.DefaultQuota, d.SendLimitPerHour, d.SpamAction)
	if err != nil {
		if isUnique(err) {
			return Domain{}, ErrExists
		}
		return Domain{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Domain{}, err
	}
	return s.GetDomain(id)
}

// GetDomain returns a domain by id or ErrNotFound.
func (s *Store) GetDomain(id int64) (Domain, error) {
	d, err := scanDomain(s.DB.QueryRow(`SELECT `+domainCols+` FROM domains WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

// GetDomainByName looks up by name in any case / Unicode or punycode form.
func (s *Store) GetDomainByName(name string) (Domain, error) {
	ascii, _, err := NormalizeDomain(name)
	if err != nil {
		return Domain{}, ErrNotFound
	}
	d, err := scanDomain(s.DB.QueryRow(`SELECT `+domainCols+` FROM domains WHERE name=?`, ascii))
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

// ListDomains returns all domains when ids is nil, otherwise only those ids
// (an empty non-nil slice yields no domains).
func (s *Store) ListDomains(ids []int64) ([]Domain, error) {
	q := `SELECT ` + domainCols + ` FROM domains`
	var args []any
	if ids != nil {
		if len(ids) == 0 {
			return []Domain{}, nil
		}
		q += ` WHERE id IN (?` + strings.Repeat(",?", len(ids)-1) + `)`
		for _, id := range ids {
			args = append(args, id)
		}
	}
	q += ` ORDER BY name`
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomain updates the mutable fields (the name is immutable).
func (s *Store) UpdateDomain(d Domain) error {
	action, err := normSpamAction(d.SpamAction)
	if err != nil {
		return err
	}
	res, err := s.DB.Exec(`UPDATE domains SET active=?, max_mailboxes=?, max_total_quota=?,
		max_mailbox_quota=?, default_quota=?, send_limit_per_hour=?, spam_action=? WHERE id=?`,
		b2i(d.Active), d.MaxMailboxes, d.MaxTotalQuota, d.MaxMailboxQuota,
		d.DefaultQuota, d.SendLimitPerHour, action, d.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteDomain removes an empty domain (aliases and domain aliases cascade in
// the mail DB). A domain that still has mailboxes returns ErrDomainNotEmpty
// and is left untouched. After the mail DB delete commits, the domain's panel
// rows (admin_domains, dkim_keys, dns_checks) are removed; if that second step
// fails the error is returned and logged, but the domain stays deleted.
func (s *Store) DeleteDomain(id int64) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM mailboxes WHERE domain_id=?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrDomainNotEmpty
	}
	res, err := tx.Exec(`DELETE FROM domains WHERE id=?`, id)
	if err != nil {
		return err
	}
	if c, _ := res.RowsAffected(); c == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := s.deletePanelDomainRows(id); err != nil {
		log.Printf("store: domain %d deleted but its panel rows remain: %v", id, err)
		return fmt.Errorf("domain deleted, panel cleanup failed: %w", err)
	}
	return nil
}

// deletePanelDomainRows removes everything the panel DB holds for domain id.
func (s *Store) deletePanelDomainRows(id int64) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, tbl := range []string{"admin_domains", "dkim_keys", "dns_checks"} {
		if _, err := tx.Exec(`DELETE FROM `+tbl+` WHERE domain_id=?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
