package store

import (
	"database/sql"
	"errors"
	"strings"

	"golang.org/x/net/idna"
)

// Alias maps Source to one or more Goto addresses. A Source of "@domain" is
// the domain's catch-all. Goto is stored comma-separated in the database.
type Alias struct {
	ID, DomainID int64
	Source       string
	Goto         []string
	Active       bool
}

// DomainAlias makes every address of the target domain reachable under Name.
type DomainAlias struct {
	ID, TargetDomainID int64
	Name, DisplayName  string
	Active             bool
}

// normalizeGotos parses, lowercases and de-duplicates the targets. External
// addresses are allowed; an empty list is ErrInvalidAddress.
func normalizeGotos(in []string) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, g := range in {
		local, domain, err := ParseAddress(g)
		if err != nil {
			return nil, ErrInvalidAddress
		}
		addr := local + "@" + domain
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		return nil, ErrInvalidAddress
	}
	return out, nil
}

// normalizeSource parses "local@domain" or the catch-all form "@domain".
func normalizeSource(in string) (local, domain string, err error) {
	s := strings.TrimSpace(in)
	if strings.HasPrefix(s, "@") {
		if strings.Contains(s[1:], "@") {
			return "", "", ErrInvalidAddress
		}
		if domain, _, err = NormalizeDomain(s[1:]); err != nil {
			return "", "", ErrInvalidAddress
		}
		return "", domain, nil
	}
	return ParseAddress(s)
}

func mailboxExists(tx *sql.Tx, address string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM mailboxes m JOIN domains d ON d.id = m.domain_id
		WHERE m.local_part || '@' || d.name = ?`, address).Scan(&n)
	return n > 0, err
}

// CreateAlias adds an alias whose source must belong to the domain; "@domain"
// creates the catch-all. A source that is an existing mailbox is ErrExists
// (mailbox forwarding goes through SetForwarding).
func (s *Store) CreateAlias(domainID int64, source string, gotos []string) (Alias, error) {
	local, domain, err := normalizeSource(source)
	if err != nil {
		return Alias{}, err
	}
	targets, err := normalizeGotos(gotos)
	if err != nil {
		return Alias{}, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return Alias{}, err
	}
	defer tx.Rollback()
	d, err := txDomain(tx, domainID)
	if err != nil {
		return Alias{}, err
	}
	if domain != d.Name {
		return Alias{}, ErrInvalidAddress
	}
	src := local + "@" + domain
	if exists, err := mailboxExists(tx, src); err != nil {
		return Alias{}, err
	} else if exists {
		return Alias{}, ErrExists
	}
	res, err := tx.Exec(`INSERT INTO aliases(domain_id, source, goto, active) VALUES(?,?,?,1)`,
		domainID, src, strings.Join(targets, ","))
	if err != nil {
		if isUnique(err) {
			return Alias{}, ErrExists
		}
		return Alias{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Alias{}, err
	}
	if err := tx.Commit(); err != nil {
		return Alias{}, err
	}
	return Alias{ID: id, DomainID: domainID, Source: src, Goto: targets, Active: true}, nil
}

// MaxForwardTargets caps a mailbox's forwarding targets (ruling R41; the
// mailbox itself, kept as a copy, does not count). More targets need an
// alias made by an admin.
const MaxForwardTargets = 5

// SetForwarding forwards a mailbox's mail to targets through an alias whose
// source is the mailbox address. With keepCopy the mailbox itself stays in
// goto. Empty targets remove the forwarding. More than MaxForwardTargets
// distinct targets other than the mailbox is ErrTooManyForwards.
func (s *Store) SetForwarding(mailboxID int64, targets []string, keepCopy bool) error {
	var gotos []string
	if len(targets) > 0 {
		var err error
		if gotos, err = normalizeGotos(targets); err != nil {
			return err
		}
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var domainID int64
	var addr string
	err = tx.QueryRow(`SELECT m.domain_id, m.local_part || '@' || d.name
		FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE m.id=?`, mailboxID).Scan(&domainID, &addr)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if len(gotos) == 0 {
		if _, err := tx.Exec(`DELETE FROM aliases WHERE source=?`, addr); err != nil {
			return err
		}
		return tx.Commit()
	}
	list := []string{}
	if keepCopy {
		list = append(list, addr)
	}
	n := 0
	for _, g := range gotos {
		if g != addr {
			list = append(list, g)
			n++
		}
	}
	if n > MaxForwardTargets {
		return ErrTooManyForwards
	}
	if len(list) == 0 { // only target was the mailbox itself
		list = append(list, addr)
	}
	if _, err := tx.Exec(`INSERT INTO aliases(domain_id, source, goto, active) VALUES(?,?,?,1)
		ON CONFLICT(source) DO UPDATE SET goto=excluded.goto, active=1`,
		domainID, addr, strings.Join(list, ",")); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAliases returns the domain's aliases (including mailbox forwardings and
// the catch-all) ordered by source.
func (s *Store) ListAliases(domainID int64) ([]Alias, error) {
	rows, err := s.DB.Query(`SELECT id, domain_id, source, goto, active FROM aliases
		WHERE domain_id=? ORDER BY source`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alias{}
	for rows.Next() {
		var a Alias
		var gotos string
		var active int
		if err := rows.Scan(&a.ID, &a.DomainID, &a.Source, &gotos, &active); err != nil {
			return nil, err
		}
		a.Goto = strings.Split(gotos, ",")
		a.Active = active != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAlias removes an alias by id.
func (s *Store) DeleteAlias(id int64) error {
	return deleteByID(s.DB, `DELETE FROM aliases WHERE id=?`, id)
}

// CreateDomainAlias adds aliasName as an alias of the target domain. A name
// that is already a domain or a domain alias is ErrExists.
func (s *Store) CreateDomainAlias(aliasName string, targetDomainID int64) error {
	ascii, _, err := NormalizeDomain(aliasName)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := txDomain(tx, targetDomainID); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM domains WHERE name=?`, ascii).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	if _, err := tx.Exec(`INSERT INTO domain_aliases(alias_name, target_domain_id, active) VALUES(?,?,1)`,
		ascii, targetDomainID); err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	return tx.Commit()
}

// ListDomainAliases returns the aliases of a target domain ordered by name.
func (s *Store) ListDomainAliases(targetDomainID int64) ([]DomainAlias, error) {
	rows, err := s.DB.Query(`SELECT id, target_domain_id, alias_name, active FROM domain_aliases
		WHERE target_domain_id=? ORDER BY alias_name`, targetDomainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainAlias{}
	for rows.Next() {
		var da DomainAlias
		var active int
		if err := rows.Scan(&da.ID, &da.TargetDomainID, &da.Name, &active); err != nil {
			return nil, err
		}
		da.Active = active != 0
		if u, err := idna.Lookup.ToUnicode(da.Name); err == nil {
			da.DisplayName = u
		} else {
			da.DisplayName = da.Name
		}
		out = append(out, da)
	}
	return out, rows.Err()
}

// DeleteDomainAlias removes a domain alias by id.
func (s *Store) DeleteDomainAlias(id int64) error {
	return deleteByID(s.DB, `DELETE FROM domain_aliases WHERE id=?`, id)
}

func deleteByID(db *sql.DB, q string, id int64) error {
	res, err := db.Exec(q, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetAlias returns an alias by id or ErrNotFound.
func (s *Store) GetAlias(id int64) (Alias, error) {
	var a Alias
	var gotos string
	var active int
	err := s.DB.QueryRow(`SELECT id, domain_id, source, goto, active FROM aliases WHERE id=?`, id).
		Scan(&a.ID, &a.DomainID, &a.Source, &gotos, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return Alias{}, ErrNotFound
	}
	if err != nil {
		return Alias{}, err
	}
	a.Goto = strings.Split(gotos, ",")
	a.Active = active != 0
	return a, nil
}

// GetDomainAlias returns a domain alias by id or ErrNotFound.
func (s *Store) GetDomainAlias(id int64) (DomainAlias, error) {
	var da DomainAlias
	var active int
	err := s.DB.QueryRow(`SELECT id, target_domain_id, alias_name, active FROM domain_aliases WHERE id=?`, id).
		Scan(&da.ID, &da.TargetDomainID, &da.Name, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainAlias{}, ErrNotFound
	}
	if err != nil {
		return DomainAlias{}, err
	}
	da.Active = active != 0
	da.DisplayName = unicodeName(da.Name)
	return da, nil
}

// unicodeName converts a punycode domain to Unicode for display, falling
// back to the input.
func unicodeName(ascii string) string {
	if u, err := idna.Lookup.ToUnicode(ascii); err == nil {
		return u
	}
	return ascii
}
