package store

import (
	"database/sql"
	"errors"
	"strings"
	"sync"

	"mailbaa/internal/authz"
	"mailbaa/internal/passwd"
)

// Admin is a panel administrator. Role is "super" or "domain"; a super admin
// has no DomainIDs (all domains are implied).
type Admin struct {
	ID        int64
	Username  string
	Role      string
	Active    bool
	DomainIDs []int64
	// TOTPEnabled is true once the admin confirmed two-factor setup.
	TOTPEnabled bool
}

// Principal converts the admin into an authorization principal.
func (a Admin) Principal() authz.Principal {
	return authz.Principal{AdminID: a.ID, Role: a.Role, DomainIDs: a.DomainIDs}
}

func normUsername(u string) (string, error) {
	u = strings.ToLower(strings.TrimSpace(u))
	if u == "" {
		return "", ErrInvalidName
	}
	return u, nil
}

func validRole(r string) bool { return r == authz.RoleSuper || r == authz.RoleDomain }

const adminCols = `id, username, role, active, totp_enabled`

func scanAdmin(r scanner) (Admin, error) {
	var a Admin
	var active, totp int
	if err := r.Scan(&a.ID, &a.Username, &a.Role, &active, &totp); err != nil {
		return Admin{}, err
	}
	a.Active = active != 0
	a.TOTPEnabled = totp != 0
	return a, nil
}

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}

func loadAdminDomains(q queryer, a *Admin) error {
	a.DomainIDs = []int64{}
	rows, err := q.Query(`SELECT domain_id FROM admin_domains WHERE admin_id=? ORDER BY domain_id`, a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		a.DomainIDs = append(a.DomainIDs, id)
	}
	return rows.Err()
}

// setAdminDomains replaces the admin's domain assignments inside tx (a panel
// DB transaction). admin_domains.domain_id has no foreign key (domains live in
// the mail DB), so every id is checked against the mail DB first: an unknown
// id is ErrNotFound and nothing changes.
func (s *Store) setAdminDomains(tx *sql.Tx, adminID int64, role string, ids []int64) error {
	if role == authz.RoleDomain && len(ids) > 0 {
		if err := s.checkDomainIDs(ids); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM admin_domains WHERE admin_id=?`, adminID); err != nil {
		return err
	}
	if role != authz.RoleDomain {
		return nil
	}
	for _, id := range ids {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO admin_domains(admin_id, domain_id) VALUES(?,?)`, adminID, id); err != nil {
			return err
		}
	}
	return nil
}

// checkDomainIDs returns ErrNotFound unless every id names a domain in the
// mail DB.
func (s *Store) checkDomainIDs(ids []int64) error {
	uniq := map[int64]bool{}
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if !uniq[id] {
			uniq[id] = true
			args = append(args, id)
		}
	}
	var n int
	q := `SELECT count(*) FROM domains WHERE id IN (?` + strings.Repeat(",?", len(args)-1) + `)`
	if err := s.DB.QueryRow(q, args...).Scan(&n); err != nil {
		return err
	}
	if n != len(args) {
		return ErrNotFound // nonexistent domain id
	}
	return nil
}

// CreateAdmin inserts an admin. Usernames are trimmed and lowercased; the
// role must be "super" or "domain" (else ErrInvalidRole). domainIDs apply to
// domain admins only and are ignored for super admins.
func (s *Store) CreateAdmin(username, password, role string, domainIDs []int64) (Admin, error) {
	u, err := normUsername(username)
	if err != nil {
		return Admin{}, err
	}
	if !validRole(role) {
		return Admin{}, ErrInvalidRole
	}
	hash, err := passwd.Hash(password)
	if err != nil {
		return Admin{}, err
	}
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return Admin{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO admins(username, password_hash, role, active) VALUES(?,?,?,1)`, u, hash, role)
	if err != nil {
		if isUnique(err) {
			return Admin{}, ErrExists
		}
		return Admin{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Admin{}, err
	}
	if err := s.setAdminDomains(tx, id, role, domainIDs); err != nil {
		return Admin{}, err
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, err
	}
	return s.GetAdmin(id)
}

func (s *Store) getAdmin(where string, arg any) (Admin, error) {
	a, err := scanAdmin(s.PanelDB.QueryRow(`SELECT `+adminCols+` FROM admins WHERE `+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	if err != nil {
		return Admin{}, err
	}
	if err := loadAdminDomains(s.PanelDB, &a); err != nil {
		return Admin{}, err
	}
	return a, nil
}

// GetAdmin returns an admin by id or ErrNotFound.
func (s *Store) GetAdmin(id int64) (Admin, error) { return s.getAdmin(`id=?`, id) }

// GetAdminByUsername looks up by (case-insensitive, trimmed) username.
func (s *Store) GetAdminByUsername(u string) (Admin, error) {
	n, err := normUsername(u)
	if err != nil {
		return Admin{}, ErrNotFound
	}
	return s.getAdmin(`username=?`, n)
}

// ListAdmins returns all admins ordered by username.
func (s *Store) ListAdmins() ([]Admin, error) {
	rows, err := s.PanelDB.Query(`SELECT ` + adminCols + ` FROM admins ORDER BY username`)
	if err != nil {
		return nil, err
	}
	out := []Admin{}
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err := loadAdminDomains(s.PanelDB, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// otherActiveSupers counts active super admins other than id.
func otherActiveSupers(tx *sql.Tx, id int64) (int, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM admins WHERE role='super' AND active=1 AND id<>?`, id).Scan(&n)
	return n, err
}

// UpdateAdmin updates role, active flag and domain assignments (username and
// password are untouched). Demoting or deactivating the last active super
// admin returns authz.ErrLastSuperAdmin.
func (s *Store) UpdateAdmin(a Admin) error {
	if !validRole(a.Role) {
		return ErrInvalidRole
	}
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var curRole string
	var curActive int
	err = tx.QueryRow(`SELECT role, active FROM admins WHERE id=?`, a.ID).Scan(&curRole, &curActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	wasActiveSuper := curRole == authz.RoleSuper && curActive != 0
	staysActiveSuper := a.Role == authz.RoleSuper && a.Active
	if wasActiveSuper && !staysActiveSuper {
		n, err := otherActiveSupers(tx, a.ID)
		if err != nil {
			return err
		}
		if n == 0 {
			return authz.ErrLastSuperAdmin
		}
	}
	if _, err := tx.Exec(`UPDATE admins SET role=?, active=? WHERE id=?`, a.Role, b2i(a.Active), a.ID); err != nil {
		return err
	}
	if err := s.setAdminDomains(tx, a.ID, a.Role, a.DomainIDs); err != nil {
		return err
	}
	return tx.Commit()
}

// SetAdminPassword replaces the admin's password hash and ends all of the
// admin's pending 2FA logins and panel sessions except the one whose token hash is keepSession
// (empty: end them all), so a changed password locks out old logins.
func (s *Store) SetAdminPassword(id int64, pw, keepSession string) error {
	hash, err := passwd.Hash(pw)
	if err != nil {
		return err
	}
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE admins SET password_hash=? WHERE id=?`, hash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE admin_id=? AND token_hash<>?`, id, keepSession); err != nil {
		return err
	}
	// A half-finished 2FA login was started with the old password.
	if _, err := tx.Exec(`DELETE FROM pending_2fa WHERE admin_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteAdmin removes an admin; the last active super admin is protected.
func (s *Store) DeleteAdmin(id int64) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var role string
	var active int
	err = tx.QueryRow(`SELECT role, active FROM admins WHERE id=?`, id).Scan(&role, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if role == authz.RoleSuper && active != 0 {
		n, err := otherActiveSupers(tx, id)
		if err != nil {
			return err
		}
		if n == 0 {
			return authz.ErrLastSuperAdmin
		}
	}
	if _, err := tx.Exec(`DELETE FROM admins WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// CheckAdminLogin verifies credentials. Unknown, inactive or wrong-password
// all return ErrNotFound; a dummy comparison equalizes timing for unknown users.
func (s *Store) CheckAdminLogin(username, password string) (Admin, error) {
	u, err := normUsername(username)
	var hash string
	var active int
	var id int64
	found := false
	if err == nil {
		err = s.PanelDB.QueryRow(`SELECT id, password_hash, active FROM admins WHERE username=?`, u).Scan(&id, &hash, &active)
		if err == nil {
			found = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return Admin{}, err
		}
	}
	if !found {
		dummyOnce.Do(func() { dummyHash, _ = passwd.Hash("mailbaa-dummy-password") })
		passwd.Verify(dummyHash, password)
		return Admin{}, ErrNotFound
	}
	ok := passwd.Verify(hash, password)
	if !ok || active == 0 {
		return Admin{}, ErrNotFound
	}
	return s.GetAdmin(id)
}
