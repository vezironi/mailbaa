package store

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// TOTPState is an admin's second factor configuration.
type TOTPState struct {
	SecretEnc string // secret.Seal'ed base32 secret; "" when none
	Enabled   bool   // set once setup was confirmed with a valid code
	LastStep  int64  // last accepted time step
}

// TOTPState returns the admin's TOTP configuration or ErrNotFound.
func (s *Store) TOTPState(adminID int64) (TOTPState, error) {
	var st TOTPState
	var en int
	err := s.PanelDB.QueryRow(`SELECT totp_secret_enc, totp_enabled, totp_last_step FROM admins WHERE id=?`, adminID).
		Scan(&st.SecretEnc, &en, &st.LastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return TOTPState{}, ErrNotFound
	}
	st.Enabled = en != 0
	return st, err
}

// SetTOTPPending stores a new, not yet confirmed secret. It returns
// ErrExists when 2FA is already enabled (the secret is then kept).
func (s *Store) SetTOTPPending(adminID int64, secretEnc string) error {
	res, err := s.PanelDB.Exec(`UPDATE admins SET totp_secret_enc=? WHERE id=? AND totp_enabled=0`, secretEnc, adminID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.TOTPState(adminID); err != nil {
			return err
		}
		return ErrExists
	}
	return nil
}

// UseTOTPStep records step as used if it is later than the last accepted
// one. It reports false for a replayed (same or earlier) step; the check
// and the update are one statement, so two concurrent logins with the same
// code cannot both succeed.
func (s *Store) UseTOTPStep(adminID, step int64) (bool, error) {
	res, err := s.PanelDB.Exec(`UPDATE admins SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, adminID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// EnableTOTP turns 2FA on for the pending secret, consuming the confirming
// code's step, and stores the recovery code hashes (replacing any old ones).
// It returns ErrNotFound when there is no pending secret and ErrExists when
// the step was already used.
func (s *Store) EnableTOTP(adminID, step int64, codeHashes []string) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE admins SET totp_enabled=1, totp_last_step=? WHERE id=? AND totp_enabled=0 AND totp_secret_enc<>'' AND totp_last_step<?`,
		step, adminID, step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var en int
		if err := tx.QueryRow(`SELECT totp_enabled FROM admins WHERE id=?`, adminID).Scan(&en); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return ErrExists
	}
	if err := replaceRecoveryCodes(tx, adminID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

// DisableTOTP removes the secret and the recovery codes and ends pending
// second-factor logins.
func (s *Store) DisableTOTP(adminID int64) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE admins SET totp_enabled=0, totp_secret_enc='' WHERE id=?`, adminID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE admin_id=?`, adminID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM pending_2fa WHERE admin_id=?`, adminID); err != nil {
		return err
	}
	return tx.Commit()
}

const (
	recoveryCount    = 10
	recoveryLen      = 10
	recoveryAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" // base32
)

// NewRecoveryCodes returns 10 random codes, shown as "ABCDE-FGHIJ" (50
// bits each), and their bcrypt hashes.
func NewRecoveryCodes() (plain, hashes []string, err error) {
	buf := make([]byte, recoveryLen)
	for range recoveryCount {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		c := make([]byte, recoveryLen)
		for i, b := range buf {
			c[i] = recoveryAlphabet[b&31] // 256 is a multiple of 32: uniform
		}
		h, err := bcrypt.GenerateFromPassword(c, bcrypt.DefaultCost)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, string(c[:5])+"-"+string(c[5:]))
		hashes = append(hashes, string(h))
	}
	return plain, hashes, nil
}

// normRecovery uppercases a typed code and drops dashes and spaces.
func normRecovery(in string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(in)))
}

func replaceRecoveryCodes(tx *sql.Tx, adminID int64, hashes []string) error {
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE admin_id=?`, adminID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes(admin_id, code_hash) VALUES(?,?)`, adminID, h); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceRecoveryCodes stores a new set; every old code stops working.
func (s *Store) ReplaceRecoveryCodes(adminID int64, hashes []string) error {
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceRecoveryCodes(tx, adminID, hashes); err != nil {
		return err
	}
	return tx.Commit()
}

// UseRecoveryCode marks a matching unused code as used and reports whether
// there was one.
func (s *Store) UseRecoveryCode(adminID int64, code string) (bool, error) {
	code = normRecovery(code)
	if len(code) != recoveryLen {
		return false, nil
	}
	rows, err := s.PanelDB.Query(`SELECT id, code_hash FROM recovery_codes WHERE admin_id=? AND used_at IS NULL`, adminID)
	if err != nil {
		return false, err
	}
	type rc struct {
		id   int64
		hash string
	}
	var codes []rc
	for rows.Next() {
		var c rc
		if err := rows.Scan(&c.id, &c.hash); err != nil {
			rows.Close()
			return false, err
		}
		codes = append(codes, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, c := range codes {
		if bcrypt.CompareHashAndPassword([]byte(c.hash), []byte(code)) != nil {
			continue
		}
		res, err := s.PanelDB.Exec(`UPDATE recovery_codes SET used_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=? AND used_at IS NULL`, c.id)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n == 1, err
	}
	return false, nil
}

// RecoveryCodesLeft counts the admin's unused recovery codes.
func (s *Store) RecoveryCodesLeft(adminID int64) (int, error) {
	var n int
	err := s.PanelDB.QueryRow(`SELECT count(*) FROM recovery_codes WHERE admin_id=? AND used_at IS NULL`, adminID).Scan(&n)
	return n, err
}

const (
	// TOTPMaxFailures second-factor failures on the logged-in 2FA pages lock
	// those actions until TOTPLockout after the last failure.
	TOTPMaxFailures = 5
	TOTPLockout     = 15 * time.Minute
)

// ReserveTOTPAttempt counts one second-factor attempt of a logged-in admin
// before it is checked, so parallel requests cannot exceed the budget. A
// counter whose last failure is older than TOTPLockout starts over. It
// reports false while the admin is locked; on a correct code the caller
// calls ClearTOTPFailures.
func (s *Store) ReserveTOTPAttempt(adminID int64, now time.Time) (bool, error) {
	ts := now.UTC().Format(timeFormat)
	stale := now.UTC().Add(-TOTPLockout).Format(timeFormat)
	tx, err := s.PanelDB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE admins SET totp_fails=0 WHERE id=? AND totp_fail_last<?`, adminID, stale); err != nil {
		return false, err
	}
	res, err := tx.Exec(`UPDATE admins SET totp_fails=totp_fails+1, totp_fail_last=? WHERE id=? AND totp_fails<?`,
		ts, adminID, TOTPMaxFailures)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

// ClearTOTPFailures resets the failure counter after a correct code.
func (s *Store) ClearTOTPFailures(adminID int64) error {
	_, err := s.PanelDB.Exec(`UPDATE admins SET totp_fails=0, totp_fail_last='' WHERE id=?`, adminID)
	return err
}
