package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"mailbaa/internal/dnscheck"
)

// serverDNSCheckKey is the settings key holding the last server check.
const serverDNSCheckKey = "server_dns_check"

// SaveDNSCheck stores r as the domain's last DNS check, replacing the
// previous one.
func (s *Store) SaveDNSCheck(domainID int64, r dnscheck.Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.PanelDB.Exec(`INSERT INTO dns_checks(domain_id, checked_at, result_json) VALUES(?,?,?)
		ON CONFLICT(domain_id) DO UPDATE SET checked_at=excluded.checked_at, result_json=excluded.result_json`,
		domainID, r.CheckedAt.UTC().Format(time.RFC3339), string(b))
	if err != nil {
		return err
	}
	// The domain may have been deleted while the check ran; never leave a
	// result behind for an id a new domain could get.
	if _, err := s.GetDomain(domainID); errors.Is(err, ErrNotFound) {
		_, err = s.PanelDB.Exec(`DELETE FROM dns_checks WHERE domain_id=?`, domainID)
		return err
	}
	return nil
}

// LastDNSCheck returns the domain's last stored DNS check; ok is false
// when the domain was never checked.
func (s *Store) LastDNSCheck(domainID int64) (r dnscheck.Report, ok bool, err error) {
	var js string
	err = s.PanelDB.QueryRow(`SELECT result_json FROM dns_checks WHERE domain_id=?`, domainID).Scan(&js)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		return r, false, err
	}
	return r, true, nil
}

// SaveServerDNSCheck stores the last server check in settings.
func (s *Store) SaveServerDNSCheck(r dnscheck.Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.SetSetting(serverDNSCheckKey, string(b))
}

// LastServerDNSCheck returns the last server check; ok is false when the
// server was never checked.
func (s *Store) LastServerDNSCheck() (r dnscheck.Report, ok bool, err error) {
	js, err := s.GetSetting(serverDNSCheckKey)
	if errors.Is(err, ErrNotFound) || (err == nil && js == "") {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		return r, false, err
	}
	return r, true, nil
}
