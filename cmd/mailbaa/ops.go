package main

import (
	"crypto/tls"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mailbaa/internal/backup"
	"mailbaa/internal/db"
	"mailbaa/internal/store"
)

// defaultBackupStaging is where `mailbaa backup-db` writes the database
// snapshots for the host backup (scripts/mailbaa backup) by default: the
// mb-backup volume, mounted only in the panel container.
const defaultBackupStaging = "/data/backups/staging"

// runAdminReset2FA is the offline recovery for an admin (typically the only
// super admin) who lost the authenticator and the recovery codes: it removes
// the TOTP secret, the recovery codes and pending second-factor logins.
//
//	docker compose exec panel mailbaa admin reset-2fa -username admin
func runAdminReset2FA(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("admin reset-2fa", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", defaultDB, "mail database path (shared with Postfix/Dovecot)")
	panelPath := fs.String("panel-db", defaultPanelDB, "panel-only database path")
	username := fs.String("username", "", "admin username")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*username) == "" || fs.NArg() != 0 {
		fmt.Fprintln(stdout, "error: -username is required")
		return 2
	}
	st, closeDBs, err := openStore(*path, *panelPath)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer closeDBs()
	a, err := st.GetAdminByUsername(*username)
	if errors.Is(err, store.ErrNotFound) {
		fmt.Fprintf(stdout, "error: no admin %q\n", *username)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	if err := st.DisableTOTP(a.ID); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "2FA reset for %s: TOTP secret and recovery codes removed.\n", a.Username)
	fmt.Fprintln(stdout, "UYARI: bu hesap artık yalnızca şifreyle giriş yapabilir. Giriş yapıp Hesabım > İki adımlı doğrulama'dan 2FA'yı hemen yeniden açın.")
	fmt.Fprintln(stdout, "WARNING: this account now logs in with the password alone; log in and enable 2FA again right away.")
	return 0
}

// runBackupDB writes consistent snapshots of both databases (VACUUM INTO,
// safe while the stack serves) as mail.db and panel.db into -out, and
// prints "hostname=<name>" (from the panel DB) for the backup manifest.
func runBackupDB(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("backup-db", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", defaultDB, "mail database path (shared with Postfix/Dovecot)")
	panelPath := fs.String("panel-db", defaultPanelDB, "panel-only database path")
	out := fs.String("out", defaultBackupStaging, "output directory (created 0700)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*out) == "" || fs.NArg() != 0 {
		fmt.Fprintln(stdout, "error: -out is required")
		return 2
	}
	mail, err := db.Open(*path)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer mail.Close()
	panel, err := db.OpenPanel(*panelPath)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer panel.Close()
	if err := backup.SnapshotDBs(mail, panel, *out); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	var host string
	if err := panel.QueryRow(`SELECT value FROM settings WHERE key='hostname'`).Scan(&host); err != nil && !errors.Is(err, sql.ErrNoRows) {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "snapshots written to %s (%s, %s)\n", *out, backup.MailDBName, backup.PanelDBName)
	fmt.Fprintf(stdout, "hostname=%s\n", strings.TrimSpace(host))
	return 0
}

// runHealth asks the local panel for its login page; exit 0 when it answers
// 200 (the panel started: key check passed, migrations applied, listening).
func runHealth(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stdout)
	def := "https://127.0.0.1:443/login"
	if os.Getenv("MAILBAA_PROXY") == "true" {
		// Proxy mode (docker-compose.proxy.yml): plain HTTP on :8080.
		def = "http://127.0.0.1:8080/login"
	}
	u := fs.String("url", def, "panel URL to fetch (default: the HTTPS listener, or :8080 when MAILBAA_PROXY=true)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		// The local panel's own (maybe self-signed) certificate.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}}
	resp, err := c.Get(*u)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(stdout, "error: panel answered", resp.StatusCode)
		return 1
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

// runIntegrityCheck opens each SQLite file and runs PRAGMA integrity_check;
// exit 0 only when every file answers "ok". scripts/mailbaa restore runs it
// on the archived snapshots before it stops anything.
func runIntegrityCheck(args []string, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, "usage: mailbaa integrity-check <db file>...")
		return 2
	}
	code := 0
	for _, p := range args {
		res, err := integrityCheck(p)
		if err != nil {
			fmt.Fprintf(stdout, "%s: error: %v\n", p, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: %s\n", p, res)
		if res != "ok" {
			code = 1
		}
	}
	return code
}

func integrityCheck(path string) (string, error) {
	if fi, err := os.Stat(path); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return "", errors.New("not a non-empty regular file")
	}
	d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return "", err
	}
	defer d.Close()
	var res string
	if err := d.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil {
		return "", err
	}
	return res, nil
}
