// Package db opens the SQLite databases and applies their migrations: the
// mail DB shared with Postfix/Dovecot (Open/Migrate) and the panel-only DB
// holding admins, sessions and secrets (OpenPanel/MigratePanel).
package db

import (
	"database/sql"
	"embed"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

//go:embed panel_migrations/*.sql
var panelMigrationFS embed.FS

// Open opens (creating if needed) the database at path with WAL,
// busy_timeout=5000 and foreign_keys=ON applied to every connection.
func Open(path string) (*sql.DB, error) {
	dsn := "file:" + filepath.ToSlash(path) +
		"?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := d.Ping(); err != nil {
		d.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return d, nil
}

// OpenPanel opens (creating if needed) the panel-only database at path with
// the same pragmas as Open.
func OpenPanel(path string) (*sql.DB, error) { return Open(path) }

// Migrate applies the mail DB migrations not yet recorded in schema_migrations.
func Migrate(d *sql.DB) error { return migrate(d, migrationFS, "migrations") }

// MigratePanel applies the panel DB migrations (a separate embedded set with
// its own schema_migrations table inside the panel DB).
func MigratePanel(d *sql.DB) error {
	return migrate(d, panelMigrationFS, "panel_migrations")
}

func migrate(d *sql.DB, fsys embed.FS, dir string) error {
	if _, err := d.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		return err
	}
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		return err
	}
	type mig struct {
		version int
		file    string
	}
	var migs []mig
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		v, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("bad migration name %q", name)
		}
		migs = append(migs, mig{v, name})
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].version < migs[j].version })

	for _, m := range migs {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		body, err := fsys.ReadFile(dir + "/" + m.file)
		if err != nil {
			return err
		}
		tx, err := d.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.file, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version) VALUES(?)`, m.version); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
