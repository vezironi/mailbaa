// Package backup makes consistent copies of the two SQLite databases
// (VACUUM INTO, safe while the panel, Postfix and Dovecot keep writing) and
// the panel's scheduled local backup archives.
//
// Archive format (shared with the host script scripts/mailbaa, so
// `scripts/mailbaa restore` restores either): a gzip'ed tar holding
//
//	manifest     key=value lines (format, created, source, hostname, volumes, ...)
//	SHA256SUMS   "<hex>  <file>" for every other member, sha256sum -c format
//	db.tar       mail.db and panel.db snapshots
//	<volume>.tar one plain tar per backed-up volume (mb-panel without panel.db*,
//	             mb-dkim, mb-agent, and in host backups mb-certs, mb-vmail, ...)
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Format is the archive format version written to the manifest.
const Format = "1"

// File names of the snapshots inside db.tar and of backup-db's output.
const (
	MailDBName  = "mail.db"
	PanelDBName = "panel.db"
)

// SnapshotDB writes a consistent copy of d to dst with VACUUM INTO: one
// read transaction, so concurrent writers neither block nor tear it. dst is
// replaced atomically (written to a temporary name first) with mode 0600.
func SnapshotDB(d *sql.DB, dst string) error {
	dir := filepath.Dir(dst)
	tmp := filepath.Join(dir, "."+filepath.Base(dst)+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := d.Exec(`VACUUM INTO ?`, tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("vacuum into %s: %w", dst, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// SnapshotDBs writes mail.db and panel.db into dir (created 0700).
func SnapshotDBs(mail, panel *sql.DB, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := SnapshotDB(mail, filepath.Join(dir, MailDBName)); err != nil {
		return err
	}
	return SnapshotDB(panel, filepath.Join(dir, PanelDBName))
}

// Sources are what a scheduled (panel-side) backup contains: both database
// snapshots, the secret key, the DKIM directory and the agent directory
// (token, auth policy files, relay.json, Dovecot master password). Mail
// (Maildir) is not included: the host backup (scripts/mailbaa backup) takes it.
type Sources struct {
	MailDB, PanelDB *sql.DB
	SecretKeyFile   string
	DKIMDir         string
	AgentDir        string // empty = skip
	Hostname        string
}

// ArchivePrefix and ArchiveSuffix frame the scheduled archive names:
// mailbaa-20261218T030000Z.tar.gz (UTC; names sort by time).
const (
	ArchivePrefix = "mailbaa-"
	ArchiveSuffix = ".tar.gz"
)

// ArchiveName returns the archive file name for t.
func ArchiveName(t time.Time) string {
	return ArchivePrefix + t.UTC().Format("20060102T150405Z") + ArchiveSuffix
}

// WriteArchive writes a scheduled backup archive into dir (created 0700)
// and returns its path. The file is mode 0600 and appears under its final
// name only when complete.
func WriteArchive(src Sources, dir string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(dir, ".stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	if err := SnapshotDBs(src.MailDB, src.PanelDB, stage); err != nil {
		return "", err
	}

	members := map[string][]byte{}
	var order []string
	add := func(name string, b []byte) { members[name] = b; order = append(order, name) }

	dbTar, err := tarFiles([]tarEntry{
		{Name: MailDBName, Path: filepath.Join(stage, MailDBName), Mode: 0o660, UID: 5002, GID: 5001},
		{Name: PanelDBName, Path: filepath.Join(stage, PanelDBName), Mode: 0o600, UID: 5002, GID: 5002},
	})
	if err != nil {
		return "", err
	}
	add("db.tar", dbTar)
	panelTar, err := tarFiles([]tarEntry{{Name: "secret.key", Path: src.SecretKeyFile, Mode: 0o600, UID: 5002, GID: 5002}})
	if err != nil {
		return "", err
	}
	add("mb-panel.tar", panelTar)
	vols := []string{"db", "mb-panel"}
	dkimTar, err := tarDir(src.DKIMDir, 5002, 5001)
	if err != nil {
		return "", err
	}
	add("mb-dkim.tar", dkimTar)
	vols = append(vols, "mb-dkim")
	if src.AgentDir != "" {
		agentTar, err := tarDir(src.AgentDir, 5002, 5002)
		if err != nil {
			return "", err
		}
		add("mb-agent.tar", agentTar)
		vols = append(vols, "mb-agent")
	}

	manifest := fmt.Sprintf("format=%s\ncreated=%s\nsource=panel\nhostname=%s\nvolumes=%s\nwith_queue=0\n",
		Format, now.UTC().Format(time.RFC3339), src.Hostname, strings.Join(vols, " "))
	members["manifest"] = []byte(manifest)
	order = append([]string{"manifest"}, order...)
	var sums strings.Builder
	for _, name := range order {
		h := sha256.Sum256(members[name])
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	members["SHA256SUMS"] = []byte(sums.String())
	order = append(order, "SHA256SUMS")

	final := filepath.Join(dir, ArchiveName(now))
	tmp, err := os.CreateTemp(dir, ".archive-*.tmp")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, fs.ErrPermission) {
		tmp.Close()
		return "", err
	}
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	for _, name := range order {
		b := members[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: now, Typeflag: tar.TypeReg}); err != nil {
			tmp.Close()
			return "", err
		}
		if _, err := tw.Write(b); err != nil {
			tmp.Close()
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		return "", err
	}
	return final, nil
}

type tarEntry struct {
	Name     string
	Path     string
	Mode     int64
	UID, GID int
}

func tarFiles(entries []tarEntry) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		b, err := os.ReadFile(e.Path)
		if err != nil {
			return nil, err
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.Name, Mode: e.Mode, Size: int64(len(b)), Uid: e.UID, Gid: e.GID,
			ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// tarDir archives the regular files and directories under root (relative
// names, symlinks and special files skipped). A missing root gives an empty
// tar. Hidden temporary files (".*.tmp") are skipped.
func tarDir(root string, uid, gid int) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root && errors.Is(err, fs.ErrNotExist) {
				return filepath.SkipAll
			}
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{Name: rel + "/", Mode: int64(info.Mode().Perm()), Uid: uid, Gid: gid,
				ModTime: info.ModTime(), Typeflag: tar.TypeDir})
		case info.Mode().IsRegular():
			if strings.HasPrefix(d.Name(), ".") && strings.HasSuffix(d.Name(), ".tmp") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := tw.WriteHeader(&tar.Header{Name: rel, Mode: int64(info.Mode().Perm()), Uid: uid, Gid: gid,
				Size: int64(len(b)), ModTime: info.ModTime(), Typeflag: tar.TypeReg}); err != nil {
				return err
			}
			_, err = tw.Write(b)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Archive is one scheduled backup file.
type Archive struct {
	Name string
	Size int64
	Time time.Time
}

// List returns dir's scheduled archives, newest first.
func List(dir string) ([]Archive, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Archive
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(n, ArchivePrefix) || !strings.HasSuffix(n, ArchiveSuffix) {
			continue
		}
		ts, err := time.Parse("20060102T150405Z", strings.TrimSuffix(strings.TrimPrefix(n, ArchivePrefix), ArchiveSuffix))
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Archive{Name: n, Size: info.Size(), Time: ts})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// Prune deletes the oldest archives in dir beyond keep (keep < 1 counts as
// 1) and returns the removed names.
func Prune(dir string, keep int) ([]string, error) {
	if keep < 1 {
		keep = 1
	}
	list, err := List(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, a := range list[min(keep, len(list)):] {
		if err := os.Remove(filepath.Join(dir, a.Name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return removed, err
		}
		removed = append(removed, a.Name)
	}
	return removed, nil
}

// ParseHHMM parses "HH:MM" (24 h) into minutes after midnight.
func ParseHHMM(s string) (int, bool) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

// Due reports whether a daily backup at minute-of-day at (UTC) is due at
// now, given the last run: the most recent scheduled instant not after now
// is later than last. A missed run (panel down at that time) is made up at
// the next check.
func Due(now time.Time, at int, last time.Time) bool {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	slot := day.Add(time.Duration(at) * time.Minute)
	if slot.After(now) {
		slot = slot.AddDate(0, 0, -1)
	}
	return last.Before(slot)
}
