package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mailbaa/internal/db"
)

// Snapshots taken while another connection keeps writing open cleanly, pass
// PRAGMA integrity_check and see only whole transactions (every transfer
// moves 1 from a to b inside one transaction, so a+b stays constant).
func TestBackupDBConsistent(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(`CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL);
		CREATE TABLE log(id INTEGER PRIMARY KEY, pad TEXT);
		INSERT INTO acct VALUES(1, 100000), (2, 0)`); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var writes atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				tx, err := d.Begin()
				if err != nil {
					t.Error(err)
					return
				}
				_, err1 := tx.Exec(`UPDATE acct SET bal=bal-1 WHERE id=1`)
				_, err2 := tx.Exec(`INSERT INTO log(pad) VALUES(?)`, strings.Repeat("x", 512))
				_, err3 := tx.Exec(`UPDATE acct SET bal=bal+1 WHERE id=2`)
				if err1 != nil || err2 != nil || err3 != nil {
					tx.Rollback()
					t.Error(err1, err2, err3)
					return
				}
				if err := tx.Commit(); err != nil {
					t.Error(err)
					return
				}
				writes.Add(1)
			}
		}()
	}
	for writes.Load() < 50 {
		time.Sleep(time.Millisecond)
	}
	out := filepath.Join(dir, "snap")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		dst := filepath.Join(out, "s.db")
		if err := SnapshotDB(d, dst); err != nil {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("snapshot %d: %v", i, err)
		}
		s, err := db.Open(dst)
		if err != nil {
			t.Fatal(err)
		}
		var ic string
		if err := s.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil || ic != "ok" {
			t.Fatalf("snapshot %d integrity_check: %q %v", i, ic, err)
		}
		var sum, b, logs int64
		if err := s.QueryRow(`SELECT sum(bal), (SELECT bal FROM acct WHERE id=2), (SELECT count(*) FROM log) FROM acct`).Scan(&sum, &b, &logs); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if sum != 100000 || b != logs {
			t.Fatalf("snapshot %d torn: sum=%d b=%d log rows=%d", i, sum, b, logs)
		}
		if b == 0 {
			t.Fatalf("snapshot %d saw no writes", i)
		}
	}
	stop.Store(true)
	wg.Wait()
	if ents, _ := os.ReadDir(out); len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestDue(t *testing.T) {
	at, ok := ParseHHMM("03:30")
	if !ok || at != 210 {
		t.Fatalf("ParseHHMM: %d %v", at, ok)
	}
	for _, bad := range []string{"", "24:00", "3", "03:60", "x"} {
		if _, ok := ParseHHMM(bad); ok {
			t.Errorf("ParseHHMM(%q) accepted", bad)
		}
	}
	day := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	ranToday := day.Add(3*time.Hour + 31*time.Minute)
	ranYesterday := ranToday.AddDate(0, 0, -1)
	cases := []struct {
		now, last time.Time
		want      bool
	}{
		{day.Add(3 * time.Hour), ranYesterday, false}, // before today's slot
		{day.Add(3*time.Hour + 30*time.Minute), ranYesterday, true},
		{day.Add(10 * time.Hour), ranYesterday, true}, // missed: made up
		{day.Add(10 * time.Hour), ranToday, false},
		{day.Add(27*time.Hour + 29*time.Minute), ranToday, false}, // tomorrow before the slot
		{day.Add(27*time.Hour + 30*time.Minute), ranToday, true},
		{day.Add(time.Hour), time.Time{}, true}, // never ran
	}
	for i, c := range cases {
		if got := Due(c.now, at, c.last); got != c.want {
			t.Errorf("case %d: Due(%v, last %v) = %v", i, c.now, c.last, got)
		}
	}
}

// readArchive returns the members of a backup archive.
func readArchive(t *testing.T, path string) map[string][]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = b
	}
}

func tarNames(t *testing.T, b []byte) []string {
	t.Helper()
	tr := tar.NewReader(strings.NewReader(string(b)))
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
}

func TestWriteArchiveContents(t *testing.T) {
	dir := t.TempDir()
	mail, err := db.Open(filepath.Join(dir, "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mail.Close()
	panel, err := db.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer panel.Close()
	key := filepath.Join(dir, "secret.key")
	os.WriteFile(key, []byte(strings.Repeat("k", 32)), 0o600)
	dkimDir := filepath.Join(dir, "dkim")
	os.MkdirAll(filepath.Join(dkimDir, "sub"), 0o750)
	os.WriteFile(filepath.Join(dkimDir, "sub", "a.key"), []byte("dkim"), 0o640)
	agentDir := filepath.Join(dir, "agent")
	os.MkdirAll(filepath.Join(agentDir, "relay"), 0o700)
	os.WriteFile(filepath.Join(agentDir, "token"), []byte("tok"), 0o600)
	os.WriteFile(filepath.Join(agentDir, "relay", "relay.json"), []byte("{}"), 0o600)

	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	out := filepath.Join(dir, "scheduled")
	p, err := WriteArchive(Sources{MailDB: mail, PanelDB: panel, SecretKeyFile: key, DKIMDir: dkimDir, AgentDir: agentDir, Hostname: "mail.example.com"}, out, now)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p) != "mailbaa-20261218T030000Z.tar.gz" {
		t.Fatalf("name %s", p)
	}
	m := readArchive(t, p)
	for _, n := range []string{"manifest", "SHA256SUMS", "db.tar", "mb-panel.tar", "mb-dkim.tar", "mb-agent.tar"} {
		if _, ok := m[n]; !ok {
			t.Fatalf("member %s missing", n)
		}
	}
	if !strings.Contains(string(m["manifest"]), "volumes=db mb-panel mb-dkim mb-agent\n") ||
		!strings.Contains(string(m["manifest"]), "hostname=mail.example.com\n") {
		t.Fatalf("manifest:\n%s", m["manifest"])
	}
	for _, line := range strings.Split(strings.TrimSpace(string(m["SHA256SUMS"])), "\n") {
		sum, name, _ := strings.Cut(line, "  ")
		h := sha256.Sum256(m[name])
		if hex.EncodeToString(h[:]) != sum {
			t.Fatalf("checksum mismatch for %s", name)
		}
	}
	if got := strings.Join(tarNames(t, m["db.tar"]), ","); got != "mail.db,panel.db" {
		t.Fatalf("db.tar: %s", got)
	}
	if got := strings.Join(tarNames(t, m["mb-panel.tar"]), ","); got != "secret.key" {
		t.Fatalf("mb-panel.tar: %s", got)
	}
	if got := strings.Join(tarNames(t, m["mb-agent.tar"]), ","); got != "relay/,relay/relay.json,token" {
		t.Fatalf("mb-agent.tar: %s", got)
	}
	if got := strings.Join(tarNames(t, m["mb-dkim.tar"]), ","); got != "sub/,sub/a.key" {
		t.Fatalf("mb-dkim.tar: %s", got)
	}
	if ents, _ := os.ReadDir(out); len(ents) != 1 {
		t.Fatalf("leftovers in %s: %v", out, ents)
	}
}
