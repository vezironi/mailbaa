package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/backup"
)

func withBackup(dir string) func(*Config) {
	return func(c *Config) {
		key := filepath.Join(dir, "secret.key")
		os.WriteFile(key, []byte(strings.Repeat("k", 32)), 0o600)
		agent := filepath.Join(dir, "agent")
		os.MkdirAll(agent, 0o700)
		os.WriteFile(filepath.Join(agent, "token"), []byte("tok"), 0o600)
		c.Backup = BackupConfig{Dir: filepath.Join(dir, "scheduled"), SecretKeyFile: key, AgentDir: agent}
	}
}

// The schedule is super-admin only and validated; daily runs keep only the
// newest N archives; a run is not repeated before the next day's slot.
func TestScheduledBackupRetention(t *testing.T) {
	dir := t.TempDir()
	e := newScopedWith(t, withBackup(dir))
	da := e.loginAs("dadmin")
	expectStatus(t, e.get("/settings/backup", da.c), 403, "domain admin GET")
	expectStatus(t, e.post(da, "/settings/backup", url.Values{"enabled": {"1"}, "time": {"03:00"}, "keep": {"3"}}), 403, "domain admin POST")
	expectStatus(t, e.post(da, "/settings/backup/run", nil), 403, "domain admin run")

	sa := e.loginAs("admin")
	expectStatus(t, e.post(sa, "/settings/backup", url.Values{"enabled": {"0", "1"}, "time": {"3:5"}, "keep": {"3"}}), 422, "bad time")
	expectStatus(t, e.post(sa, "/settings/backup", url.Values{"enabled": {"0", "1"}, "time": {"03:05"}, "keep": {"0"}}), 422, "keep 0")
	res := e.post(sa, "/settings/backup", url.Values{"enabled": {"0", "1"}, "time": {"03:05"}, "keep": {"3"}})
	expectStatus(t, res, 303, "save")
	page := expectStatus(t, e.get("/settings/backup", sa.c), 200, "GET")
	if !strings.Contains(page, `value="03:05"`) || !strings.Contains(page, "UTC") {
		t.Fatalf("page lacks the saved time / UTC label:\n%s", page)
	}

	srv := e.h.(*Server)
	sched := filepath.Join(dir, "scheduled")
	// "Run now" at the clock (2026-12-18 10:00 UTC).
	expectStatus(t, e.post(sa, "/settings/backup/run", nil), 303, "run now")
	if l, _ := backup.List(sched); len(l) != 1 || l[0].Name != backup.ArchiveName(e.clock.Now()) {
		t.Fatalf("run now: %+v", l)
	}
	page = expectStatus(t, e.get("/settings/backup?ran=1", sa.c), 200, "GET after run")
	if !strings.Contains(page, backup.ArchiveName(e.clock.Now())) {
		t.Fatalf("page does not show the archive:\n%s", page)
	}
	day := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	slot := 3*time.Hour + 5*time.Minute
	srv.backupTick(day.Add(3 * time.Hour)) // before the slot; the 18th's slot was covered by "run now"
	srv.backupTick(day.Add(slot))          // due
	srv.backupTick(day.Add(slot + time.Minute))
	if l, _ := backup.List(sched); len(l) != 2 {
		t.Fatalf("after the first slot: %d archives, want 2", len(l))
	}
	for i := 1; i <= 4; i++ {
		srv.backupTick(day.AddDate(0, 0, i).Add(slot))
	}
	l, err := backup.List(sched)
	if err != nil || len(l) != 3 {
		t.Fatalf("after 6 runs: %d archives (%v), want 3", len(l), err)
	}
	if want := backup.ArchiveName(day.AddDate(0, 0, 4).Add(slot)); l[0].Name != want {
		t.Fatalf("newest %s, want %s", l[0].Name, want)
	}
	if want := backup.ArchiveName(day.AddDate(0, 0, 2).Add(slot)); l[2].Name != want {
		t.Fatalf("oldest kept %s, want %s", l[2].Name, want)
	}

	// Disabled: no more runs.
	expectStatus(t, e.post(sa, "/settings/backup", url.Values{"enabled": {"0"}, "time": {"03:05"}, "keep": {"3"}}), 303, "disable")
	srv.backupTick(day.AddDate(0, 0, 9).Add(4 * time.Hour))
	if l2, _ := backup.List(sched); l2[0].Name != l[0].Name {
		t.Fatal("disabled schedule still ran")
	}
}
