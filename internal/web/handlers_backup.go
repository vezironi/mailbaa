package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"mailbaa/internal/backup"
	"mailbaa/internal/store"
)

// BackupConfig configures the scheduled local backups (super admins,
// /settings/backup): a daily archive of both database snapshots, the secret
// key, the DKIM keys and the agent files into Dir. Mail (Maildir) is not
// included; the host backup (scripts/mailbaa backup) takes it.
type BackupConfig struct {
	Dir           string // /data/backups/scheduled; empty = off
	SecretKeyFile string
	AgentDir      string // empty = not included
}

const (
	settingBackupSchedule = "backup_schedule" // backupSchedule as JSON
	settingBackupLast     = "backup_last"     // backupLast as JSON
	defaultBackupKeep     = 7
	maxBackupKeep         = 365
)

type backupSchedule struct {
	Enabled bool   `json:"enabled"`
	Time    string `json:"time"` // HH:MM, UTC
	Keep    int    `json:"keep"`
}

type backupLast struct {
	At    time.Time `json:"at"`
	OK    bool      `json:"ok"`
	File  string    `json:"file,omitempty"`
	Error string    `json:"error,omitempty"`
}

func (s *Server) loadJSONSetting(key string, v any) error {
	raw, err := s.store.GetSetting(key)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Server) saveJSONSetting(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.store.SetSetting(key, string(b))
}

func (s *Server) loadBackupSchedule() (backupSchedule, error) {
	sc := backupSchedule{Time: "03:00", Keep: defaultBackupKeep}
	err := s.loadJSONSetting(settingBackupSchedule, &sc)
	if sc.Keep < 1 {
		sc.Keep = defaultBackupKeep
	}
	return sc, err
}

// runBackup writes one archive now, prunes beyond keep and records the
// result. Runs are serialized.
func (s *Server) runBackup(now time.Time, keep int) backupLast {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	res := backupLast{At: now.UTC()}
	host, _ := s.store.GetSetting("hostname")
	src := backup.Sources{MailDB: s.cfg.DB, PanelDB: s.cfg.PanelDB, SecretKeyFile: s.cfg.Backup.SecretKeyFile,
		DKIMDir: s.cfg.DKIMDir, AgentDir: s.cfg.Backup.AgentDir, Hostname: strings.TrimSpace(host)}
	path, err := backup.WriteArchive(src, s.cfg.Backup.Dir, now)
	if err == nil {
		res.OK, res.File = true, filepath.Base(path)
		if removed, perr := backup.Prune(s.cfg.Backup.Dir, keep); perr != nil {
			log.Printf("backup: pruning old archives: %v", perr)
		} else if len(removed) > 0 {
			log.Printf("backup: removed old archives %s", strings.Join(removed, ", "))
		}
		log.Printf("backup: wrote %s", path)
	} else {
		res.Error = err.Error()
		log.Printf("backup: failed: %v", err)
	}
	if err := s.saveJSONSetting(settingBackupLast, res); err != nil {
		log.Printf("backup: recording the result: %v", err)
	}
	return res
}

// backupTick runs the scheduled backup when it is due at now.
func (s *Server) backupTick(now time.Time) {
	if s.cfg.Backup.Dir == "" {
		return
	}
	sc, err := s.loadBackupSchedule()
	if err != nil {
		log.Printf("backup: schedule: %v", err)
		return
	}
	at, ok := backup.ParseHHMM(sc.Time)
	if !sc.Enabled || !ok {
		return
	}
	var last backupLast
	if err := s.loadJSONSetting(settingBackupLast, &last); err != nil {
		log.Printf("backup: last run: %v", err)
		return
	}
	if backup.Due(now, at, last.At) {
		s.runBackup(now, sc.Keep)
	}
}

// RunBackupScheduler checks once a minute whether the daily backup is due
// (server time, UTC) until ctx ends. A run missed while the panel was down
// is made up at the next check.
func (s *Server) RunBackupScheduler(ctx context.Context) {
	if s.cfg.Backup.Dir == "" {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.backupTick(s.now())
		}
	}
}

type backupPage struct {
	Available bool
	Schedule  backupSchedule
	Last      *backupLast
	Archives  []backup.Archive
	Dir       string
	Saved     bool
	Ran       bool
	Error     string // i18n key
}

func (s *Server) renderBackup(w http.ResponseWriter, r *http.Request, status int, page backupPage, keepForm bool) {
	page.Available = s.cfg.Backup.Dir != ""
	page.Dir = s.cfg.Backup.Dir
	if !keepForm {
		sc, err := s.loadBackupSchedule()
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		page.Schedule = sc
	}
	var last backupLast
	if err := s.loadJSONSetting(settingBackupLast, &last); err != nil {
		s.serverError(w, r, err)
		return
	}
	if !last.At.IsZero() {
		page.Last = &last
	}
	if page.Available {
		list, err := backup.List(s.cfg.Backup.Dir)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		page.Archives = list
	}
	s.render(w, r, status, "backup", page)
}

// GET /settings/backup (super admins only).
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	q := r.URL.Query()
	s.renderBackup(w, r, http.StatusOK, backupPage{Saved: q.Get("saved") == "1", Ran: q.Get("ran") == "1"}, false)
}

// POST /settings/backup: enabled, time (HH:MM, UTC), keep (1..365).
func (s *Server) handleBackupSave(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	f := r.PostForm
	sc := backupSchedule{
		Enabled: slices.Contains(f["enabled"], "1"),
		Time:    strings.TrimSpace(f.Get("time")),
	}
	keep, err := strconv.Atoi(strings.TrimSpace(f.Get("keep")))
	sc.Keep = keep
	if _, ok := backup.ParseHHMM(sc.Time); !ok {
		s.renderBackup(w, r, http.StatusUnprocessableEntity, backupPage{Schedule: sc, Error: "backup.error.time"}, true)
		return
	}
	if err != nil || keep < 1 || keep > maxBackupKeep {
		s.renderBackup(w, r, http.StatusUnprocessableEntity, backupPage{Schedule: sc, Error: "backup.error.keep"}, true)
		return
	}
	at, _ := backup.ParseHHMM(sc.Time)
	sc.Time = fmt.Sprintf("%02d:%02d", at/60, at%60)
	if err := s.saveJSONSetting(settingBackupSchedule, sc); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/settings/backup?saved=1")
}

// POST /settings/backup/run: one backup now (same retention).
func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	if s.cfg.Backup.Dir == "" {
		s.renderBackup(w, r, http.StatusServiceUnavailable, backupPage{Error: "backup.unavailable"}, false)
		return
	}
	sc, err := s.loadBackupSchedule()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if res := s.runBackup(s.now(), sc.Keep); !res.OK {
		s.renderBackup(w, r, http.StatusInternalServerError, backupPage{Error: "backup.error.run"}, false)
		return
	}
	redirect(w, r, "/settings/backup?ran=1")
}
