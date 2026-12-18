// Package agent is mailbaa-agent: a small HTTP service that runs inside the
// Postfix and Dovecot containers and lets the panel see the mail queue, the
// logs and quotas, reload the daemons and delete Maildirs, without a Docker
// socket. It listens only on the compose network, every request needs the
// shared bearer token, and each endpoint runs a fixed argv: user input is
// passed only as an already validated argument. The package also holds the
// panel-side Client.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLogLines is the number of log lines /logs returns without ?lines.
	DefaultLogLines = 200
	// MaxLogLines caps ?lines.
	MaxLogLines = 2000
	// MaxLineLen is the longest log line returned (bytes); longer lines are cut.
	MaxLineLen = 2000
	// MaxGrepLen is the longest ?grep accepted.
	MaxGrepLen = 200
	// DefaultMaxLogSize is the size at which the agent rotates the log file.
	DefaultMaxLogSize = 20 << 20
	// TrashMaxAge is how long deleted Maildirs stay in .trash.
	TrashMaxAge = 7 * 24 * time.Hour
	// commandTimeout bounds every command the agent runs.
	commandTimeout = 30 * time.Second
	// maxBody bounds JSON request bodies.
	maxBody = 4096
)

// Runner runs a command with a fixed argv and returns its standard output.
// Tests replace it with a fake.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs commands with os/exec (no shell). A failing command's
// error carries the first part of its standard error.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500]
		}
		if msg != "" {
			return out, fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return out, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// Config configures a Server.
type Config struct {
	Role       string // "postfix" or "dovecot"
	TokenFile  string // shared bearer token (written by the panel)
	Runner     Runner
	LogPath    string // the daemon's log file (rotated to .1 and .2)
	MaxLogSize int64  // rotate at this size; 0 = DefaultMaxLogSize
	VmailRoot  string // dovecot: mail root, default /var/vmail
	// RelayFile is the panel's relay.json (postfix role); default
	// relay/relay.json next to TokenFile.
	RelayFile string
	// PostfixDir is Postfix's config directory (postfix role); default
	// /etc/postfix.
	PostfixDir string
	Now        func() time.Time
	Logf       func(format string, args ...any)
}

// Server serves the agent API for one role.
type Server struct {
	cfg Config

	mu         sync.Mutex
	token      []byte    // sha256 of the current token; nil when none is loaded
	lastReread time.Time // last re-read after a mismatch (rate limit)

	reopenPending bool // a rotation happened but the reopen command failed
}

// tokenRereadInterval rate-limits token re-reads after a mismatch.
const tokenRereadInterval = time.Second

// DefaultLogPath returns the log file of a role.
func DefaultLogPath(role string) string {
	if role == "dovecot" {
		return "/var/log/dovecot/dovecot.log"
	}
	return "/var/log/postfix/postfix.log"
}

// New validates cfg and loads the token (a missing token file is not an
// error: the panel may create it later; until then every request is 401).
func New(cfg Config) (*Server, error) {
	if cfg.Role != "postfix" && cfg.Role != "dovecot" {
		return nil, fmt.Errorf("unknown role %q (want postfix or dovecot)", cfg.Role)
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("token file is required")
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}
	if cfg.LogPath == "" {
		cfg.LogPath = DefaultLogPath(cfg.Role)
	}
	if cfg.MaxLogSize <= 0 {
		cfg.MaxLogSize = DefaultMaxLogSize
	}
	if cfg.VmailRoot == "" {
		cfg.VmailRoot = "/var/vmail"
	}
	if cfg.RelayFile == "" {
		cfg.RelayFile = filepath.Join(filepath.Dir(cfg.TokenFile), "relay", "relay.json")
	}
	if cfg.PostfixDir == "" {
		cfg.PostfixDir = "/etc/postfix"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	s := &Server{cfg: cfg}
	if _, err := s.reloadToken(); err != nil {
		cfg.Logf("agent: token not loaded yet: %v", err)
	}
	return s, nil
}

// reloadToken reads the token file; it reports whether the token changed.
// A failed read keeps the token already loaded.
func (s *Server) reloadToken() (bool, error) {
	tok, err := ReadToken(s.cfg.TokenFile)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256([]byte(tok))
	changed := s.token == nil || !bytes.Equal(s.token, sum[:])
	s.token = sum[:]
	return changed, nil
}

// tokenMatches compares the SHA-256 of the presented token with the loaded
// one in constant time (equal lengths, so no length leak either).
func (s *Server) tokenMatches(given []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == nil {
		return false
	}
	return subtle.ConstantTimeCompare(given, s.token) == 1
}

func (s *Server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	if s.tokenMatches(sum[:]) {
		return true
	}
	// Tolerate token rotation: re-read the file (at most once per second),
	// then compare again.
	s.mu.Lock()
	now := s.cfg.Now()
	allowed := s.lastReread.IsZero() || now.Sub(s.lastReread) >= tokenRereadInterval
	if allowed {
		s.lastReread = now
	}
	s.mu.Unlock()
	if !allowed {
		return false
	}
	if changed, _ := s.reloadToken(); changed {
		return s.tokenMatches(sum[:])
	}
	return false
}

// Handler returns the HTTP API of the role. Every route needs the token.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /logs", s.handleLogs)
	mux.HandleFunc("POST /reload", s.handleReload)
	switch s.cfg.Role {
	case "postfix":
		mux.HandleFunc("GET /queue", s.handleQueue)
		mux.HandleFunc("POST /queue/flush", s.handleFlush)
		mux.HandleFunc("POST /queue/{id}/delete", s.handleQueueAction("-d", "delete"))
		mux.HandleFunc("POST /queue/{id}/requeue", s.handleQueueAction("-r", "requeue"))
		mux.HandleFunc("POST /relay/apply", s.handleRelayApply)
	case "dovecot":
		mux.HandleFunc("GET /quota", s.handleQuota)
		mux.HandleFunc("POST /maildir/delete", s.handleMaildirDelete)
		mux.HandleFunc("POST /maildir/delete-domain", s.handleDomainDirDelete)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) run(r *http.Request, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(r.Context(), commandTimeout)
	defer cancel()
	return s.cfg.Runner.Run(ctx, name, args...)
}

// runOK runs a mutating command and answers {"ok":true} or 502.
func (s *Server) runOK(w http.ResponseWriter, r *http.Request, name string, args ...string) {
	s.cfg.Logf("agent: %s %s", name, strings.Join(args, " "))
	if _, err := s.run(r, name, args...); err != nil {
		s.cfg.Logf("agent: %s failed: %v", name, err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Role == "postfix" {
		s.runOK(w, r, "postfix", "reload")
		return
	}
	s.runOK(w, r, "doveadm", "reload")
}

// handleLogs answers GET /logs?lines=N&grep=S: the newest N lines (newest
// last) of the log file and its first rotation, optionally only those
// containing S (fixed string, case-insensitive).
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	n := DefaultLogLines
	if v := q.Get("lines"); v != "" {
		i, err := strconv.Atoi(v)
		if err != nil || i < 1 {
			writeError(w, http.StatusBadRequest, "lines must be a positive integer")
			return
		}
		n = min(i, MaxLogLines)
	}
	grep := q.Get("grep")
	if len(grep) > MaxGrepLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("grep is limited to %d characters", MaxGrepLen))
		return
	}
	lines, err := tailLines([]string{s.cfg.LogPath + ".1", s.cfg.LogPath}, n, strings.ToLower(grep))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reading log failed")
		s.cfg.Logf("agent: reading log: %v", err)
		return
	}
	writeJSON(w, http.StatusOK, lines)
}

// tailLines keeps the last n lines of the files (read in order) that contain
// needle (already lowercased; "" matches all). Lines are cut at MaxLineLen
// bytes and made valid UTF-8. Missing files are skipped.
func tailLines(paths []string, n int, needle string) ([]string, error) {
	ring := make([]string, 0, n)
	start := 0 // index of the oldest line once the ring is full
	add := func(line string) {
		if len(ring) < n {
			ring = append(ring, line)
			return
		}
		ring[start] = line
		start = (start + 1) % n
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		br := bufio.NewReaderSize(f, 64<<10)
		var cur []byte
		for {
			frag, err := br.ReadSlice('\n')
			if len(cur) < MaxLineLen {
				cur = append(cur, frag[:min(len(frag), MaxLineLen-len(cur))]...)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if len(frag) > 0 || len(cur) > 0 {
				line := strings.TrimRight(string(cur), "\r\n")
				if err == nil || line != "" {
					if needle == "" || strings.Contains(strings.ToLower(line), needle) {
						add(strings.ToValidUTF8(line, "\uFFFD"))
					}
				}
			}
			cur = cur[:0]
			if err != nil {
				if err != io.EOF {
					f.Close()
					return nil, err
				}
				break
			}
		}
		f.Close()
	}
	out := make([]string, 0, len(ring))
	out = append(out, ring[start:]...)
	out = append(out, ring[:start]...)
	return out, nil
}

// RotateLogs renames the log to .1 (and .1 to .2, dropping the old .2) when
// it reached MaxLogSize, then makes the daemon reopen its log. A failed
// reopen is retried on every later call until it succeeds. It reports
// whether it rotated.
func (s *Server) RotateLogs(ctx context.Context) (bool, error) {
	s.mu.Lock()
	pending := s.reopenPending
	s.mu.Unlock()
	if pending {
		if err := s.reopenLog(ctx); err != nil {
			return false, err
		}
	}
	p := s.cfg.LogPath
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.Size() < s.cfg.MaxLogSize {
		return false, nil
	}
	if err := os.Remove(p + ".2"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(p+".1", p+".2"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(p, p+".1"); err != nil {
		return false, err
	}
	return true, s.reopenLog(ctx)
}

// reopenLog makes the daemon reopen its log file and tracks failure so the
// next RotateLogs call retries.
func (s *Server) reopenLog(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	var err error
	if s.cfg.Role == "postfix" {
		// postlogd reopens maillog_file on reload ("postfix logrotate" does
		// the same).
		_, err = s.cfg.Runner.Run(ctx, "postfix", "reload")
	} else {
		_, err = s.cfg.Runner.Run(ctx, "doveadm", "log", "reopen")
	}
	s.mu.Lock()
	s.reopenPending = err != nil
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("log reopen (will retry): %w", err)
	}
	return nil
}
