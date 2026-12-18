package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mailbaa/internal/addr"
)

// trashDir is the directory under the vmail root that holds deleted
// Maildirs. ".trash" can never be a domain (NormalizeDomain refuses it).
const trashDir = ".trash"

// Quota is one mailbox's storage use; Limit 0 means unlimited.
type Quota struct {
	Address string `json:"address"`
	Bytes   int64  `json:"bytes"`
	Limit   int64  `json:"limit"`
}

// ParseQuota parses `doveadm -f json quota get -A`: a JSON array of rows
// with username, type, value and limit (strings or numbers; STORAGE values
// are KiB, limit "-" is unlimited). Only STORAGE rows are kept.
func ParseQuota(raw []byte) ([]Quota, error) {
	out := []Quota{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return out, nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("doveadm quota get: %w", err)
	}
	for _, row := range rows {
		if !strings.EqualFold(str(row["type"]), "STORAGE") {
			continue
		}
		user := str(row["username"])
		if user == "" {
			user = str(row["user"])
		}
		q := Quota{Address: user}
		if v, err := strconv.ParseInt(str(row["value"]), 10, 64); err == nil {
			q.Bytes = v * 1024
		}
		if v, err := strconv.ParseInt(str(row["limit"]), 10, 64); err == nil {
			q.Limit = v * 1024
		}
		out = append(out, q)
	}
	return out, nil
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func (s *Server) handleQuota(w http.ResponseWriter, r *http.Request) {
	raw, err := s.run(r, "doveadm", "-f", "json", "quota", "get", "-A")
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	q, err := ParseQuota(raw)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, q)
}

// decodeBody decodes a small JSON object with no unknown fields and nothing
// after it.
func decodeBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// errConflict marks a target that exists but must not be moved.
var errConflict = errors.New("conflict")

// checkDir verifies that p is inside the vmail root under prefix, and that
// p and every directory between the root and p is a real directory (Lstat:
// no symlinks).
func (s *Server) checkDir(p, prefix string) error {
	clean := filepath.Clean(p)
	if clean != p || !strings.HasPrefix(clean, prefix) {
		return fmt.Errorf("%w: path outside %s", errConflict, prefix)
	}
	root := filepath.Clean(s.cfg.VmailRoot)
	rel, err := filepath.Rel(root, clean)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: path outside the vmail root", errConflict)
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", errConflict, cur)
		}
	}
	return nil
}

// moveToTrash renames p to <root>/.trash/<unix>-<name>, adding -1, -2, ...
// when that name is taken. It returns the trash entry's name.
func (s *Server) moveToTrash(p, name string) (string, error) {
	trash := filepath.Join(s.cfg.VmailRoot, trashDir)
	if err := os.MkdirAll(trash, 0o700); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(trash); err != nil || fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("%w: %s is not a directory", errConflict, trash)
	}
	base := strconv.FormatInt(s.cfg.Now().Unix(), 10) + "-" + name
	entry := base
	for i := 1; ; i++ {
		if _, err := os.Lstat(filepath.Join(trash, entry)); errors.Is(err, os.ErrNotExist) {
			break
		}
		if i > 1000 {
			return "", errors.New("no free trash name")
		}
		entry = base + "-" + strconv.Itoa(i)
	}
	if err := os.Rename(p, filepath.Join(trash, entry)); err != nil {
		return "", err
	}
	return entry, nil
}

func (s *Server) writeMoveError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, errConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.cfg.Logf("agent: maildir: %v", err)
		writeError(w, http.StatusInternalServerError, "move failed")
	}
}

// handleMaildirDelete moves /var/vmail/<domain>/<local> to the trash. The
// domain and local part go through addr's normalization, so only
// [a-z0-9-.] domains and [a-z0-9._+-] local parts ever reach the path.
func (s *Server) handleMaildirDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Local  string `json:"local"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	domain, _, err := addr.NormalizeDomain(req.Domain)
	if err != nil || strings.ContainsRune(req.Domain, 0) {
		writeError(w, http.StatusBadRequest, "invalid domain")
		return
	}
	local, err := addr.NormalizeLocal(req.Local)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid local part")
		return
	}
	domainDir := filepath.Join(filepath.Clean(s.cfg.VmailRoot), domain)
	p := filepath.Join(domainDir, local)
	if err := s.checkDir(p, domainDir+string(filepath.Separator)); err != nil {
		s.writeMoveError(w, err)
		return
	}
	entry, err := s.moveToTrash(p, domain+"-"+local)
	if err != nil {
		s.writeMoveError(w, err)
		return
	}
	s.cfg.Logf("agent: maildir %s@%s moved to trash %s", local, domain, entry)
	writeJSON(w, http.StatusOK, map[string]string{"trash": entry})
}

// handleDomainDirDelete moves /var/vmail/<domain> to the trash, but only
// when it holds nothing but (nested) empty directories.
func (s *Server) handleDomainDirDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
	}
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	domain, _, err := addr.NormalizeDomain(req.Domain)
	if err != nil || strings.ContainsRune(req.Domain, 0) {
		writeError(w, http.StatusBadRequest, "invalid domain")
		return
	}
	root := filepath.Clean(s.cfg.VmailRoot)
	p := filepath.Join(root, domain)
	if err := s.checkDir(p, root+string(filepath.Separator)); err != nil {
		s.writeMoveError(w, err)
		return
	}
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: domain directory is not empty", errConflict)
		}
		return nil
	})
	if err != nil {
		s.writeMoveError(w, err)
		return
	}
	entry, err := s.moveToTrash(p, domain)
	if err != nil {
		s.writeMoveError(w, err)
		return
	}
	s.cfg.Logf("agent: domain dir %s moved to trash %s", domain, entry)
	writeJSON(w, http.StatusOK, map[string]string{"trash": entry})
}

// PurgeTrash removes trash entries older than TrashMaxAge. The age comes
// from the unix time prefix of the entry's name (a renamed Maildir keeps its
// old mtime); entries without one are left alone.
func (s *Server) PurgeTrash() (int, error) {
	trash := filepath.Join(s.cfg.VmailRoot, trashDir)
	// The vmail root is writable by vmail: never follow a planted symlink.
	fi, err := os.Lstat(trash)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return 0, fmt.Errorf("%s is not a directory", trash)
	}
	ents, err := os.ReadDir(trash)
	if err != nil {
		return 0, err
	}
	cutoff := s.cfg.Now().Add(-TrashMaxAge).Unix()
	removed := 0
	var firstErr error
	for _, e := range ents {
		prefix, _, ok := strings.Cut(e.Name(), "-")
		ts, err := strconv.ParseInt(prefix, 10, 64)
		if !ok || err != nil || ts >= cutoff {
			continue
		}
		if err := os.RemoveAll(filepath.Join(trash, e.Name())); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		s.cfg.Logf("agent: purged trash entry %s", e.Name())
		removed++
	}
	return removed, firstErr
}
