package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestQuotaParse(t *testing.T) {
	raw, err := os.ReadFile("testdata/quota.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseQuota(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []Quota{
		{Address: "ali@ornek.test", Bytes: 12 * 1024, Limit: 1024 * 1024},
		{Address: "veli@ornek.test", Bytes: 0, Limit: 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if got, err := ParseQuota([]byte("")); err != nil || len(got) != 0 || got == nil {
		t.Fatalf("empty: %v %v", got, err)
	}
	e := newEnv(t, "dovecot")
	e.run.out["doveadm -f json quota get -A"] = raw
	rec := e.do("GET", "/quota", "", testToken)
	var q []Quota
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &q) != nil || len(q) != 2 {
		t.Fatalf("GET /quota: %d %s", rec.Code, rec.Body)
	}
}

func mkMaildir(t *testing.T, root, domain, local string) string {
	t.Helper()
	p := filepath.Join(root, domain, local, "Maildir", "cur")
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "1.msg"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, domain, local)
}

func TestMaildirDeleteRejectsTraversal(t *testing.T) {
	e := newEnv(t, "dovecot")
	root := e.srv.cfg.VmailRoot
	mkMaildir(t, root, "ornek.test", "ali")
	// A sibling outside the vmail root that traversal would reach.
	os.MkdirAll(filepath.Join(e.dir, "etc"), 0o700)
	bad := []struct{ domain, local string }{
		{"ornek.test", "../x"},
		{"ornek.test", ".."},
		{"ornek.test", "."},
		{"ornek.test", "/etc"},
		{"ornek.test", "a/b"},
		{"ornek.test", "ali\x00"},
		{"ornek.test", ""},
		{"../ornek.test", "ali"},
		{"/etc", "ali"},
		{"..", "etc"},
		{"ornek.test/ali", "Maildir"},
		{"ornek.test\x00", "ali"},
		{".trash", "x"},
		{"", "ali"},
	}
	for _, b := range bad {
		body, _ := json.Marshal(map[string]string{"domain": b.domain, "local": b.local})
		if rec := e.do("POST", "/maildir/delete", string(body), testToken); rec.Code != http.StatusBadRequest {
			t.Errorf("%q/%q: status %d, want 400", b.domain, b.local, rec.Code)
		}
	}
	for _, body := range []string{"", "{", `{"domain":1}`, `{"domain":"ornek.test","local":"ali","x":1}`, `{"domain":"ornek.test","local":"ali"}{}`} {
		if rec := e.do("POST", "/maildir/delete", body, testToken); rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status %d, want 400", body, rec.Code)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "ornek.test", "ali", "Maildir", "cur", "1.msg")); err != nil {
		t.Fatalf("maildir damaged: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "etc")); err != nil {
		t.Fatalf("outside dir damaged: %v", err)
	}
	// Uppercase is normalized, not rejected.
	rec := e.do("POST", "/maildir/delete", `{"domain":"ORNEK.Test","local":"ALI"}`, testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("uppercase: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "ornek.test", "ali")); !os.IsNotExist(err) {
		t.Fatalf("ali still there: %v", err)
	}
	// Not found.
	if rec := e.do("POST", "/maildir/delete", `{"domain":"ornek.test","local":"yok"}`, testToken); rec.Code != http.StatusNotFound {
		t.Fatalf("missing maildir: %d", rec.Code)
	}
	// A file instead of a directory.
	os.WriteFile(filepath.Join(root, "ornek.test", "file"), []byte("x"), 0o600)
	if rec := e.do("POST", "/maildir/delete", `{"domain":"ornek.test","local":"file"}`, testToken); rec.Code != http.StatusConflict {
		t.Fatalf("file target: %d, want 409", rec.Code)
	}
}

func TestMaildirDeleteRejectsSymlink(t *testing.T) {
	e := newEnv(t, "dovecot")
	root := e.srv.cfg.VmailRoot
	outside := filepath.Join(e.dir, "outside")
	os.MkdirAll(outside, 0o700)
	os.MkdirAll(filepath.Join(root, "ornek.test"), 0o700)
	if err := os.Symlink(outside, filepath.Join(root, "ornek.test", "evil")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if rec := e.do("POST", "/maildir/delete", `{"domain":"ornek.test","local":"evil"}`, testToken); rec.Code != http.StatusConflict {
		t.Fatalf("symlink maildir: %d, want 409", rec.Code)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link.test")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(outside, "ali"), 0o700)
	if rec := e.do("POST", "/maildir/delete", `{"domain":"link.test","local":"ali"}`, testToken); rec.Code != http.StatusConflict {
		t.Fatalf("symlinked domain dir: %d, want 409", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(outside, "ali")); err != nil {
		t.Fatalf("outside target moved: %v", err)
	}
}

func TestMaildirDeleteMovesToTrash(t *testing.T) {
	e := newEnv(t, "dovecot")
	root := e.srv.cfg.VmailRoot
	mkMaildir(t, root, "xn--bcher-kva.de", "ali")
	rec := e.do("POST", "/maildir/delete", `{"domain":"bücher.de","local":"ali"}`, testToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	var resp struct{ Trash string }
	json.Unmarshal(rec.Body.Bytes(), &resp)
	wantName := strconv.FormatInt(e.now.Unix(), 10) + "-xn--bcher-kva.de-ali"
	if resp.Trash != wantName {
		t.Fatalf("trash name %q, want %q", resp.Trash, wantName)
	}
	if _, err := os.Stat(filepath.Join(root, ".trash", wantName, "Maildir", "cur", "1.msg")); err != nil {
		t.Fatalf("not in trash: %v", err)
	}
	// Same second, same mailbox recreated and deleted again: no clobbering.
	mkMaildir(t, root, "xn--bcher-kva.de", "ali")
	rec = e.do("POST", "/maildir/delete", `{"domain":"xn--bcher-kva.de","local":"ali"}`, testToken)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusOK || resp.Trash != wantName+"-1" {
		t.Fatalf("second delete: %d %q", rec.Code, resp.Trash)
	}
}

func TestDeleteDomainDir(t *testing.T) {
	e := newEnv(t, "dovecot")
	root := e.srv.cfg.VmailRoot
	mkMaildir(t, root, "ornek.test", "ali")
	if rec := e.do("POST", "/maildir/delete-domain", `{"domain":"ornek.test"}`, testToken); rec.Code != http.StatusConflict {
		t.Fatalf("non-empty domain: %d, want 409", rec.Code)
	}
	os.Remove(filepath.Join(root, "ornek.test", "ali", "Maildir", "cur", "1.msg"))
	if rec := e.do("POST", "/maildir/delete-domain", `{"domain":"ornek.test"}`, testToken); rec.Code != http.StatusOK {
		t.Fatalf("empty-dirs domain: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "ornek.test")); !os.IsNotExist(err) {
		t.Fatalf("domain dir still there: %v", err)
	}
	name := strconv.FormatInt(e.now.Unix(), 10) + "-ornek.test"
	if _, err := os.Stat(filepath.Join(root, ".trash", name)); err != nil {
		t.Fatalf("domain dir not in trash: %v", err)
	}
	for _, d := range []string{"../vmail", "/", "..", ".trash", "a/b.test"} {
		body, _ := json.Marshal(map[string]string{"domain": d})
		if rec := e.do("POST", "/maildir/delete-domain", string(body), testToken); rec.Code != http.StatusBadRequest {
			t.Errorf("domain %q: %d, want 400", d, rec.Code)
		}
	}
	if rec := e.do("POST", "/maildir/delete-domain", `{"domain":"yok.test"}`, testToken); rec.Code != http.StatusNotFound {
		t.Fatalf("missing domain: %d", rec.Code)
	}
}

func TestTrashPurgeAfter7Days(t *testing.T) {
	e := newEnv(t, "dovecot")
	trash := filepath.Join(e.srv.cfg.VmailRoot, ".trash")
	now := e.now
	names := map[string]bool{ // name -> should survive
		strconv.FormatInt(now.Add(-8*24*time.Hour).Unix(), 10) + "-ornek.test-ali":     false,
		strconv.FormatInt(now.Add(-7*24*time.Hour-time.Second).Unix(), 10) + "-a.test": false,
		strconv.FormatInt(now.Add(-6*24*time.Hour).Unix(), 10) + "-ornek.test-veli":    true,
		strconv.FormatInt(now.Unix(), 10) + "-ornek.test-ayse":                         true,
		"junk-name": true,
	}
	for n := range names {
		os.MkdirAll(filepath.Join(trash, n, "Maildir"), 0o700)
		// Old mtimes must not matter: the age comes from the name.
		old := now.Add(-30 * 24 * time.Hour)
		os.Chtimes(filepath.Join(trash, n), old, old)
	}
	removed, err := e.srv.PurgeTrash()
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("removed %d, want 2", removed)
	}
	for n, keep := range names {
		_, err := os.Stat(filepath.Join(trash, n))
		if keep != (err == nil) {
			t.Errorf("%s: keep=%v stat err=%v", n, keep, err)
		}
	}
	// No trash dir yet: not an error.
	e2 := newEnv(t, "dovecot")
	if n, err := e2.srv.PurgeTrash(); err != nil || n != 0 {
		t.Fatalf("no trash: %d %v", n, err)
	}
}

func TestTrashPurgeIgnoresSymlinkedTrash(t *testing.T) {
	e := newEnv(t, "dovecot")
	outside := filepath.Join(e.dir, "outside")
	victim := filepath.Join(outside, "1-victim")
	os.MkdirAll(victim, 0o700)
	if err := os.Symlink(outside, filepath.Join(e.srv.cfg.VmailRoot, ".trash")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := e.srv.PurgeTrash(); err == nil {
		t.Fatal("symlinked .trash accepted")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("purge followed the symlink: %v", err)
	}
}
