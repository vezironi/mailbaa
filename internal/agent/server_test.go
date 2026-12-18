package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeRunner records commands and answers from a table keyed by the joined
// argv.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	out   map[string][]byte
	err   map[string]error
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, key)
	return f.out[key], f.err[key]
}

func (f *fakeRunner) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

type testEnv struct {
	srv    *Server
	h      http.Handler
	run    *fakeRunner
	dir    string
	tokenF string
	now    time.Time
}

func newEnv(t *testing.T, role string) *testEnv {
	t.Helper()
	dir := t.TempDir()
	tokenF := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenF, []byte(testToken+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	vmail := filepath.Join(dir, "vmail")
	if err := os.MkdirAll(vmail, 0o770); err != nil {
		t.Fatal(err)
	}
	e := &testEnv{run: &fakeRunner{out: map[string][]byte{}, err: map[string]error{}}, dir: dir, tokenF: tokenF,
		now: time.Unix(1766000000, 0)}
	srv, err := New(Config{Role: role, TokenFile: tokenF, Runner: e.run, LogPath: filepath.Join(dir, "mail.log"),
		VmailRoot: vmail, Now: func() time.Time { return e.now }, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	e.srv, e.h = srv, srv.Handler()
	return e
}

func (e *testEnv) do(method, target, body, token string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func TestNewRejectsBadRole(t *testing.T) {
	if _, err := New(Config{Role: "rspamd", TokenFile: "x", Runner: &fakeRunner{}}); err == nil {
		t.Fatal("role rspamd accepted")
	}
}

func TestAgentRequiresToken(t *testing.T) {
	e := newEnv(t, "postfix")
	e.run.out["postqueue -j"] = nil
	for _, tc := range []struct{ name, header string }{
		{"none", ""},
		{"wrong", "Bearer " + strings.Repeat("f", 64)},
		{"prefix", "Bearer " + testToken[:32]},
		{"longer", "Bearer " + testToken + "00"},
		{"basic", "Basic " + testToken},
		{"no scheme", testToken},
	} {
		req := httptest.NewRequest("GET", "/queue", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", tc.name, rec.Code)
		}
	}
	if len(e.run.called()) != 0 {
		t.Fatalf("commands ran without a valid token: %v", e.run.called())
	}
	if rec := e.do("GET", "/queue", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("valid token: status %d %s", rec.Code, rec.Body)
	}
}

func TestTokenRotationRereadsFile(t *testing.T) {
	e := newEnv(t, "postfix")
	newTok := strings.Repeat("ab", 32)
	if err := os.WriteFile(e.tokenF, []byte(newTok), 0o640); err != nil {
		t.Fatal(err)
	}
	if rec := e.do("GET", "/queue", "", newTok); rec.Code != http.StatusOK {
		t.Fatalf("rotated token: status %d", rec.Code)
	}
	if rec := e.do("GET", "/queue", "", testToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after rotation: status %d", rec.Code)
	}
}

func TestMissingTokenFileRefusesAll(t *testing.T) {
	e := newEnv(t, "postfix")
	os.Remove(e.tokenF)
	now := time.Unix(1766000000, 0)
	srv, err := New(Config{Role: "postfix", TokenFile: e.tokenF, Runner: e.run, LogPath: filepath.Join(e.dir, "x.log"),
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	get := func(hdr string) int {
		req := httptest.NewRequest("GET", "/queue", nil)
		req.Header.Set("Authorization", hdr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, hdr := range []string{"", "Bearer ", "Bearer x"} {
		if c := get(hdr); c != http.StatusUnauthorized {
			t.Fatalf("%q without token file: %d", hdr, c)
		}
	}
	// The panel creates the token later: the agent picks it up on the next
	// re-read (at most one per second).
	os.WriteFile(e.tokenF, []byte(testToken), 0o640)
	now = now.Add(time.Second)
	if c := get("Bearer " + testToken); c != http.StatusOK {
		t.Fatalf("after token appears: %d", c)
	}
}

func TestTokenRereadRateLimitedAndKeptOnFailure(t *testing.T) {
	e := newEnv(t, "postfix")
	newTok := strings.Repeat("cd", 32)
	// A wrong token triggers a re-read at t0.
	if rec := e.do("GET", "/queue", "", strings.Repeat("f", 64)); rec.Code != http.StatusUnauthorized {
		t.Fatal(rec.Code)
	}
	os.WriteFile(e.tokenF, []byte(newTok), 0o640)
	// Same second: no second re-read, the new token is not seen yet.
	if rec := e.do("GET", "/queue", "", newTok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("re-read not rate limited: %d", rec.Code)
	}
	e.now = e.now.Add(time.Second)
	if rec := e.do("GET", "/queue", "", newTok); rec.Code != http.StatusOK {
		t.Fatalf("after 1s: %d", rec.Code)
	}
	// A failing re-read (file gone or broken) keeps the loaded token.
	os.Remove(e.tokenF)
	e.now = e.now.Add(time.Second)
	if rec := e.do("GET", "/queue", "", testToken); rec.Code != http.StatusUnauthorized {
		t.Fatal(rec.Code)
	}
	os.WriteFile(e.tokenF, []byte("short"), 0o640)
	e.now = e.now.Add(time.Second)
	if rec := e.do("GET", "/queue", "", testToken); rec.Code != http.StatusUnauthorized {
		t.Fatal(rec.Code)
	}
	if rec := e.do("GET", "/queue", "", newTok); rec.Code != http.StatusOK {
		t.Fatalf("loaded token dropped after a failed re-read: %d", rec.Code)
	}
}

func TestRoleRoutes(t *testing.T) {
	pf := newEnv(t, "postfix")
	dc := newEnv(t, "dovecot")
	for _, p := range []string{"/quota"} {
		if rec := pf.do("GET", p, "", testToken); rec.Code != http.StatusNotFound {
			t.Errorf("postfix GET %s: %d, want 404", p, rec.Code)
		}
	}
	if rec := pf.do("POST", "/maildir/delete", `{"domain":"ornek.test","local":"ali"}`, testToken); rec.Code != http.StatusNotFound {
		t.Errorf("postfix maildir delete: %d, want 404", rec.Code)
	}
	if rec := dc.do("GET", "/queue", "", testToken); rec.Code != http.StatusNotFound {
		t.Errorf("dovecot GET /queue: %d, want 404", rec.Code)
	}
	if rec := pf.do("GET", "/queue/flush", "", testToken); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /queue/flush: %d, want 405", rec.Code)
	}
}

func TestReloadCommands(t *testing.T) {
	pf := newEnv(t, "postfix")
	if rec := pf.do("POST", "/reload", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("postfix reload: %d", rec.Code)
	}
	dc := newEnv(t, "dovecot")
	if rec := dc.do("POST", "/reload", "", testToken); rec.Code != http.StatusOK {
		t.Fatalf("dovecot reload: %d", rec.Code)
	}
	if got := pf.run.called(); len(got) != 1 || got[0] != "postfix reload" {
		t.Errorf("postfix calls %v", got)
	}
	if got := dc.run.called(); len(got) != 1 || got[0] != "doveadm reload" {
		t.Errorf("dovecot calls %v", got)
	}
	pf.run.err["postfix reload"] = fmt.Errorf("exit status 1: boom")
	if rec := pf.do("POST", "/reload", "", testToken); rec.Code != http.StatusBadGateway {
		t.Fatalf("failing reload: %d, want 502", rec.Code)
	}
}

func writeLines(t *testing.T, path string, from, n int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := from; i < from+n; i++ {
		fmt.Fprintf(f, "line %d\n", i)
	}
}

func decodeLines(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out []string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	return out
}

func TestLogsLinesCapped(t *testing.T) {
	e := newEnv(t, "dovecot")
	log := e.srv.cfg.LogPath
	writeLines(t, log+".1", 0, 1500)
	writeLines(t, log, 1500, 1500)
	got := decodeLines(t, e.do("GET", "/logs?lines=5000", "", testToken))
	if len(got) != MaxLogLines {
		t.Fatalf("lines=5000 returned %d, want %d", len(got), MaxLogLines)
	}
	if got[len(got)-1] != "line 2999" || got[0] != "line 1000" {
		t.Fatalf("not newest-last across rotation: first %q last %q", got[0], got[len(got)-1])
	}
	got = decodeLines(t, e.do("GET", "/logs?lines=3", "", testToken))
	if strings.Join(got, ",") != "line 2997,line 2998,line 2999" {
		t.Fatalf("lines=3: %v", got)
	}
	got = decodeLines(t, e.do("GET", "/logs", "", testToken))
	if len(got) != DefaultLogLines {
		t.Fatalf("default: %d lines", len(got))
	}
	for _, bad := range []string{"0", "-1", "x", "1e3"} {
		if rec := e.do("GET", "/logs?lines="+bad, "", testToken); rec.Code != http.StatusBadRequest {
			t.Errorf("lines=%s: %d, want 400", bad, rec.Code)
		}
	}
	// Long lines are cut at MaxLineLen bytes.
	os.WriteFile(log, []byte(strings.Repeat("a", 5000)+"\nshort\n"), 0o600)
	got = decodeLines(t, e.do("GET", "/logs?lines=2", "", testToken))
	if len(got) != 2 || len(got[0]) != MaxLineLen || got[1] != "short" {
		t.Fatalf("long line handling: %d lines, len0=%d", len(got), len(got[0]))
	}
}

func TestLogsGrepFixedStringCaseInsensitive(t *testing.T) {
	e := newEnv(t, "postfix")
	os.WriteFile(e.srv.cfg.LogPath, []byte("a status=SENT x\nb .* regex\nc status=deferred\nd Status=Sent y\n"), 0o600)
	got := decodeLines(t, e.do("GET", "/logs?grep=status%3Dsent", "", testToken))
	if strings.Join(got, "|") != "a status=SENT x|d Status=Sent y" {
		t.Fatalf("grep: %v", got)
	}
	got = decodeLines(t, e.do("GET", "/logs?grep=.*", "", testToken))
	if len(got) != 1 || got[0] != "b .* regex" {
		t.Fatalf("grep is not fixed-string: %v", got)
	}
	if rec := e.do("GET", "/logs?grep="+strings.Repeat("x", MaxGrepLen+1), "", testToken); rec.Code != http.StatusBadRequest {
		t.Fatalf("long grep: %d, want 400", rec.Code)
	}
	if len(e.run.called()) != 0 {
		t.Fatalf("logs ran commands: %v", e.run.called())
	}
}

func TestLogsMissingFile(t *testing.T) {
	e := newEnv(t, "postfix")
	got := decodeLines(t, e.do("GET", "/logs", "", testToken))
	if len(got) != 0 || e.do("GET", "/logs", "", testToken).Body.String() != "[]\n" {
		t.Fatalf("missing log: %v", got)
	}
}

func TestRotateLogs(t *testing.T) {
	e := newEnv(t, "dovecot")
	log := e.srv.cfg.LogPath
	e.srv.cfg.MaxLogSize = 100
	os.WriteFile(log, []byte("small\n"), 0o600)
	if rotated, err := e.srv.RotateLogs(context.Background()); err != nil || rotated {
		t.Fatalf("small log rotated=%v err=%v", rotated, err)
	}
	os.WriteFile(log+".1", []byte("old1\n"), 0o600)
	os.WriteFile(log+".2", []byte("old2\n"), 0o600)
	os.WriteFile(log, []byte(strings.Repeat("x", 100)), 0o600)
	if rotated, err := e.srv.RotateLogs(context.Background()); err != nil || !rotated {
		t.Fatalf("big log rotated=%v err=%v", rotated, err)
	}
	if b, _ := os.ReadFile(log + ".2"); string(b) != "old1\n" {
		t.Errorf(".2 = %q", b)
	}
	if b, _ := os.ReadFile(log + ".1"); len(b) != 100 {
		t.Errorf(".1 has %d bytes", len(b))
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Errorf("log still exists: %v", err)
	}
	if got := e.run.called(); len(got) != 1 || got[0] != "doveadm log reopen" {
		t.Errorf("reopen calls: %v", got)
	}
	pf := newEnv(t, "postfix")
	pf.srv.cfg.MaxLogSize = 10
	os.WriteFile(pf.srv.cfg.LogPath, []byte(strings.Repeat("x", 10)), 0o600)
	if _, err := pf.srv.RotateLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := pf.run.called(); len(got) != 1 || got[0] != "postfix reload" {
		t.Errorf("postfix reopen calls: %v", got)
	}
}

func TestRotateLogsRetriesFailedReopen(t *testing.T) {
	e := newEnv(t, "dovecot")
	log := e.srv.cfg.LogPath
	e.srv.cfg.MaxLogSize = 10
	os.WriteFile(log, []byte(strings.Repeat("x", 10)), 0o600)
	e.run.err["doveadm log reopen"] = fmt.Errorf("exit status 75")
	if rotated, err := e.srv.RotateLogs(context.Background()); !rotated || err == nil {
		t.Fatalf("rotated=%v err=%v; want rotated with reopen error", rotated, err)
	}
	// Next ticks: nothing to rotate (no base file), but the reopen is
	// retried until it succeeds.
	if _, err := e.srv.RotateLogs(context.Background()); err == nil {
		t.Fatal("pending reopen not retried (or error swallowed)")
	}
	delete(e.run.err, "doveadm log reopen")
	if _, err := e.srv.RotateLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.RotateLogs(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.run.called(); len(got) != 3 {
		t.Fatalf("reopen calls %v, want 3 (fail, fail, ok) and none after", got)
	}
}
