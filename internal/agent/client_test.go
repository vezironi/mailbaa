package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestClientAgainstServer(t *testing.T) {
	pf := newEnv(t, "postfix")
	pf.run.out["postqueue -j"], _ = os.ReadFile("testdata/postqueue.jsonl")
	os.WriteFile(pf.srv.cfg.LogPath, []byte("one\ntwo status=sent\n"), 0o600)
	ts := httptest.NewServer(pf.h)
	defer ts.Close()
	ctx := context.Background()
	c := NewClient(ts.URL, testToken)
	q, err := c.Queue(ctx)
	if err != nil || len(q) != 2 || q[1].Recipients[0] != "veli@ornek.test" {
		t.Fatalf("Queue: %+v %v", q, err)
	}
	if err := c.DeleteQueued(ctx, "4BC2D1E0A3F"); err != nil {
		t.Fatal(err)
	}
	if err := c.Requeue(ctx, "4BC2D1E0A3F"); err != nil {
		t.Fatal(err)
	}
	if err := c.FlushQueue(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	lines, err := c.Logs(ctx, 10, "SENT")
	if err != nil || len(lines) != 1 || lines[0] != "two status=sent" {
		t.Fatalf("Logs: %v %v", lines, err)
	}
	// Client-side validation: a bad id never leaves the process.
	if err := c.DeleteQueued(ctx, "../x"); err == nil {
		t.Fatal("bad id accepted by client")
	}
	var se *StatusError
	if err := NewClient(ts.URL, "wrong").Reload(ctx); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %v", err)
	}
	if err := NewClient(ts.URL, "").Reload(ctx); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %v", err)
	}

	dc := newEnv(t, "dovecot")
	dc.run.out["doveadm -f json quota get -A"], _ = os.ReadFile("testdata/quota.json")
	mkMaildir(t, dc.srv.cfg.VmailRoot, "ornek.test", "ali")
	ts2 := httptest.NewServer(dc.h)
	defer ts2.Close()
	c2 := NewClient(ts2.URL+"/", testToken)
	qs, err := c2.Quota(ctx)
	if err != nil || len(qs) != 2 {
		t.Fatalf("Quota: %v %v", qs, err)
	}
	name, err := c2.DeleteMaildir(ctx, "ornek.test", "ali")
	if err != nil || !strings.HasSuffix(name, "-ornek.test-ali") {
		t.Fatalf("DeleteMaildir: %q %v", name, err)
	}
	if _, err := c2.DeleteMaildir(ctx, "ornek.test", "ali"); !errors.As(err, &se) || se.Code != http.StatusNotFound {
		t.Fatalf("second DeleteMaildir: %v", err)
	}
	if name, err := c2.DeleteDomainDir(ctx, "ornek.test"); err != nil || !strings.HasSuffix(name, "-ornek.test") {
		t.Fatalf("DeleteDomainDir: %q %v", name, err)
	}
	if c2.HTTP.Timeout != ClientTimeout {
		t.Fatalf("timeout %v", c2.HTTP.Timeout)
	}
}

func TestEnsureToken(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/agent/token"
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if err := EnsureToken(p, logf); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) != 64 || strings.Trim(tok, "0123456789abcdef") != "" {
		t.Fatalf("token %q", tok)
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	if err := EnsureToken(p, logf); err != nil {
		t.Fatal(err)
	}
	if b2, _ := os.ReadFile(p); string(b2) != string(b) {
		t.Fatal("existing token overwritten")
	}
	got, err := ReadToken(p)
	if err != nil || got != tok {
		t.Fatalf("ReadToken %q %v", got, err)
	}
	if len(logged) != 0 {
		t.Fatalf("logged for a valid token: %v", logged)
	}
	// Invalid existing tokens are replaced (and logged).
	for _, bad := range []string{"", "short\n", strings.Repeat("z", 64), strings.Repeat("ab", 31) + "\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		logged = nil
		if err := EnsureToken(p, logf); err != nil {
			t.Fatalf("%q: %v", bad, err)
		}
		nb, _ := os.ReadFile(p)
		nt := strings.TrimSpace(string(nb))
		if len(nt) != 64 || strings.Trim(nt, "0123456789abcdef") != "" {
			t.Fatalf("%q not replaced: %q", bad, nb)
		}
		if len(logged) != 1 {
			t.Fatalf("%q: replacement not logged: %v", bad, logged)
		}
	}
}
