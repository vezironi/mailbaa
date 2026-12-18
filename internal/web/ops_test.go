package web

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mailbaa/internal/agent"
)

// fakeAgent records calls and answers from canned data.
type fakeAgent struct {
	mu       sync.Mutex
	calls    []string
	queue    []agent.QueueEntry
	logs     []string
	quota    []agent.Quota
	err      error // returned by every call when set
	logLines int
	logGrep  string
}

func (f *fakeAgent) rec(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
	return f.err
}
func (f *fakeAgent) called(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == s {
			return true
		}
	}
	return false
}
func (f *fakeAgent) Queue(context.Context) ([]agent.QueueEntry, error) {
	return f.queue, f.rec("queue")
}
func (f *fakeAgent) FlushQueue(context.Context) error { return f.rec("flush") }
func (f *fakeAgent) DeleteQueued(_ context.Context, id string) error {
	return f.rec("delete:" + id)
}
func (f *fakeAgent) Requeue(_ context.Context, id string) error { return f.rec("requeue:" + id) }
func (f *fakeAgent) Logs(_ context.Context, lines int, grep string) ([]string, error) {
	f.logLines, f.logGrep = lines, grep
	return f.logs, f.rec("logs")
}
func (f *fakeAgent) Quota(context.Context) ([]agent.Quota, error) {
	return f.quota, f.rec("quota")
}
func (f *fakeAgent) DeleteMaildir(_ context.Context, domain, local string) (string, error) {
	return "", f.rec("maildir:" + local + "@" + domain)
}
func (f *fakeAgent) DeleteDomainDir(_ context.Context, domain string) (string, error) {
	return "", f.rec("domaindir:" + domain)
}

func (f *fakeAgent) ApplyRelay(context.Context) error { return f.rec("relay") }

// withAgents installs the fakes; a nil one means "no agent" (an untyped
// nil interface, not a nil *fakeAgent).
func withAgents(pf, dv *fakeAgent) func(*Config) {
	return func(c *Config) {
		c.Agents = Agents{}
		if pf != nil {
			c.Agents.Postfix = pf
		}
		if dv != nil {
			c.Agents.Dovecot = dv
		}
	}
}

func TestQueueSuperOnly(t *testing.T) {
	pf := &fakeAgent{queue: []agent.QueueEntry{{ID: "ABC123", Sender: "a@own.com", Recipients: []string{"x@y.com"}, Size: 10, Arrival: 1700000000, Reason: "connect refused"}}}
	e := newScopedWith(t, withAgents(pf, &fakeAgent{}))
	da := e.loginAs("dadmin")
	for _, p := range []string{"/queue", "/logs", "/resources"} {
		expectStatus(t, e.get(p, da.c), 403, "domain admin GET "+p)
	}
	for _, p := range []string{"/queue/flush", "/queue/ABC123/delete", "/queue/ABC123/requeue"} {
		expectStatus(t, e.post(da, p, nil), 403, "domain admin POST "+p)
	}
	if len(pf.calls) != 0 {
		t.Fatalf("agent called for a domain admin: %v", pf.calls)
	}
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/queue", su.c), 200, "super GET /queue")
	for _, want := range []string{"ABC123", "a@own.com", "x@y.com", "connect refused"} {
		if !strings.Contains(b, want) {
			t.Errorf("queue page lacks %q", want)
		}
	}
}

func TestQueueDeletePassesValidatedID(t *testing.T) {
	pf := &fakeAgent{}
	e := newEnvWith(t, withAgents(pf, nil))
	su := e.loginAs("admin")
	pf.calls = nil // the overview loaded by loginAs reads the queue
	if res := e.post(su, "/queue/ABC123/delete", nil); res.StatusCode != 303 {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	if res := e.post(su, "/queue/ABC123/requeue", nil); res.StatusCode != 303 {
		t.Fatalf("requeue: %d", res.StatusCode)
	}
	if res := e.post(su, "/queue/flush", nil); res.StatusCode != 303 {
		t.Fatalf("flush: %d", res.StatusCode)
	}
	for _, id := range []string{"ALL", "abc", "-d", "..%2Fx", "ABC123%20-d"} {
		res := e.post(su, "/queue/"+id+"/delete", nil)
		if res.StatusCode == 303 || res.StatusCode == 200 {
			t.Errorf("id %q accepted: %d", id, res.StatusCode)
		}
	}
	want := []string{"delete:ABC123", "requeue:ABC123", "flush"}
	if strings.Join(pf.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("agent calls %v, want %v", pf.calls, want)
	}
}

func TestQueueAgentErrorShowsBannerNotRawError(t *testing.T) {
	pf := &fakeAgent{err: errors.New("Get http://postfix:8700/queue: Bearer SECRETTOKEN")}
	e := newEnvWith(t, withAgents(pf, nil))
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/queue", su.c), 200, "queue")
	if strings.Contains(b, "SECRETTOKEN") || strings.Contains(b, "8700") {
		t.Fatalf("raw error leaked:\n%s", b)
	}
	if !strings.Contains(b, `role="alert"`) {
		t.Fatal("no banner")
	}
	// No agent configured at all.
	e2 := newEnvWith(t, nil)
	su2 := e2.loginAs("admin")
	b = expectStatus(t, e2.get("/queue", su2.c), 200, "queue without agent")
	if !strings.Contains(b, "kullanılamıyor") {
		t.Fatal("no unavailable notice")
	}
}

func TestLogsGrepEscapedInHTML(t *testing.T) {
	pf := &fakeAgent{logs: []string{`<script>alert(1)</script> status=sent`}}
	dv := &fakeAgent{}
	e := newEnvWith(t, withAgents(pf, dv))
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/logs?svc=postfix&grep="+url.QueryEscape("<b>x</b>"), su.c), 200, "logs")
	if strings.Contains(b, "<script>alert(1)") || strings.Contains(b, "<b>x</b>") {
		t.Fatalf("unescaped output:\n%s", b)
	}
	if !strings.Contains(b, "&lt;script&gt;alert(1)") {
		t.Fatal("log line not shown escaped")
	}
	if pf.logGrep != "<b>x</b>" || pf.logLines != 200 {
		t.Fatalf("agent got lines=%d grep=%q", pf.logLines, pf.logGrep)
	}
	expectStatus(t, e.get("/logs?svc=dovecot&lines=2000", su.c), 200, "dovecot logs")
	if dv.logLines != 2000 {
		t.Fatalf("dovecot lines %d", dv.logLines)
	}
	// Invalid input never reaches the agent.
	pf.calls = nil
	for _, q := range []string{"svc=rspamd", "svc=postfix&lines=9999", "svc=postfix&lines=x", "svc=postfix&grep=" + strings.Repeat("a", 201)} {
		res := e.get("/logs?"+q, su.c)
		if res.StatusCode != 400 {
			t.Errorf("%s: status %d", q, res.StatusCode)
		}
	}
	if len(pf.calls) != 0 {
		t.Fatalf("agent called on bad input: %v", pf.calls)
	}
}

func TestMailboxDeleteCallsAgent(t *testing.T) {
	dv := &fakeAgent{}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	m, err := e.st.CreateMailbox(e.own.ID, "ali", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	su := e.loginAs("admin")
	res := e.post(su, "/mailboxes/"+itoa(m.ID)+"/delete", nil)
	if res.StatusCode != 303 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); strings.Contains(loc, "warn") {
		t.Fatalf("unexpected warning: %s", loc)
	}
	if !dv.called("maildir:ali@own.com") {
		t.Fatalf("agent calls %v", dv.calls)
	}
	if _, err := e.st.GetMailbox(m.ID); err == nil {
		t.Fatal("mailbox still in DB")
	}
}

func TestMailboxDeleteAgentDownStillDeletesDB(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"error":    withAgents(&fakeAgent{}, &fakeAgent{err: errors.New("dial tcp: refused")}),
		"no-agent": nil,
	} {
		t.Run(name, func(t *testing.T) {
			e := newScopedWith(t, mod)
			m, err := e.st.CreateMailbox(e.own.ID, "ali", "password123", "", 0)
			if err != nil {
				t.Fatal(err)
			}
			su := e.loginAs("admin")
			res := e.post(su, "/mailboxes/"+itoa(m.ID)+"/delete", nil)
			if res.StatusCode != 303 {
				t.Fatalf("status %d", res.StatusCode)
			}
			loc := res.Header.Get("Location")
			if !strings.Contains(loc, "warn=maildir") {
				t.Fatalf("no warning in %q", loc)
			}
			if _, err := e.st.GetMailbox(m.ID); err == nil {
				t.Fatal("mailbox still in DB")
			}
			b := expectStatus(t, e.get(loc, su.c), 200, "domain page")
			if !strings.Contains(b, "role=\"status\"") || !strings.Contains(b, "kaldırılamadı") {
				t.Fatalf("warning banner missing:\n%s", b)
			}
		})
	}
}

func TestMailboxDeleteMissingMaildirIsNotAWarning(t *testing.T) {
	dv := &fakeAgent{err: &agent.StatusError{Code: 404, Message: "not found"}}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	m, _ := e.st.CreateMailbox(e.own.ID, "ali", "password123", "", 0)
	su := e.loginAs("admin")
	res := e.post(su, "/mailboxes/"+itoa(m.ID)+"/delete", nil)
	if loc := res.Header.Get("Location"); res.StatusCode != 303 || strings.Contains(loc, "warn") {
		t.Fatalf("%d %s", res.StatusCode, loc)
	}
}

func TestDomainDeleteCallsAgent(t *testing.T) {
	dv := &fakeAgent{}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	su := e.loginAs("admin")
	res := e.post(su, "/domains/"+itoa(e.other.ID)+"/delete", nil)
	if res.StatusCode != 303 || strings.Contains(res.Header.Get("Location"), "warn") {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if !dv.called("domaindir:other.com") {
		t.Fatalf("agent calls %v", dv.calls)
	}
	// Agent failure: still deleted, warning shown.
	dv.err = errors.New("down")
	res = e.post(su, "/domains/"+itoa(e.own.ID)+"/delete", nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "warn=domaindir") {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestDomainAdminSeesOnlyOwnQuota(t *testing.T) {
	dv := &fakeAgent{quota: []agent.Quota{
		{Address: "ali@own.com", Bytes: 5 << 20, Limit: 1 << 30},
		{Address: "zed@other.com", Bytes: 777 << 20, Limit: 1 << 30},
	}}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	if _, err := e.st.CreateMailbox(e.own.ID, "ali", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateMailbox(e.other.ID, "zed", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	da := e.loginAs("dadmin")
	b := expectStatus(t, e.get("/domains/"+itoa(e.own.ID), da.c), 200, "own domain")
	if !strings.Contains(b, "5 MiB") {
		t.Error("own usage missing")
	}
	if strings.Contains(b, "777") || strings.Contains(b, "zed@") {
		t.Error("other domain's usage leaked")
	}
	expectStatus(t, e.get("/domains/"+itoa(e.other.ID), da.c), 404, "other domain")
}

func TestResourcesPage(t *testing.T) {
	dv := &fakeAgent{quota: []agent.Quota{
		{Address: "ali@own.com", Bytes: 5 << 20},
		{Address: "ali2@own.com", Bytes: 3 << 20},
		{Address: "zed@other.com", Bytes: 100 << 20},
	}}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	e.st.CreateMailbox(e.own.ID, "ali", "password123", "", 10<<20)
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/resources", su.c), 200, "resources")
	for _, want := range []string{"own.com", "other.com", "8 MiB", "100 MiB", "go1."} {
		if !strings.Contains(b, want) {
			t.Errorf("resources lacks %q", want)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
