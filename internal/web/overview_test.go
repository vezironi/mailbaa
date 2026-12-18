package web

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/agent"
)

var (
	tagRe    = regexp.MustCompile(`<[^>]*>`)
	statDDRe = regexp.MustCompile(`(?s)<dd class="stat-value[^"]*">(.*?)</dd>`)
)

// statValue is the text of the overview stat card id ("" when the card is
// absent).
func statValue(t *testing.T, page, id string) string {
	t.Helper()
	i := strings.Index(page, `id="stat-`+id+`"`)
	if i < 0 {
		return ""
	}
	m := statDDRe.FindStringSubmatch(page[i:])
	if m == nil {
		t.Fatalf("stat %s has no value:\n%s", id, page[i:])
	}
	return strings.TrimSpace(tagRe.ReplaceAllString(m[1], ""))
}

func mustMailbox(t *testing.T, e *scoped, domainID int64, local string) {
	t.Helper()
	if _, err := e.st.CreateMailbox(domainID, local, "password123", "", 0); err != nil {
		t.Fatal(err)
	}
}

// A domain admin's overview counts only the domains in scope: mailboxes,
// storage and DNS of other domains never show up.
func TestOverviewDomainAdminScope(t *testing.T) {
	dv := &fakeAgent{quota: []agent.Quota{
		{Address: "a@own.com", Bytes: 10 << 20},
		{Address: "b@own.com", Bytes: 5 << 20},
		{Address: "x@other.com", Bytes: 700 << 20},
		{Address: "y@xown.com", Bytes: 900 << 20},
	}}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	mustMailbox(t, e, e.own.ID, "a")
	mustMailbox(t, e, e.own.ID, "b")
	mustMailbox(t, e, e.other.ID, "x")
	mustMailbox(t, e, e.other.ID, "y")
	mustMailbox(t, e, e.other.ID, "z")

	da := e.loginAs("dadmin")
	b := expectStatus(t, e.get("/", da.c), 200, "dadmin overview")
	for id, want := range map[string]string{"domains": "1", "mailboxes": "2", "used": "15 MiB", "dns": "0"} {
		if got := statValue(t, b, id); got != want {
			t.Errorf("dadmin stat %s = %q, want %q", id, got, want)
		}
	}
	if strings.Contains(b, "other.com") || strings.Contains(b, "700 MiB") {
		t.Fatalf("out-of-scope data on the domain admin overview:\n%s", b)
	}

	su := e.loginAs("admin")
	b = expectStatus(t, e.get("/", su.c), 200, "super overview")
	for id, want := range map[string]string{"domains": "2", "mailboxes": "5", "used": "715 MiB"} {
		if got := statValue(t, b, id); got != want {
			t.Errorf("super stat %s = %q, want %q", id, got, want)
		}
	}
}

// Without an agent, or with a failing one, the stats that need it show a
// dash with an accessible "unknown" label and the page still renders.
func TestOverviewAgentDownShowsDash(t *testing.T) {
	failing := errors.New("Get http://dovecot:8700/quota: Bearer SECRETTOKEN")
	for name, mod := range map[string]func(*Config){
		"error":    withAgents(&fakeAgent{err: failing}, &fakeAgent{err: failing}),
		"no-agent": nil,
	} {
		t.Run(name, func(t *testing.T) {
			e := newScopedWith(t, mod)
			mustMailbox(t, e, e.own.ID, "a")
			su := e.loginAs("admin")
			b := expectStatus(t, e.get("/", su.c), 200, "overview")
			for _, id := range []string{"used", "queue"} {
				if got := statValue(t, b, id); got != "—"+tr("overview.unknown") {
					t.Errorf("stat %s = %q, want a dash", id, got)
				}
			}
			if got := statValue(t, b, "mailboxes"); got != "1" {
				t.Errorf("mailboxes = %q", got)
			}
			if strings.Contains(b, "SECRETTOKEN") || strings.Contains(b, "dovecot:8700") {
				t.Fatal("raw agent error on the page")
			}
		})
	}
}

// No domains: the table becomes an empty card; super admins get the
// "add a domain" action, domain admins do not.
func TestOverviewEmptyState(t *testing.T) {
	e := newEnv(t)
	if _, err := e.st.CreateAdmin("lonely", "password123", "domain", []int64{}); err != nil {
		t.Fatal(err)
	}
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/", su.c), 200, "super overview")
	if !strings.Contains(b, `class="empty"`) || !strings.Contains(b, tr("overview.empty_title")) {
		t.Fatalf("no empty card:\n%s", b)
	}
	if !strings.Contains(b, `href="/domains/new"`) {
		t.Fatal("super empty state lacks the add-domain action")
	}
	if strings.Contains(b, "<table") {
		t.Fatal("empty overview renders a table")
	}
	for _, id := range []string{"domains", "mailboxes", "dns"} {
		if got := statValue(t, b, id); got != "0" {
			t.Errorf("stat %s = %q, want 0", id, got)
		}
	}

	lo := e.loginAs("lonely")
	b = expectStatus(t, e.get("/", lo.c), 200, "domain admin overview")
	if !strings.Contains(b, `class="empty"`) || !strings.Contains(b, tr("domains.empty")) {
		t.Fatalf("no empty card for the domain admin:\n%s", b)
	}
	if strings.Contains(b, `href="/domains/new"`) {
		t.Fatal("domain admin offered to add a domain")
	}
}

// The queue stat is for super admins; a domain admin's overview neither
// shows it nor asks the Postfix agent.
func TestOverviewQueueSuperOnly(t *testing.T) {
	pf := &fakeAgent{queue: []agent.QueueEntry{{ID: "AAA111"}, {ID: "BBB222"}}}
	e := newScopedWith(t, withAgents(pf, &fakeAgent{}))
	da := e.loginAs("dadmin")
	b := expectStatus(t, e.get("/", da.c), 200, "dadmin overview")
	if strings.Contains(b, `id="stat-queue"`) || strings.Contains(b, `href="/queue"`) {
		t.Fatal("domain admin sees the queue")
	}
	if pf.called("queue") {
		t.Fatalf("postfix agent asked for a domain admin: %v", pf.calls)
	}
	su := e.loginAs("admin")
	b = expectStatus(t, e.get("/", su.c), 200, "super overview")
	if got := statValue(t, b, "queue"); got != "2" {
		t.Fatalf("queue stat = %q, want 2", got)
	}
}

// barrierAgent answers only once the other agent has been called too, so
// the overview gets both values only if it asks them concurrently.
type barrierAgent struct {
	fakeAgent
	mine, other chan struct{}
}

func (b *barrierAgent) wait(ctx context.Context) error {
	close(b.mine)
	select {
	case <-b.other:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (b *barrierAgent) Queue(ctx context.Context) ([]agent.QueueEntry, error) {
	if err := b.wait(ctx); err != nil {
		return nil, err
	}
	return []agent.QueueEntry{{ID: "AAA111"}}, nil
}
func (b *barrierAgent) Quota(ctx context.Context) ([]agent.Quota, error) {
	if err := b.wait(ctx); err != nil {
		return nil, err
	}
	return []agent.Quota{{Address: "a@own.com", Bytes: 3 << 20}}, nil
}

// hangAgent never answers and ignores its context.
type hangAgent struct {
	fakeAgent
	release chan struct{}
}

func (h *hangAgent) Queue(context.Context) ([]agent.QueueEntry, error) {
	<-h.release
	return nil, errors.New("late")
}
func (h *hangAgent) Quota(context.Context) ([]agent.Quota, error) {
	<-h.release
	return nil, errors.New("late")
}

func setOverviewBudget(t *testing.T, d time.Duration) {
	t.Helper()
	old := overviewBudget
	overviewBudget = d
	t.Cleanup(func() { overviewBudget = old })
}

func TestOverviewBudget(t *testing.T) {
	if overviewBudget != 3*time.Second {
		t.Fatalf("overview budget %v, want 3s", overviewBudget)
	}
}

func TestOverviewAgentsConcurrent(t *testing.T) {
	setOverviewBudget(t, 2*time.Second)
	a, b := make(chan struct{}), make(chan struct{})
	pf := &barrierAgent{mine: a, other: b}
	dv := &barrierAgent{mine: b, other: a}
	e := newScopedWith(t, func(c *Config) { c.Agents = Agents{Postfix: pf, Dovecot: dv} })
	mustMailbox(t, e, e.own.ID, "a")
	// loginAs loads the overview once; use fresh barriers for the real check.
	su := e.loginAs("admin")
	pf.mine, pf.other = make(chan struct{}), make(chan struct{})
	dv.mine, dv.other = pf.other, pf.mine
	b2 := expectStatus(t, e.get("/", su.c), 200, "overview")
	if got := statValue(t, b2, "queue"); got != "1" {
		t.Errorf("queue = %q, want 1 (agents not asked concurrently?)", got)
	}
	if got := statValue(t, b2, "used"); got != "3 MiB" {
		t.Errorf("used = %q, want 3 MiB (agents not asked concurrently?)", got)
	}
}

func TestOverviewAgentTimeoutShowsDash(t *testing.T) {
	setOverviewBudget(t, 200*time.Millisecond)
	h := &hangAgent{release: make(chan struct{})}
	t.Cleanup(func() { close(h.release) })
	e := newScopedWith(t, func(c *Config) { c.Agents = Agents{Postfix: h, Dovecot: h} })
	su := e.loginAs("admin")
	start := time.Now()
	b := expectStatus(t, e.get("/", su.c), 200, "overview")
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("overview took %v with a hanging agent", d)
	}
	for _, id := range []string{"used", "queue"} {
		if got := statValue(t, b, id); !strings.HasPrefix(got, "—") {
			t.Errorf("stat %s = %q, want a dash", id, got)
		}
	}
	if !strings.Contains(b, tr("overview.agent_slow")) {
		t.Error("timeout not explained")
	}
}

// Super admins see the alerts card only when there is something to act on.
func TestOverviewAlerts(t *testing.T) {
	e := newScoped(t)
	su := e.loginAs("admin")
	b := expectStatus(t, e.get("/", su.c), 200, "overview")
	if !strings.Contains(b, tr("overview.alert_no_hostname")) || !strings.Contains(b, tr("overview.alert_no_ip")) {
		t.Fatalf("missing hostname/IP alerts:\n%s", b)
	}
	da := e.loginAs("dadmin")
	if b := expectStatus(t, e.get("/", da.c), 200, "dadmin"); strings.Contains(b, `id="alerts"`) {
		t.Fatal("domain admin sees system alerts")
	}
	if err := e.st.SetSetting("hostname", "mail.own.com"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting("public_ipv4", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if b := expectStatus(t, e.get("/", su.c), 200, "overview"); strings.Contains(b, `id="alerts"`) {
		t.Fatalf("alerts card shown with nothing to say:\n%s", b)
	}
}

// / and /domains render the same domain table.
func TestDomainsPageSharesTable(t *testing.T) {
	e := newScoped(t)
	su := e.loginAs("admin")
	for _, p := range []string{"/", "/domains"} {
		b := expectStatus(t, e.get(p, su.c), 200, p)
		if !strings.Contains(b, `id="domain-table"`) || !strings.Contains(b, "own.com") {
			t.Fatalf("%s lacks the domain table", p)
		}
	}
	if b := body(t, e.get("/domains", su.c)); strings.Contains(b, `id="stat-domains"`) {
		t.Fatal("/domains shows the overview stats")
	}
}
