package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// overviewBudget bounds the agent calls of the overview and the domain
// list: both agents are asked at once and whatever has not answered by
// then is shown as unknown. Shorter than agentTimeout so a hanging agent
// does not hold up the home page.
var overviewBudget = 3 * time.Second

// agentSnapshot is what the overview learned from the agents. A non-empty
// *Err is the i18n key of the reason the value is unknown.
type agentSnapshot struct {
	Usage    map[string]int64 // quota usage by lower-case address
	UsageErr string
	Queue    int
	QueueErr string
}

// agentResultKey maps an agent failure to the short reason shown under an
// unknown stat; real errors are logged (they can name internal URLs).
func agentResultKey(what string, err error) string {
	switch {
	case errors.Is(err, errNoAgent):
		return "overview.agent_missing"
	case errors.Is(err, context.DeadlineExceeded):
		return "overview.agent_slow"
	}
	agentErrKey(what, err)
	return "overview.agent_down"
}

// fetchAgents asks the Dovecot agent for quota usage and, when withQueue,
// the Postfix agent for the queue, concurrently and within overviewBudget.
// It returns at the budget even if an agent ignores its context.
func (s *Server) fetchAgents(r *http.Request, withQueue bool) agentSnapshot {
	ctx, cancel := context.WithTimeout(r.Context(), overviewBudget)
	defer cancel()
	type quotaRes struct {
		m   map[string]int64
		err error
	}
	type queueRes struct {
		n   int
		err error
	}
	qc := make(chan quotaRes, 1)
	go func() {
		a := s.cfg.Agents.Dovecot
		if a == nil {
			qc <- quotaRes{err: errNoAgent}
			return
		}
		rows, err := a.Quota(ctx)
		m := make(map[string]int64, len(rows))
		for _, q := range rows {
			m[strings.ToLower(q.Address)] = q.Bytes
		}
		qc <- quotaRes{m, err}
	}()
	var pc chan queueRes
	if withQueue {
		pc = make(chan queueRes, 1)
		go func() {
			a := s.cfg.Agents.Postfix
			if a == nil {
				pc <- queueRes{err: errNoAgent}
				return
			}
			rows, err := a.Queue(ctx)
			pc <- queueRes{len(rows), err}
		}()
	}
	var snap agentSnapshot
	// A result already delivered wins over the expired budget.
	q, ok := receive(ctx, qc)
	switch {
	case !ok:
		snap.UsageErr = agentResultKey("quota", context.DeadlineExceeded)
	case q.err != nil:
		snap.UsageErr = agentResultKey("quota", q.err)
	default:
		snap.Usage = q.m
	}
	if withQueue {
		p, ok := receive(ctx, pc)
		switch {
		case !ok:
			snap.QueueErr = agentResultKey("queue", context.DeadlineExceeded)
		case p.err != nil:
			snap.QueueErr = agentResultKey("queue", p.err)
		default:
			snap.Queue = p.n
		}
	}
	return snap
}

// receive waits for c until ctx ends, preferring a value already sent.
func receive[T any](ctx context.Context, c <-chan T) (T, bool) {
	select {
	case v := <-c:
		return v, true
	default:
	}
	select {
	case v := <-c:
		return v, true
	case <-ctx.Done():
		select {
		case v := <-c:
			return v, true
		default:
			var zero T
			return zero, false
		}
	}
}

// domainUsage sums the usage of the mailboxes of domain name (ASCII form).
func domainUsage(usage map[string]int64, name string) int64 {
	var n int64
	suffix := "@" + strings.ToLower(name)
	for addr, b := range usage {
		if strings.HasSuffix(addr, suffix) {
			n += b
		}
	}
	return n
}

// domainRows builds the shared domain table for the principal's domains;
// usage may be nil (unknown).
func (s *Server) domainRows(r *http.Request, usage map[string]int64) ([]domainRow, error) {
	domains, err := s.svcListDomains(principal(r))
	if err != nil {
		return nil, err
	}
	stats, err := s.store.MailboxStats()
	if err != nil {
		return nil, err
	}
	rows := make([]domainRow, 0, len(domains))
	for _, d := range domains {
		st := stats[d.ID]
		row := domainRow{Domain: d, Mailboxes: st.Count, Quota: st.Quota, Check: "none"}
		if usage != nil {
			row.Used, row.UsedKnown = domainUsage(usage, d.Name), true
		}
		rep, ok, err := s.store.LastDNSCheck(d.ID)
		if err != nil {
			return nil, err
		}
		if ok {
			row.Check = string(rep.Worst())
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// overviewStats are the summary numbers of the home page, all limited to
// the principal's domains.
type overviewStats struct {
	Domains, Inactive  int
	Mailboxes          int64
	Allocated          int64
	Used               int64
	UsedErr            string // i18n key; "" when Used is known
	ShowQueue          bool
	Queue              int
	QueueErr           string
	DNSIssues, DNSFail int
	DNSUnchecked       int
}

// overviewAlert is one line of the super admin's "needs attention" card.
type overviewAlert struct {
	Level string // fail or warn
	Key   string // i18n key of the message
	Arg   string // optional %s argument
	Href  string // where to fix it
	Link  string // i18n key of the link text
}

type overviewPage struct {
	domainsPage
	Stats    overviewStats
	Alerts   []overviewAlert
	Hostname string
	Super    bool
}

// overviewAlerts collects the existing warning sources for super admins.
func (s *Server) overviewAlerts() ([]overviewAlert, string, error) {
	var out []overviewAlert
	if k := s.proxyCertWarning(); k != "" {
		out = append(out, overviewAlert{Level: "fail", Key: k, Href: "/settings", Link: "overview.alert_open_settings"})
	}
	host, err := s.hostname()
	if err != nil {
		return nil, "", err
	}
	if host == "" {
		out = append(out, overviewAlert{Level: "warn", Key: "overview.alert_no_hostname", Href: "/settings", Link: "overview.alert_open_settings"})
	}
	ips, err := s.publicIPList()
	if err != nil {
		return nil, "", err
	}
	if len(ips) == 0 {
		out = append(out, overviewAlert{Level: "warn", Key: "overview.alert_no_ip", Href: "/settings", Link: "overview.alert_open_settings"})
	}
	if s.guard == nil {
		return out, host, nil
	}
	if seen := s.guard.GatewayFailureSeen(); !seen.IsZero() {
		out = append(out, overviewAlert{Level: "warn", Key: "overview.alert_gateway", Arg: seen.UTC().Format("2006-01-02 15:04"),
			Href: "/security", Link: "overview.alert_open_security"})
	}
	return out, host, nil
}

// GET / — the overview: summary numbers, system alerts (super admins) and
// the domain table.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	super := p.IsSuper()
	snap := s.fetchAgents(r, super)
	var usage map[string]int64
	if snap.UsageErr == "" {
		usage = snap.Usage
	}
	rows, err := s.domainRows(r, usage)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page := overviewPage{domainsPage: domainsPage{Domains: rows, CanCreate: p.CanCreateDomain(), Warn: warnKey(r)}, Super: super}
	st := &page.Stats
	st.Domains = len(rows)
	st.UsedErr = snap.UsageErr
	st.ShowQueue, st.Queue, st.QueueErr = super, snap.Queue, snap.QueueErr
	for _, row := range rows {
		if !row.Domain.Active {
			st.Inactive++
		}
		st.Mailboxes += row.Mailboxes
		st.Allocated += row.Quota
		st.Used += row.Used
		switch row.Check {
		case "fail":
			st.DNSIssues++
			st.DNSFail++
		case "warn":
			st.DNSIssues++
		case "none":
			st.DNSUnchecked++
		}
	}
	if super {
		if page.Alerts, page.Hostname, err = s.overviewAlerts(); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "overview", page)
}

// humanSize formats a byte count with binary units and a Turkish decimal
// comma: 0 B, 512 KiB, 15 MiB, 1,5 GiB.
func humanSize(b int64) string {
	if b < 1024 {
		return strconv.FormatInt(b, 10) + " B"
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	v := float64(b) / 1024
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	var s string
	if v < 10 && v != float64(int64(v)) {
		s = strconv.FormatFloat(v, 'f', 1, 64)
		s = strings.TrimSuffix(s, ".0")
	} else {
		s = strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strings.Replace(s, ".", ",", 1) + " " + units[i]
}
