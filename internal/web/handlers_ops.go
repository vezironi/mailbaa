package web

import (
	"context"
	"errors"
	"log"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"mailbaa/internal/agent"
)

// AgentAPI is the part of a mailbaa-agent client the panel uses. The
// Postfix agent answers the queue methods, the Dovecot agent the quota and
// Maildir ones; both answer Logs. *agent.Client satisfies it.
type AgentAPI interface {
	Queue(ctx context.Context) ([]agent.QueueEntry, error)
	FlushQueue(ctx context.Context) error
	DeleteQueued(ctx context.Context, id string) error
	Requeue(ctx context.Context, id string) error
	Logs(ctx context.Context, lines int, grep string) ([]string, error)
	Quota(ctx context.Context) ([]agent.Quota, error)
	DeleteMaildir(ctx context.Context, domain, local string) (string, error)
	DeleteDomainDir(ctx context.Context, domain string) (string, error)
	ApplyRelay(ctx context.Context) error
}

// Agents are the two agents; a nil one means "not available".
type Agents struct{ Postfix, Dovecot AgentAPI }

const (
	agentTimeout   = 10 * time.Second
	maxGrepLen     = 200
	defaultLogRows = 200
	maxLogRows     = 2000
)

// errNoAgent is returned when an agent is not configured.
var errNoAgent = errors.New("agent not configured")

// agentCtx returns the 10 second context of one agent call.
func agentCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), agentTimeout)
}

// agentErrKey logs err (it can name internal URLs, never shown) and maps it
// to the i18n key of the banner.
func agentErrKey(what string, err error) string {
	if errors.Is(err, errNoAgent) {
		return "ops.unavailable"
	}
	log.Printf("web: agent %s: %v", what, err)
	return "ops.agent_error"
}

// ignoreMissing treats an agent 404 (nothing on disk to remove) as success.
func ignoreMissing(err error) error {
	var se *agent.StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return nil
	}
	return err
}

// quotaByAddress fetches the Dovecot quota and indexes it by address.
func (s *Server) quotaByAddress(r *http.Request) (map[string]int64, error) {
	if s.cfg.Agents.Dovecot == nil {
		return nil, errNoAgent
	}
	ctx, cancel := agentCtx(r)
	defer cancel()
	rows, err := s.cfg.Agents.Dovecot.Quota(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int64, len(rows))
	for _, q := range rows {
		out[strings.ToLower(q.Address)] = q.Bytes
	}
	return out, nil
}

// ---- queue ----

type queueRow struct {
	ID, Sender, Recipients, Reason string
	Size                           int64
	Arrival                        time.Time
}

type queuePage struct {
	Rows  []queueRow
	Error string // i18n key
	Warn  string // i18n key
}

// GET /queue
func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	page := queuePage{Warn: warnKey(r)}
	if a := s.cfg.Agents.Postfix; a == nil {
		page.Error = "ops.unavailable"
	} else {
		ctx, cancel := agentCtx(r)
		entries, err := a.Queue(ctx)
		cancel()
		if err != nil {
			page.Error = agentErrKey("queue", err)
		}
		for _, q := range entries {
			page.Rows = append(page.Rows, queueRow{ID: q.ID, Sender: q.Sender, Recipients: strings.Join(q.Recipients, ", "),
				Reason: q.Reason, Size: q.Size, Arrival: time.Unix(q.Arrival, 0).UTC()})
		}
	}
	s.render(w, r, http.StatusOK, "queue", page)
}

// queueAction runs one super-only queue POST and redirects back.
func (s *Server) queueAction(w http.ResponseWriter, r *http.Request, validateID bool, do func(ctx context.Context, a AgentAPI, id string) error) {
	if !s.requireSuper(w, r) {
		return
	}
	id := r.PathValue("id")
	if validateID && !agent.QueueIDRe.MatchString(id) {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	to := "/queue"
	if a := s.cfg.Agents.Postfix; a == nil {
		to += "?warn=agent_unavailable"
	} else {
		ctx, cancel := agentCtx(r)
		err := do(ctx, a, id)
		cancel()
		if err != nil {
			agentErrKey("queue action", err)
			to += "?warn=agent_error"
		}
	}
	redirect(w, r, to)
}

// POST /queue/flush
func (s *Server) handleQueueFlush(w http.ResponseWriter, r *http.Request) {
	s.queueAction(w, r, false, func(ctx context.Context, a AgentAPI, _ string) error { return a.FlushQueue(ctx) })
}

// POST /queue/{id}/delete
func (s *Server) handleQueueDelete(w http.ResponseWriter, r *http.Request) {
	s.queueAction(w, r, true, func(ctx context.Context, a AgentAPI, id string) error { return a.DeleteQueued(ctx, id) })
}

// POST /queue/{id}/requeue
func (s *Server) handleQueueRequeue(w http.ResponseWriter, r *http.Request) {
	s.queueAction(w, r, true, func(ctx context.Context, a AgentAPI, id string) error { return a.Requeue(ctx, id) })
}

// ---- logs ----

type logsPage struct {
	Svc   string
	Grep  string
	Lines int
	Out   string
	Error string // i18n key
}

// GET /logs?svc=postfix|dovecot&grep=&lines=
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	q := r.URL.Query()
	svc := q.Get("svc")
	if svc == "" {
		svc = "postfix"
	}
	grep := q.Get("grep")
	lines := defaultLogRows
	if v := q.Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLogRows {
			s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
			return
		}
		lines = n
	}
	var a AgentAPI
	switch svc {
	case "postfix":
		a = s.cfg.Agents.Postfix
	case "dovecot":
		a = s.cfg.Agents.Dovecot
	default:
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	if len(grep) > maxGrepLen {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	page := logsPage{Svc: svc, Grep: grep, Lines: lines}
	if a == nil {
		page.Error = "ops.unavailable"
	} else {
		ctx, cancel := agentCtx(r)
		out, err := a.Logs(ctx, lines, grep)
		cancel()
		if err != nil {
			page.Error = agentErrKey("logs", err)
		}
		page.Out = strings.Join(out, "\n")
	}
	s.render(w, r, http.StatusOK, "logs", page)
}

// ---- resources ----

type resourceRow struct {
	Domain    string
	Mailboxes int64
	Allocated int64 // sum of mailbox quotas, bytes
	Used      int64
}

type resourcesPage struct {
	Rows      []resourceRow
	Error     string // i18n key, quota unavailable
	PanelMem  int64  // bytes obtained from the OS by the panel process
	GoVersion string
}

// GET /resources
func (s *Server) handleResources(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	domains, err := s.store.ListDomains(principal(r).DomainScope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stats, err := s.store.MailboxStats()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page := resourcesPage{GoVersion: runtime.Version()}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	page.PanelMem = int64(ms.Sys)
	usage, qerr := s.quotaByAddress(r)
	if qerr != nil {
		page.Error = agentErrKey("quota", qerr)
	}
	for _, d := range domains {
		row := resourceRow{Domain: d.DisplayName, Mailboxes: stats[d.ID].Count, Allocated: stats[d.ID].Quota}
		suffix := "@" + d.Name
		for addr, b := range usage {
			if strings.HasSuffix(addr, suffix) {
				row.Used += b
			}
		}
		page.Rows = append(page.Rows, row)
	}
	sort.Slice(page.Rows, func(i, j int) bool { return page.Rows[i].Domain < page.Rows[j].Domain })
	s.render(w, r, http.StatusOK, "resources", page)
}

// loadUsage fills page.Usage with the quota usage of the mailboxes of the
// domain named dom, and nothing of any other domain.
func (s *Server) loadUsage(r *http.Request, dom string, page *domainPage) {
	all, err := s.quotaByAddress(r)
	if err != nil {
		page.UsageErr = agentErrKey("quota", err)
		return
	}
	page.Usage = map[string]int64{}
	for addr, b := range all {
		if strings.HasSuffix(addr, "@"+dom) {
			page.Usage[addr] = b
		}
	}
}

// Used shows the usage of one mailbox in MiB, or a dash when unknown.
func (p domainPage) Used(addr string) string {
	b, ok := p.Usage[addr]
	if !ok {
		return "—"
	}
	return strconv.FormatInt(b>>20, 10) + " MiB"
}
