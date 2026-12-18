package web

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"mailbaa/internal/dnscheck"
	"mailbaa/internal/store"
)

// checkTimeout bounds one DNS health check run (its lookups run in
// parallel, each bounded to dnscheck.LookupTimeout).
const checkTimeout = 20 * time.Second

// checkView is a stored report as the templates show it.
type checkView struct {
	Lang      string
	Worst     string // ok, warn, fail
	CheckedAt string
	Items     []dnscheck.Item
}

func newCheckView(r *http.Request, rep dnscheck.Report) *checkView {
	return &checkView{
		Lang:      langFrom(r),
		Worst:     string(rep.Worst()),
		CheckedAt: rep.CheckedAt.UTC().Format("2006-01-02 15:04 UTC"),
		Items:     rep.Items,
	}
}

// lastCheckView loads the domain's last check, nil when there is none.
func (s *Server) lastCheckView(r *http.Request, domainID int64) (*checkView, error) {
	rep, ok, err := s.store.LastDNSCheck(domainID)
	if err != nil || !ok {
		return nil, err
	}
	return newCheckView(r, rep), nil
}

// hostname returns the trimmed hostname setting, "" when unset.
func (s *Server) hostname() (string, error) {
	host, err := s.store.GetSetting("hostname")
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return strings.TrimSpace(host), err
}

// publicIPList returns the server's public addresses as a list.
func (s *Server) publicIPList() ([]string, error) {
	v4, v6, err := s.publicIPs()
	var ips []string
	for _, ip := range []string{v4, v6} {
		if ip != "" {
			ips = append(ips, ip)
		}
	}
	return ips, err
}

// runDomainCheck checks d (already authorized) and stores the report.
// errKey is set when no check is possible.
func (s *Server) runDomainCheck(ctx context.Context, d store.Domain) (rep dnscheck.Report, errKey string, err error) {
	host, err := s.hostname()
	if err != nil {
		return rep, "", err
	}
	if host == "" {
		return rep, "dns.hostname_missing", nil
	}
	p := dnscheck.Params{Domain: d.Name, Hostname: host}
	p.DKIMSelector, p.DKIMPublicB64, err = s.store.ActiveDKIMKey(d.ID)
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	if err != nil {
		return rep, "", err
	}
	if p.PublicIPs, err = s.publicIPList(); err != nil {
		return rep, "", err
	}
	if p.SPFInclude, err = s.relaySPFInclude(); err != nil {
		return rep, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	rep = dnscheck.CheckDomain(ctx, s.cfg.Resolver, p)
	rep.CheckedAt = s.now().UTC()
	return rep, "", s.store.SaveDNSCheck(d.ID, rep)
}

// checkAfterApply runs the domain check at the end of a wizard apply; a
// failure is logged and leaves the result page without a check.
func (s *Server) checkAfterApply(ctx context.Context, r *http.Request, domainID int64) *checkView {
	d, err := s.store.GetDomain(domainID)
	if err != nil {
		log.Printf("web: dns check after apply (domain %d): %v", domainID, err)
		return nil
	}
	rep, errKey, err := s.runDomainCheck(ctx, d)
	if err != nil || errKey != "" {
		if err != nil {
			log.Printf("web: dns check after apply %s: %v", d.Name, err)
		}
		return nil
	}
	return newCheckView(r, rep)
}

// POST /domains/{id}/dns/check — run, store, show on the domain page.
func (s *Server) handleDomainDNSCheck(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	to := domainURL(d.ID) + "#dns-check"
	unlock, ok := s.lockApply(fmt.Sprintf("check:%d", d.ID))
	if !ok { // a check of this domain is already running
		redirect(w, r, domainURL(d.ID)+"?warn=check_running#dns-check")
		return
	}
	defer unlock()
	// A client disconnect must not store a report of cancelled lookups.
	_, errKey, err := s.runDomainCheck(context.WithoutCancel(r.Context()), d)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if errKey != "" {
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: errKey})
		return
	}
	redirect(w, r, to)
}

// POST /settings/dns/check — super admins only.
func (s *Server) handleServerDNSCheck(w http.ResponseWriter, r *http.Request) {
	if !s.requireSuper(w, r) {
		return
	}
	host, err := s.hostname()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if host == "" {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsPage{Error: "dns.hostname_missing"}, false)
		return
	}
	ips, err := s.publicIPList()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	unlock, ok := s.lockApply("check:server")
	if !ok {
		redirect(w, r, "/settings?warn=check_running#dns-check")
		return
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), checkTimeout)
	defer cancel()
	rep := dnscheck.CheckServer(ctx, s.cfg.Resolver, s.cfg.Dialer, host, ips)
	rep.CheckedAt = s.now().UTC()
	if err := s.store.SaveServerDNSCheck(rep); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/settings#dns-check")
}
