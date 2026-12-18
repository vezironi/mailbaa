package web

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"

	"mailbaa/internal/dkim"
	"mailbaa/internal/store"
)

const defaultQuotaBytes = 1 << 30 // used when a domain's default quota is set to 0

type domainRow struct {
	Domain    store.Domain
	Mailboxes int64
	Quota     int64  // sum of mailbox quotas, bytes
	Check     string // worst status of the last DNS check: ok, warn, fail; none
}

type domainsPage struct {
	Domains   []domainRow
	CanCreate bool
	Warn      string
}

// domainFields holds the domain settings form as strings (sizes in MiB) so
// a rejected submission can be shown back unchanged.
type domainFields struct {
	Name            string
	Active          bool
	MaxMailboxes    string
	MaxTotalQuota   string
	MaxMailboxQuota string
	DefaultQuota    string
	SendLimit       string
	SpamAction      string
}

func fieldsFromDomain(d store.Domain) domainFields {
	f := func(n int64) string { return strconv.FormatInt(n, 10) }
	return domainFields{
		Name:            d.DisplayName,
		Active:          d.Active,
		MaxMailboxes:    f(d.MaxMailboxes),
		MaxTotalQuota:   f(mib(d.MaxTotalQuota)),
		MaxMailboxQuota: f(mib(d.MaxMailboxQuota)),
		DefaultQuota:    f(mib(d.DefaultQuota)),
		SendLimit:       strconv.Itoa(d.SendLimitPerHour),
		SpamAction:      d.SpamAction,
	}
}

// overlay replaces fields with the ones present in the posted form.
func (f domainFields) overlay(form url.Values) domainFields {
	set := func(dst *string, key string) {
		if form.Has(key) {
			*dst = form.Get(key)
		}
	}
	set(&f.Name, "name")
	set(&f.MaxMailboxes, "max_mailboxes")
	set(&f.MaxTotalQuota, "max_total_quota")
	set(&f.MaxMailboxQuota, "max_mailbox_quota")
	set(&f.DefaultQuota, "default_quota")
	set(&f.SendLimit, "send_limit_per_hour")
	set(&f.SpamAction, "spam_action")
	if form.Has("active") {
		f.Active = form.Get("active") != "0"
	}
	return f
}

// applyDomainForm copies the fields present in form onto d. Limit fields
// (and active) are applied only when limits is true; for domain admins they
// are ignored even if submitted. The spam action is a per-domain preference
// that domain admins may change too (ruling R32). Sizes are in MiB.
func applyDomainForm(d *store.Domain, form url.Values, limits bool) error {
	setN := func(dst *int64, key string, parse func(string) (int64, error)) error {
		if !form.Has(key) {
			return nil
		}
		n, err := parse(form.Get(key))
		if err != nil {
			return err
		}
		*dst = n
		return nil
	}
	if limits {
		if err := setN(&d.MaxMailboxes, "max_mailboxes", parseCount); err != nil {
			return err
		}
		if err := setN(&d.MaxTotalQuota, "max_total_quota", parseMiB); err != nil {
			return err
		}
		if err := setN(&d.MaxMailboxQuota, "max_mailbox_quota", parseMiB); err != nil {
			return err
		}
		var send int64 = int64(d.SendLimitPerHour)
		if err := setN(&send, "send_limit_per_hour", parseCount); err != nil {
			return err
		}
		if send > 1<<31-1 {
			return errInvalidNumber
		}
		d.SendLimitPerHour = int(send)
		if form.Has("active") {
			d.Active = form.Get("active") != "0"
		}
	}
	if err := setN(&d.DefaultQuota, "default_quota", parseMiB); err != nil {
		return err
	}
	if form.Has("spam_action") {
		switch a := form.Get("spam_action"); a {
		case store.SpamReject, store.SpamJunk:
			d.SpamAction = a
		default:
			return store.ErrInvalidSpamAction
		}
	}
	if d.DefaultQuota == 0 {
		d.DefaultQuota = defaultQuotaBytes
	}
	if d.MaxMailboxQuota > 0 && d.DefaultQuota > d.MaxMailboxQuota {
		return store.ErrLimitExceeded
	}
	return nil
}

// GET / — the domains the principal may manage.
func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	domains, err := s.svcListDomains(p)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stats, err := s.store.MailboxStats()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page := domainsPage{CanCreate: p.CanCreateDomain(), Warn: warnKey(r)}
	for _, d := range domains {
		st := stats[d.ID]
		row := domainRow{Domain: d, Mailboxes: st.Count, Quota: st.Quota, Check: "none"}
		rep, ok, err := s.store.LastDNSCheck(d.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if ok {
			row.Check = string(rep.Worst())
		}
		page.Domains = append(page.Domains, row)
	}
	s.render(w, r, http.StatusOK, "domains", page)
}

type domainNewPage struct {
	Form  domainFields
	Error string
}

// GET /domains/new — super admins only.
func (s *Server) handleDomainNew(w http.ResponseWriter, r *http.Request) {
	if !principal(r).CanCreateDomain() {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	s.render(w, r, http.StatusOK, "domain_new", domainNewPage{Form: fieldsFromDomain(store.Domain{Active: true, DefaultQuota: defaultQuotaBytes})})
}

// POST /domains — super admins only; creates the DKIM key and files.
func (s *Server) handleDomainCreate(w http.ResponseWriter, r *http.Request) {
	if !principal(r).CanCreateDomain() {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	fail := func(err error) {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		form := fieldsFromDomain(store.Domain{Active: true, DefaultQuota: defaultQuotaBytes}).overlay(r.PostForm)
		s.render(w, r, http.StatusUnprocessableEntity, "domain_new", domainNewPage{Form: form, Error: key})
	}
	d := store.Domain{Name: r.PostForm.Get("name"), Active: true}
	if err := applyDomainForm(&d, r.PostForm, true); err != nil {
		fail(err)
		return
	}
	d, err := s.store.CreateDomain(d)
	if err != nil {
		fail(err)
		return
	}
	to := domainURL(d.ID)
	if err := dkim.EnsureForDomain(s.store, s.cfg.DKIMDir, d.ID); err != nil {
		log.Printf("web: dkim for new domain %s: %v", d.Name, err)
		to += "?warn=dkim"
	}
	s.domainsChanged()
	redirect(w, r, to)
}

type dnsRecord struct{ Name, Type, Value string }

type domainPage struct {
	Domain          store.Domain
	Settings        domainFields
	CanEditLimits   bool
	CanDelete       bool
	Mailboxes       []store.Mailbox
	Aliases         []store.Alias
	DomainAliases   []store.DomainAlias
	DNS             []dnsRecord
	HostnameMissing bool
	DKIMMissing     bool
	Check           *checkView // last DNS check, nil when never checked
	DKIMPending     *dkimPendingView
	DKIMRetired     []dkimRetiredView // retired keys whose records may be deleted
	DKIMNoZone      []string          // names the last cleanup found no zone for
	Tokens          []store.CFToken   // the admin's tokens, for the DKIM cleanup
	Error           string            // i18n key
	ErrorArg        string            // argument of Error, if it takes one
	Warn            string            // i18n key
	Usage           map[string]int64  // mailbox address -> bytes used, this domain only
	UsageErr        string            // i18n key when the usage is unavailable
	// Submitted values of the form that failed, to show them back.
	MailboxForm, AliasForm, DomainAliasForm url.Values
}

// renderDomain renders the domain page; d must already be authorized.
func (s *Server) renderDomain(w http.ResponseWriter, r *http.Request, status int, d store.Domain, page domainPage) {
	p := principal(r)
	page.Domain = d
	if page.Settings == (domainFields{}) {
		page.Settings = fieldsFromDomain(d)
	}
	page.CanEditLimits = p.CanEditDomainLimits()
	page.CanDelete = p.IsSuper()
	page.Warn = warnKey(r)
	var err error
	if page.Mailboxes, err = s.store.ListMailboxes(d.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.loadUsage(r, d.Name, &page)
	if page.Aliases, err = s.store.ListAliases(d.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if page.DomainAliases, err = s.store.ListDomainAliases(d.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if page.DNS, page.HostnameMissing, page.DKIMMissing, err = s.dnsRecords(d); err != nil {
		s.serverError(w, r, err)
		return
	}
	if page.Check, err = s.lastCheckView(r, d.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err = s.dkimView(r, d, &page); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, status, "domain", page)
}

// dnsRecords lists the records the domain and its active domain aliases
// need: the DNS wizard's records (domainTarget), so the page and the
// wizard never disagree. Without a hostname no record can be listed.
func (s *Server) dnsRecords(d store.Domain) (recs []dnsRecord, noHost, noDKIM bool, err error) {
	t, errKey, noDKIM, err := s.domainTarget(d)
	if err != nil {
		return nil, false, false, err
	}
	if errKey == "dns.hostname_missing" {
		_, _, err := s.store.ActiveDKIMKey(d.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, true, true, nil
		}
		return nil, true, false, err
	}
	for _, g := range t.Groups {
		for _, w := range g.Wants {
			recs = append(recs, dnsRecord{w.Name, w.Type, wantValue(w)})
		}
	}
	return recs, false, noDKIM, nil
}

// GET /domains/{id}
func (s *Server) handleDomain(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	s.renderDomain(w, r, http.StatusOK, d, domainPage{})
}

// POST /domains/{id} — settings; limit fields only for super admins.
func (s *Server) handleDomainUpdate(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	limits := principal(r).CanEditDomainLimits()
	updated := d
	err := applyDomainForm(&updated, r.PostForm, limits)
	if err == nil {
		err = s.store.UpdateDomain(updated)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		key, ok := userErrorKey(err)
		if !ok {
			s.serverError(w, r, err)
			return
		}
		form := r.PostForm
		if !limits { // never echo limit fields a domain admin may not set
			form = url.Values{"default_quota": r.PostForm["default_quota"], "spam_action": r.PostForm["spam_action"]}
		}
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d,
			domainPage{Settings: fieldsFromDomain(d).overlay(form), Error: key})
		return
	}
	if !d.Active && updated.Active {
		s.domainsChanged()
	}
	redirect(w, r, domainURL(d.ID))
}

// POST /domains/{id}/delete — super admins only (404 outside the scope,
// 403 inside it for non-super).
func (s *Server) handleDomainDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r)
	p := principal(r)
	if !ok || !p.CanManageDomain(id) {
		s.notFound(w, r)
		return
	}
	if !p.IsSuper() {
		s.httpError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	dom, err := s.store.GetDomain(id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	err = s.store.DeleteDomain(id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if errors.Is(err, store.ErrDomainNotEmpty) {
		d, gerr := s.store.GetDomain(id)
		if gerr != nil {
			s.serverError(w, r, gerr)
			return
		}
		s.renderDomain(w, r, http.StatusUnprocessableEntity, d, domainPage{Error: "error.domain_not_empty"})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Best effort: the empty domain directory is moved to the Maildir trash.
	dirFailed := false // no agent configured: an empty directory is harmless
	if a := s.cfg.Agents.Dovecot; a != nil {
		ctx, cancel := agentCtx(r)
		_, aerr := a.DeleteDomainDir(ctx, dom.Name)
		cancel()
		if aerr = ignoreMissing(aerr); aerr != nil {
			agentErrKey("domain dir delete", aerr)
			dirFailed = true
		}
	}
	if dirFailed {
		if err := dkim.WriteFiles(s.cfg.DKIMDir, s.store); err != nil {
			log.Printf("web: dkim files: %v", err)
		}
		redirect(w, r, "/?warn=domaindir")
		return
	}
	s.redirectAfterDKIM(w, r, "/")
}
