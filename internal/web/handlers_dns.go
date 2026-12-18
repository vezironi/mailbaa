package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/dnsplan"
	"mailbaa/internal/store"
)

// dnsProvider is the slice of the Cloudflare client the DNS wizard uses.
type dnsProvider interface {
	VerifyToken(ctx context.Context) error
	FindZone(ctx context.Context, domain string) (cloudflare.Zone, error)
	ListRecords(ctx context.Context, zoneID, name string) ([]cloudflare.Record, error)
	CreateRecord(ctx context.Context, zoneID string, r cloudflare.Record) (cloudflare.Record, error)
	UpdateRecord(ctx context.Context, zoneID, recordID string, r cloudflare.Record) error
}

// dnsTimeout bounds one preview or apply (the HTTP server's write timeout
// is 60 s; every single Cloudflare call is bounded to 15 s by the client).
const dnsTimeout = 55 * time.Second

// Conflict choices. skip is always the default; an unknown or not offered
// value is treated as skip.
const (
	choiceSkip      = "skip"
	choiceOverwrite = "overwrite" // update Action.Existing in place with our record
	choiceMerge     = "merge"     // SPF only: update Existing with Action.Suggested
	choiceAdd       = "add"       // MX only: create ours next to the foreign MX
)

// wantGroup is a set of records living in the zone that contains Name.
type wantGroup struct {
	Name    string // domain, domain alias or server hostname
	Primary bool   // a zone failure here fails the whole preview
	Wants   []dnsplan.Want
}

// dnsTarget is what a wizard run manages: one domain with its aliases, or
// the server hostname.
type dnsTarget struct {
	DomainID int64  // domain wizard: the domain checked after apply
	Key      string // apply lock key
	Label    string // for logs: domain or hostname
	Title    string // for display
	Groups   []wantGroup
	// URLs of the flow.
	BackURL, PreviewURL, ApplyURL string
}

type planRow struct {
	Group  string
	ZoneID string
	Action dnsplan.Action
}

// planWarning is a domain alias whose zone could not be used; its records
// are left out of the plan.
type planWarning struct{ Key, Name string }

type computedPlan struct {
	Rows     []planRow
	Warnings []planWarning
	Hash     string
}

// groupWarning maps a zone error of a non-primary group to a warning key,
// or "" when the error must fail the whole preview.
func groupWarning(err error) string {
	var ae *cloudflare.APIError
	switch {
	case errors.Is(err, cloudflare.ErrZoneNotFound), errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return "dns.warn.zone_not_found"
	case errors.Is(err, cloudflare.ErrUnauthorized):
		return "dns.warn.zone_forbidden"
	}
	return ""
}

// planError is a preview failure shown to the user.
type planError struct {
	Status int
	Key    string
	Arg    string
}

func cfErrorKey(err error) string {
	var ae *cloudflare.APIError
	switch {
	case errors.Is(err, cloudflare.ErrUnauthorized):
		return "dns.error.cf_forbidden"
	case errors.Is(err, cloudflare.ErrZoneNotFound):
		return "dns.error.zone_not_found"
	case errors.As(err, &ae):
		return "dns.error.cf_api"
	}
	return "dns.error.cf_failed"
}

// computePlan reads the zones and plans every group. Only reads happen here.
func (s *Server) computePlan(ctx context.Context, prov dnsProvider, t dnsTarget) (computedPlan, *planError) {
	var cp computedPlan
	h := sha256.New()
	warn := func(g wantGroup, err error) bool {
		if g.Primary {
			return false
		}
		key := groupWarning(err)
		if key == "" {
			return false
		}
		cp.Warnings = append(cp.Warnings, planWarning{Key: key, Name: g.Name})
		fmt.Fprintf(h, "warn %q %q\n", key, g.Name)
		return true
	}
groups:
	for _, g := range t.Groups {
		zone, err := prov.FindZone(ctx, g.Name)
		if err != nil {
			if warn(g, err) {
				continue
			}
			key := cfErrorKey(err)
			if key == "dns.error.cf_failed" || key == "dns.error.cf_api" {
				log.Printf("web: dns preview %s: find zone %s: %v", t.Label, g.Name, err)
				return cp, &planError{Status: http.StatusBadGateway, Key: "dns.error.cf_failed"}
			}
			return cp, &planError{Status: http.StatusUnprocessableEntity, Key: key, Arg: g.Name}
		}
		var existing []cloudflare.Record
		seen := map[string]bool{}
		for _, w := range g.Wants {
			if seen[w.Name] {
				continue
			}
			seen[w.Name] = true
			recs, err := prov.ListRecords(ctx, zone.ID, w.Name)
			if err != nil {
				if warn(g, err) {
					continue groups
				}
				key := cfErrorKey(err)
				if key != "dns.error.cf_forbidden" {
					log.Printf("web: dns preview %s: list %s: %v", t.Label, w.Name, err)
					return cp, &planError{Status: http.StatusBadGateway, Key: "dns.error.cf_failed"}
				}
				return cp, &planError{Status: http.StatusUnprocessableEntity, Key: key}
			}
			existing = append(existing, recs...)
		}
		actions := dnsplan.Plan(g.Wants, existing)
		for _, a := range actions {
			cp.Rows = append(cp.Rows, planRow{Group: g.Name, ZoneID: zone.ID, Action: a})
		}
		fmt.Fprintf(h, "group %q zone %q plan %s\n", g.Name, zone.ID, dnsplan.PlanHash(actions))
	}
	cp.Hash = hex.EncodeToString(h.Sum(nil))
	return cp, nil
}

// conflictChoices returns the choices offered for a Conflict, skip first.
// Anything that would leave an invalid state (a second SPF, a stale second
// DKIM/DMARC, a CNAME next to other records) or would need a delete is
// never offered; Others are never touched.
func conflictChoices(a dnsplan.Action) []string {
	out := []string{choiceSkip}
	if a.Kind != dnsplan.Conflict || a.Existing == nil || a.Existing.ID == "" {
		return out
	}
	sameType := strings.EqualFold(a.Existing.Type, a.Want.Type)
	switch a.Reason {
	case "dns.reason.spf_merge":
		if len(a.Others) == 0 && sameType {
			if a.Suggested != "" {
				out = append(out, choiceMerge)
			}
			out = append(out, choiceOverwrite)
		}
	case "dns.reason.dmarc_differs", "dns.reason.other_cname", "dns.reason.other_address", "dns.reason.other_srv":
		if len(a.Others) == 0 && sameType {
			out = append(out, choiceOverwrite)
		}
	case "dns.reason.other_mx":
		if !mxOursPresent(a) {
			out = append(out, choiceAdd)
		}
	}
	return out
}

// mxOursPresent reports whether an other_mx conflict already has our MX.
func mxOursPresent(a dnsplan.Action) bool {
	recs := a.Others
	if a.Existing != nil {
		recs = append([]cloudflare.Record{*a.Existing}, recs...)
	}
	for _, r := range recs {
		if strings.EqualFold(strings.TrimSuffix(r.Content, "."), a.Want.Content) {
			return true
		}
	}
	return false
}

// updateOf builds the PUT for an existing record: our record, but with the
// existing TTL and comment kept (tags are not carried over).
func updateOf(a dnsplan.Action, content string) *writeOp {
	rec := a.Want.Record()
	if content != "" {
		rec.Content = content
	}
	if a.Existing.TTL > 0 {
		rec.TTL = a.Existing.TTL
	}
	rec.Comment = a.Existing.Comment
	return &writeOp{RecordID: a.Existing.ID, Record: rec}
}

// writeOp is one Cloudflare write.
type writeOp struct {
	Create   bool // else update RecordID
	RecordID string
	Record   cloudflare.Record
}

// decide maps an action and the user's choices to a write, or nil. Records
// are built with Want.Record (proxied false; TTL auto for creates, the
// existing TTL for updates). An Update row runs only when its checkbox
// (update_<i>) was sent; a Conflict only with a choice that was offered.
func decide(a dnsplan.Action, choice string, updateChecked bool) *writeOp {
	switch a.Kind {
	case dnsplan.Create:
		return &writeOp{Create: true, Record: a.Want.Record()}
	case dnsplan.Update:
		if !updateChecked || a.Existing == nil || a.Existing.ID == "" {
			return nil
		}
		return updateOf(a, "")
	case dnsplan.Conflict:
		offered := false
		for _, c := range conflictChoices(a) {
			offered = offered || c == choice
		}
		if !offered {
			return nil
		}
		switch choice {
		case choiceOverwrite:
			return updateOf(a, "")
		case choiceMerge:
			return updateOf(a, a.Suggested)
		case choiceAdd:
			return &writeOp{Create: true, Record: a.Want.Record()}
		}
	}
	return nil
}

// --- view models ---

type planRowView struct {
	Index     int
	Group     string
	Purpose   string
	Type      string
	Name      string
	Value     string
	Kind      string // i18n key dns.kind.*
	RawKind   string // create, update, keep, conflict
	Reason    string
	ReasonArg any    // optional argument of Reason
	Old       string // Update rows: the existing record being changed
	Existing  []string
	Suggested string
	Choices   []string
}

type dnsPreviewPage struct {
	Target     dnsTarget
	TokenID    int64
	Hash       string
	Rows       []planRowView
	Warnings   []planWarning
	HasChanges bool
	ManualOnly bool // no change to apply, but conflicts to fix by hand
	Error      string
	ErrorArg   string
}

func wantValue(w dnsplan.Want) string {
	switch w.Type {
	case "MX":
		return fmt.Sprintf("%d %s", w.Priority, w.Content)
	case "SRV":
		if w.SRV != nil {
			return fmt.Sprintf("%d %d %d %s", w.SRV.Priority, w.SRV.Weight, w.SRV.Port, w.SRV.Target)
		}
	}
	return w.Content
}

func recordValue(r cloudflare.Record) string {
	v := r.Content
	switch {
	case r.Data != nil:
		v = fmt.Sprintf("%d %d %d %s", r.Data.Priority, r.Data.Weight, r.Data.Port, r.Data.Target)
	case r.Priority != nil:
		v = fmt.Sprintf("%d %s", *r.Priority, r.Content)
	}
	v = r.Type + " " + v
	if r.Proxied != nil && *r.Proxied {
		v += " (proxy)"
	}
	return v
}

// previewRows builds the rows; changes is whether anything can be applied,
// manual whether a conflict is left that only the user can fix.
func previewRows(cp computedPlan) (rows []planRowView, changes, manual bool) {
	for i, pr := range cp.Rows {
		a := pr.Action
		v := planRowView{
			Index: i, Group: pr.Group, Purpose: a.Want.Purpose, Type: a.Want.Type, Name: a.Want.Name,
			Value: wantValue(a.Want), Kind: "dns.kind." + a.Kind.String(), RawKind: a.Kind.String(),
			Reason: a.Reason, Suggested: a.Suggested,
		}
		switch a.Reason {
		case "dns.reason.mx_priority":
			v.ReasonArg = int(a.Want.Priority)
		case "dns.reason.other_mx":
			v.Reason = "dns.reason.other_mx_add"
			if mxOursPresent(a) {
				v.Reason = "dns.reason.other_mx_ours"
			}
		}
		if a.Kind == dnsplan.Update && a.Existing != nil {
			v.Old = recordValue(*a.Existing)
		}
		if a.Existing != nil {
			v.Existing = append(v.Existing, recordValue(*a.Existing))
		}
		for _, o := range a.Others {
			v.Existing = append(v.Existing, recordValue(o))
		}
		if a.Kind == dnsplan.Conflict {
			// A conflict with nothing to choose is informational only.
			if c := conflictChoices(a); len(c) > 1 {
				v.Choices = c
				changes = true
			} else if !(a.Reason == "dns.reason.other_mx" && mxOursPresent(a)) {
				manual = true
			}
		} else if a.Kind != dnsplan.Keep {
			changes = true
		}
		rows = append(rows, v)
	}
	return rows, changes, manual
}

func (s *Server) renderPreview(w http.ResponseWriter, r *http.Request, status int, t dnsTarget, tokenID int64, cp computedPlan, perr *planError, errKey string) {
	page := dnsPreviewPage{Target: t, TokenID: tokenID}
	if perr != nil {
		page.Error, page.ErrorArg = perr.Key, perr.Arg
		s.render(w, r, perr.Status, "dns_preview", page)
		return
	}
	page.Hash, page.Warnings = cp.Hash, cp.Warnings
	var manual bool
	page.Rows, page.HasChanges, manual = previewRows(cp)
	page.ManualOnly = manual && !page.HasChanges
	page.Error = errKey
	s.render(w, r, status, "dns_preview", page)
}

// dnsPreview runs the shared preview step for t.
func (s *Server) dnsPreview(w http.ResponseWriter, r *http.Request, t dnsTarget) {
	prov, tokenID, ok := s.providerFor(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dnsTimeout)
	defer cancel()
	cp, perr := s.computePlan(ctx, prov, t)
	s.renderPreview(w, r, http.StatusOK, t, tokenID, cp, perr, "")
}

// lockApply marks key as being applied; ok is false when it already is.
func (s *Server) lockApply(key string) (unlock func(), ok bool) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.applying[key] {
		return nil, false
	}
	s.applying[key] = true
	return func() {
		s.applyMu.Lock()
		delete(s.applying, key)
		s.applyMu.Unlock()
	}, true
}

type resultRow struct {
	Group, Purpose, Type, Name string
	Outcome                    string // i18n key dns.result.*
	ErrKey                     string // i18n key when failed
	ErrCode                    int    // Cloudflare error code for dns.error.cf_api
}

type dnsResultPage struct {
	Target                  dnsTarget
	Rows                    []resultRow
	Done, Failed, Untouched int
	Check                   *checkView // domain wizard: health check run after the writes
	CheckSkipped            bool       // too little time left to run it
}

// dnsApply runs the shared apply step for t: re-plan, compare the hash,
// write the planned and chosen changes, report every row.
func (s *Server) dnsApply(w http.ResponseWriter, r *http.Request, t dnsTarget) {
	prov, tokenID, ok := s.providerFor(w, r)
	if !ok {
		return
	}
	unlock, ok := s.lockApply(t.Key)
	if !ok {
		s.renderPreview(w, r, http.StatusConflict, t, tokenID, computedPlan{}, &planError{Status: http.StatusConflict, Key: "dns.error.busy"}, "")
		return
	}
	defer unlock()
	// A client disconnect must not cut a batch of writes in half.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), dnsTimeout)
	defer cancel()
	cp, perr := s.computePlan(ctx, prov, t)
	if perr != nil {
		s.renderPreview(w, r, perr.Status, t, tokenID, cp, perr, "")
		return
	}
	if cp.Hash != r.PostForm.Get("plan_hash") {
		s.renderPreview(w, r, http.StatusConflict, t, tokenID, cp, nil, "dns.error.changed")
		return
	}
	a, _ := adminFrom(r)
	page := dnsResultPage{Target: t}
	for i, pr := range cp.Rows {
		act := pr.Action
		row := resultRow{Group: pr.Group, Purpose: act.Want.Purpose, Type: act.Want.Type, Name: act.Want.Name}
		op := decide(act, r.PostForm.Get(fmt.Sprintf("choice_%d", i)), r.PostForm.Get(fmt.Sprintf("update_%d", i)) == "1")
		switch {
		case op == nil && act.Kind == dnsplan.Keep:
			row.Outcome = "dns.result.unchanged"
			page.Untouched++
		case op == nil:
			row.Outcome = "dns.result.skipped"
			page.Untouched++
		default:
			var err error
			action := "update"
			if op.Create {
				action = "create"
				_, err = prov.CreateRecord(ctx, pr.ZoneID, op.Record)
			} else {
				err = prov.UpdateRecord(ctx, pr.ZoneID, op.RecordID, op.Record)
			}
			result := "ok"
			if err != nil {
				row.Outcome = "dns.result.failed"
				row.ErrKey = cfErrorKey(err)
				var ae *cloudflare.APIError
				switch {
				case row.ErrKey == "dns.error.cf_forbidden":
					result = "err forbidden"
				case errors.As(err, &ae):
					row.ErrCode = ae.Code
					result = fmt.Sprintf("err %d", ae.Code)
					if ae.Code == 0 {
						row.ErrKey = "dns.error.cf_failed"
						result = fmt.Sprintf("err http%d", ae.Status)
					}
				default:
					row.ErrKey = "dns.error.cf_failed"
					result = "err network"
				}
				page.Failed++
			} else if op.Create {
				row.Outcome = "dns.result.created"
				page.Done++
			} else {
				row.Outcome = "dns.result.updated"
				page.Done++
			}
			s.logApply(a.Username, t.Label, op.Record.Type, op.Record.Name, action, result)
		}
		page.Rows = append(page.Rows, row)
	}
	if page.Done > 0 {
		s.domainsChanged()
	}
	if t.DomainID != 0 {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < s.checkMinBudget {
			page.CheckSkipped = true
		} else {
			page.Check = s.checkAfterApply(ctx, r, t.DomainID)
		}
	}
	s.render(w, r, http.StatusOK, "dns_result", page)
}

// logApply writes one line per applied change; never the token.
func (s *Server) logApply(admin, target, typ, name, action, result string) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Fprintf(s.cfg.Log, "dns apply admin=%s domain=%s type=%s name=%s action=%s result=%s\n",
		admin, target, typ, name, action, result)
}

// --- domain wizard ---

// domainTarget builds the wizard target for d (already authorized) and its
// active domain aliases. errKey is set when no plan is possible.
func (s *Server) domainTarget(d store.Domain) (t dnsTarget, errKey string, noDKIM bool, err error) {
	t = dnsTarget{
		DomainID: d.ID, Key: fmt.Sprintf("domain:%d", d.ID), Label: d.Name, Title: d.DisplayName,
		BackURL:    fmt.Sprintf("/domains/%d/dns", d.ID),
		PreviewURL: fmt.Sprintf("/domains/%d/dns/preview", d.ID),
		ApplyURL:   fmt.Sprintf("/domains/%d/dns/apply", d.ID),
	}
	host, err := s.store.GetSetting("hostname")
	if errors.Is(err, store.ErrNotFound) || (err == nil && strings.TrimSpace(host) == "") {
		return t, "dns.hostname_missing", false, nil
	}
	if err != nil {
		return t, "", false, err
	}
	sel, pub, err := s.store.ActiveDKIMKey(d.ID)
	if errors.Is(err, store.ErrNotFound) {
		noDKIM, err = true, nil
	}
	if err != nil {
		return t, "", false, err
	}
	pendSel, pendPub, pending, err := s.store.PendingDKIMKey(d.ID)
	if err != nil {
		return t, "", false, err
	}
	// While the smarthost relay is on, SPF also names the relay's include.
	inc, err := s.relaySPFInclude()
	if err != nil {
		return t, "", false, err
	}
	wants := func(name string) []dnsplan.Want {
		all := dnsplan.DomainRecords(dnsplan.DomainParams{Domain: name, Hostname: host, DKIMSelector: sel, DKIMPublicB64: pub, SPFInclude: inc})
		var out []dnsplan.Want
		for _, w := range all {
			if w.Purpose != "dns.purpose.dkim" || !noDKIM {
				out = append(out, w)
			}
			// A pending key's record goes next to the active one (which
			// stays: it signs until the pending key is activated).
			if w.Purpose == "dns.purpose.dkim" && pending {
				pw := dnsplan.DomainRecords(dnsplan.DomainParams{Domain: name, Hostname: host, DKIMSelector: pendSel, DKIMPublicB64: pendPub, SPFInclude: inc})
				for _, p := range pw {
					if p.Purpose == "dns.purpose.dkim" {
						p.Purpose = "dns.purpose.dkim_pending"
						out = append(out, p)
					}
				}
			}
		}
		return out
	}
	t.Groups = append(t.Groups, wantGroup{Name: d.Name, Primary: true, Wants: wants(d.Name)})
	das, err := s.store.ListDomainAliases(d.ID)
	if err != nil {
		return t, "", false, err
	}
	for _, da := range das {
		if da.Active {
			t.Groups = append(t.Groups, wantGroup{Name: da.Name, Wants: wants(da.Name)})
		}
	}
	return t, "", noDKIM, nil
}

type dnsPage struct {
	Domain store.Domain
	Tokens []store.CFToken
	Manual []string
	Error  string
	NoDKIM bool
}

// GET /domains/{id}/dns — choose Cloudflare (a token) or manual records.
func (s *Server) handleDomainDNS(w http.ResponseWriter, r *http.Request) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return
	}
	t, errKey, noDKIM, err := s.domainTarget(d)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	a, _ := adminFrom(r)
	toks, err := s.store.ListCFTokens(a.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page := dnsPage{Domain: d, Tokens: toks, Error: errKey, NoDKIM: noDKIM}
	for _, g := range t.Groups {
		page.Manual = append(page.Manual, dnsplan.ManualLines(g.Wants)...)
	}
	s.render(w, r, http.StatusOK, "dns", page)
}

// domainFlow resolves the domain and its target for preview/apply.
func (s *Server) domainFlow(w http.ResponseWriter, r *http.Request) (dnsTarget, bool) {
	d, ok := s.scopedDomain(w, r)
	if !ok {
		return dnsTarget{}, false
	}
	if err := r.ParseForm(); err != nil {
		s.httpError(w, r, http.StatusBadRequest, "error.bad_request")
		return dnsTarget{}, false
	}
	t, errKey, _, err := s.domainTarget(d)
	if err != nil {
		s.serverError(w, r, err)
		return dnsTarget{}, false
	}
	if errKey != "" {
		s.render(w, r, http.StatusUnprocessableEntity, "dns_preview", dnsPreviewPage{Target: t, Error: errKey})
		return dnsTarget{}, false
	}
	return t, true
}

// POST /domains/{id}/dns/preview
func (s *Server) handleDomainDNSPreview(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.domainFlow(w, r); ok {
		s.dnsPreview(w, r, t)
	}
}

// POST /domains/{id}/dns/apply
func (s *Server) handleDomainDNSApply(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.domainFlow(w, r); ok {
		s.dnsApply(w, r, t)
	}
}
