// Package dnsplan decides, without touching the network, which DNS records a
// domain needs and what to do about each given the records that already exist
// in the zone. It never plans a delete, never overwrites a record that is not
// ours without an explicit Conflict, and never plans a second SPF record.
package dnsplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"mailbaa/internal/cloudflare"
)

// Want is a record mailbaa needs. Names and hostnames are lowercase without a
// trailing dot. For MX, Content is the target; for SRV, Content is empty and
// SRV holds the data.
type Want struct {
	Type, Name, Content string
	Priority            uint16
	SRV                 *cloudflare.SRVData
	Purpose             string // i18n key, e.g. dns.purpose.mx
}

// Record converts w to a Cloudflare record (TTL auto, proxied false).
func (w Want) Record() cloudflare.Record {
	r := cloudflare.NewRecord(w.Type, w.Name, w.Content)
	switch w.Type {
	case "MX":
		p := w.Priority
		r.Priority = &p
	case "SRV":
		if w.SRV != nil {
			d := *w.SRV
			r.Data = &d
		}
	}
	return r
}

// DomainParams describes a hosted domain. SPFInclude is empty when no relay
// is configured.
type DomainParams struct{ Domain, Hostname, DKIMSelector, DKIMPublicB64, SPFInclude string }

type ActionKind int

const (
	Create ActionKind = iota
	Update
	Keep
	Conflict
)

func (k ActionKind) String() string {
	switch k {
	case Create:
		return "create"
	case Update:
		return "update"
	case Keep:
		return "keep"
	case Conflict:
		return "conflict"
	}
	return "unknown"
}

// Action is the planned step for one Want. Existing is the matching or
// conflicting record; when several conflict, Others holds the rest.
// Suggested is a merged SPF value the user may choose to apply.
type Action struct {
	Kind      ActionKind
	Want      Want
	Existing  *cloudflare.Record
	Others    []cloudflare.Record
	Suggested string
	Reason    string // i18n key
}

const (
	reasonMissing       = "dns.reason.missing"
	reasonOK            = "dns.reason.ok"
	reasonUnproxy       = "dns.reason.unproxy"
	reasonDKIMChanged   = "dns.reason.dkim_changed"
	reasonMXPriority    = "dns.reason.mx_priority"
	reasonOtherMX       = "dns.reason.other_mx"
	reasonSPFOK         = "dns.reason.spf_ok"
	reasonSPFMerge      = "dns.reason.spf_merge"
	reasonMultipleSPF   = "dns.reason.multiple_spf"
	reasonMultipleTXT   = "dns.reason.multiple_txt"
	reasonMultipleDKIM  = "dns.reason.multiple_dkim"
	reasonForeignTXT    = "dns.reason.foreign_txt"
	reasonDMARCDiffers  = "dns.reason.dmarc_differs"
	reasonMultipleDMARC = "dns.reason.multiple_dmarc"
	reasonCNAMEConflict = "dns.reason.cname_conflict"
	reasonOtherCNAME    = "dns.reason.other_cname"
	reasonOtherAddress  = "dns.reason.other_address"
	reasonOtherSRV      = "dns.reason.other_srv"
)

func normName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// ServerRecords returns the A/AAAA records for the server hostname.
func ServerRecords(hostname string, ipv4, ipv6 []string) []Want {
	h := normName(hostname)
	var out []Want
	for _, ip := range ipv4 {
		out = append(out, Want{Type: "A", Name: h, Content: strings.TrimSpace(ip), Purpose: "dns.purpose.a"})
	}
	for _, ip := range ipv6 {
		out = append(out, Want{Type: "AAAA", Name: h, Content: strings.TrimSpace(ip), Purpose: "dns.purpose.aaaa"})
	}
	return out
}

// DomainRecords returns the records a hosted domain needs, in display order.
func DomainRecords(p DomainParams) []Want {
	d, h := normName(p.Domain), normName(p.Hostname)
	spf := "v=spf1 mx -all"
	if inc := strings.TrimSpace(p.SPFInclude); inc != "" {
		spf = "v=spf1 mx include:" + inc + " -all"
	}
	srv := func(port uint16, target string) *cloudflare.SRVData {
		return &cloudflare.SRVData{Priority: 0, Weight: 1, Port: port, Target: target}
	}
	return []Want{
		{Type: "MX", Name: d, Content: h, Priority: 10, Purpose: "dns.purpose.mx"},
		{Type: "TXT", Name: d, Content: spf, Purpose: "dns.purpose.spf"},
		{Type: "TXT", Name: normName(p.DKIMSelector) + "._domainkey." + d, Content: "v=DKIM1; k=rsa; p=" + p.DKIMPublicB64, Purpose: "dns.purpose.dkim"},
		{Type: "TXT", Name: "_dmarc." + d, Content: "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + d, Purpose: "dns.purpose.dmarc"},
		{Type: "CNAME", Name: "autoconfig." + d, Content: h, Purpose: "dns.purpose.autoconfig"},
		{Type: "CNAME", Name: "autodiscover." + d, Content: h, Purpose: "dns.purpose.autodiscover"},
		{Type: "SRV", Name: "_submissions._tcp." + d, SRV: srv(465, h), Purpose: "dns.purpose.srv_submissions"},
		{Type: "SRV", Name: "_imaps._tcp." + d, SRV: srv(993, h), Purpose: "dns.purpose.srv_imaps"},
		// Outlook follows the SRV target and checks the certificate against
		// it: the hostname always has one, autodiscover.<d> only once ACME
		// got its extra certificate.
		{Type: "SRV", Name: "_autodiscover._tcp." + d, SRV: srv(443, h), Purpose: "dns.purpose.srv_autodiscover"},
	}
}

// Plan returns one Action per Want, in the same order.
func Plan(want []Want, existing []cloudflare.Record) []Action {
	byName := map[string][]cloudflare.Record{}
	for _, r := range existing {
		r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
		n := normName(r.Name)
		byName[n] = append(byName[n], r)
	}
	// Wanted A/AAAA contents per type+name, so several wanted IPs do not
	// count as conflicts with each other.
	wantedAddr := map[string]map[string]bool{}
	for _, w := range want {
		if typ := strings.ToUpper(w.Type); typ == "A" || typ == "AAAA" {
			k := typ + " " + normName(w.Name)
			if wantedAddr[k] == nil {
				wantedAddr[k] = map[string]bool{}
			}
			wantedAddr[k][strings.ToLower(w.Content)] = true
		}
	}
	out := make([]Action, 0, len(want))
	for _, w := range want {
		out = append(out, planOne(w, byName[normName(w.Name)], wantedAddr))
	}
	return out
}

func ofType(recs []cloudflare.Record, typ string) []cloudflare.Record {
	var out []cloudflare.Record
	for _, r := range recs {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

func notOfType(recs []cloudflare.Record, typ string) []cloudflare.Record {
	var out []cloudflare.Record
	for _, r := range recs {
		if r.Type != typ {
			out = append(out, r)
		}
	}
	return out
}

func conflict(w Want, reason string, recs []cloudflare.Record) Action {
	a := Action{Kind: Conflict, Want: w, Reason: reason}
	if len(recs) > 0 {
		first := recs[0]
		a.Existing = &first
		if len(recs) > 1 {
			a.Others = append([]cloudflare.Record(nil), recs[1:]...)
		}
	}
	return a
}

func with(kind ActionKind, w Want, reason string, r cloudflare.Record) Action {
	return Action{Kind: kind, Want: w, Existing: &r, Reason: reason}
}

func proxiable(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "CNAME" }

// keepOrUnproxy is Keep for an otherwise matching record, or Update when a
// proxiable record has the Cloudflare proxy turned on.
func keepOrUnproxy(w Want, r cloudflare.Record, reason string) Action {
	if proxiable(r.Type) && r.Proxied != nil && *r.Proxied {
		return with(Update, w, reasonUnproxy, r)
	}
	return with(Keep, w, reason, r)
}

func planOne(w Want, recs []cloudflare.Record, wantedAddr map[string]map[string]bool) Action {
	w.Type = strings.ToUpper(w.Type)
	if w.Type == "CNAME" {
		if others := notOfType(recs, "CNAME"); len(others) > 0 {
			return conflict(w, reasonCNAMEConflict, others)
		}
		cn := ofType(recs, "CNAME")
		if len(cn) == 0 {
			return Action{Kind: Create, Want: w, Reason: reasonMissing}
		}
		if len(cn) == 1 && normName(cn[0].Content) == normName(w.Content) {
			return keepOrUnproxy(w, cn[0], reasonOK)
		}
		return conflict(w, reasonOtherCNAME, cn)
	}
	// A CNAME cannot coexist with any other record at the same name.
	if cn := ofType(recs, "CNAME"); len(cn) > 0 {
		return conflict(w, reasonCNAMEConflict, cn)
	}
	switch w.Type {
	case "A", "AAAA":
		return planAddr(w, ofType(recs, w.Type), wantedAddr[w.Type+" "+normName(w.Name)])
	case "MX":
		return planMX(w, ofType(recs, "MX"))
	case "SRV":
		return planSRV(w, ofType(recs, "SRV"))
	case "TXT":
		return planTXT(w, ofType(recs, "TXT"))
	}
	for _, r := range ofType(recs, w.Type) {
		if r.Content == w.Content {
			return with(Keep, w, reasonOK, r)
		}
	}
	return Action{Kind: Create, Want: w, Reason: reasonMissing}
}

func planAddr(w Want, recs []cloudflare.Record, wanted map[string]bool) Action {
	for _, r := range recs {
		if strings.EqualFold(strings.TrimSpace(r.Content), w.Content) {
			return keepOrUnproxy(w, r, reasonOK)
		}
	}
	var foreign []cloudflare.Record
	for _, r := range recs {
		if !wanted[strings.ToLower(strings.TrimSpace(r.Content))] {
			foreign = append(foreign, r)
		}
	}
	if len(foreign) > 0 {
		return conflict(w, reasonOtherAddress, foreign)
	}
	return Action{Kind: Create, Want: w, Reason: reasonMissing}
}

func planMX(w Want, mx []cloudflare.Record) Action {
	if len(mx) == 0 {
		return Action{Kind: Create, Want: w, Reason: reasonMissing}
	}
	if len(mx) == 1 && normName(mx[0].Content) == normName(w.Content) {
		var prio uint16
		if mx[0].Priority != nil {
			prio = *mx[0].Priority
		}
		if prio == w.Priority {
			return with(Keep, w, reasonOK, mx[0])
		}
		return with(Update, w, reasonMXPriority, mx[0])
	}
	// Show a foreign MX first; ours (if present) goes after the others.
	var foreign, ours []cloudflare.Record
	for _, r := range mx {
		if normName(r.Content) == normName(w.Content) {
			ours = append(ours, r)
		} else {
			foreign = append(foreign, r)
		}
	}
	return conflict(w, reasonOtherMX, append(foreign, ours...))
}

// srvData returns the SRV data of r, from Data or parsed from Content
// ("prio weight port target" or "weight port target" with r.Priority).
func srvData(r cloudflare.Record) (cloudflare.SRVData, bool) {
	if r.Data != nil {
		d := *r.Data
		d.Target = normName(d.Target)
		return d, true
	}
	f := strings.Fields(r.Content)
	if len(f) == 3 && r.Priority != nil {
		f = append([]string{strconv.Itoa(int(*r.Priority))}, f...)
	}
	if len(f) != 4 {
		return cloudflare.SRVData{}, false
	}
	var n [3]uint16
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(f[i], 10, 16)
		if err != nil {
			return cloudflare.SRVData{}, false
		}
		n[i] = uint16(v)
	}
	return cloudflare.SRVData{Priority: n[0], Weight: n[1], Port: n[2], Target: normName(f[3])}, true
}

func planSRV(w Want, srv []cloudflare.Record) Action {
	if len(srv) == 0 || w.SRV == nil {
		return Action{Kind: Create, Want: w, Reason: reasonMissing}
	}
	wd := *w.SRV
	wd.Target = normName(wd.Target)
	for _, r := range srv {
		if d, ok := srvData(r); ok && d == wd {
			return with(Keep, w, reasonOK, r)
		}
	}
	return conflict(w, reasonOtherSRV, srv)
}

// normTXT undoes zone-file quoting: `"abc" "def"` becomes `abcdef`, a single
// quoted string loses its quotes, anything else is returned trimmed.
func normTXT(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) {
			break
		}
		if s[i] != '"' {
			return fallbackUnquote(s)
		}
		i++
		closed := false
		for i < len(s) {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			i++
			if c == '"' {
				closed = true
				break
			}
			b.WriteByte(c)
		}
		if !closed {
			return fallbackUnquote(s)
		}
	}
	return b.String()
}

func fallbackUnquote(s string) string {
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		return s[1 : len(s)-1]
	}
	return s
}

// hasTag reports whether the TXT content starts with the version tag (e.g.
// v=spf1), followed by end, any whitespace or ';'.
func hasTag(content, tag string) bool {
	f := strings.Fields(strings.ToLower(normTXT(content)))
	return len(f) > 0 && (f[0] == tag || strings.HasPrefix(f[0], tag+";"))
}

// isDKIM reports whether a TXT looks like a DKIM key record. A leading v=
// tag decides on its own (only v=DKIM1 is DKIM). Without one (v= is optional
// in DKIM), the record needs a p= tag that is non-empty base64, or a k= tag.
func isDKIM(content string) bool {
	tags := strings.Split(normTXT(content), ";")
	if k, v, ok := strings.Cut(tags[0], "="); ok && strings.EqualFold(strings.TrimSpace(k), "v") {
		return strings.EqualFold(strings.TrimSpace(v), "dkim1")
	}
	var p string
	hasP, hasK := false, false
	for _, t := range tags {
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "p":
			hasP, p = true, strings.Join(strings.Fields(v), "")
		case "k":
			hasK = true
		}
	}
	return hasP && (hasK || isBase64(p))
}

func isBase64(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func planTXT(w Want, txt []cloudflare.Record) Action {
	switch {
	case hasTag(w.Content, "v=spf1"):
		return planSPF(w, txt)
	case hasTag(w.Content, "v=dmarc1"): // before DKIM: DMARC also has a p= tag
		return planDMARC(w, txt)
	case isDKIM(w.Content):
		return planDKIM(w, txt)
	}
	for _, r := range txt {
		if normTXT(r.Content) == w.Content {
			return with(Keep, w, reasonOK, r)
		}
	}
	return Action{Kind: Create, Want: w, Reason: reasonMissing}
}

func spfTerms(s string) []string { return strings.Fields(normTXT(s)) }

func authorizesMX(term string) bool {
	t := strings.ToLower(strings.TrimPrefix(term, "+"))
	return t == "mx" || strings.HasPrefix(t, "mx/")
}

func hasInclude(terms []string, domain string) bool {
	for _, t := range terms {
		t = strings.ToLower(strings.TrimPrefix(t, "+"))
		if strings.HasPrefix(t, "include:") && normName(t[len("include:"):]) == normName(domain) {
			return true
		}
	}
	return false
}

func planSPF(w Want, txt []cloudflare.Record) Action {
	var spf []cloudflare.Record
	for _, r := range txt {
		if hasTag(r.Content, "v=spf1") {
			spf = append(spf, r)
		}
	}
	if len(spf) == 0 {
		return Action{Kind: Create, Want: w, Reason: reasonMissing}
	}
	if len(spf) > 1 {
		return conflict(w, reasonMultipleSPF, spf)
	}
	ex := spf[0]
	have := spfTerms(ex.Content)
	// Evaluators stop at the first all term; later terms never authorize us.
	eff := have
	for i, t := range have {
		if strings.EqualFold(strings.TrimLeft(t, "+-~?"), "all") {
			eff = have[:i+1]
			break
		}
	}
	if strings.EqualFold(strings.Join(have, " "), strings.Join(spfTerms(w.Content), " ")) {
		return with(Keep, w, reasonOK, ex)
	}
	// Includes our wanted record requires (relay), besides mx.
	var includes []string
	for _, t := range spfTerms(w.Content) {
		if strings.HasPrefix(strings.ToLower(t), "include:") {
			includes = append(includes, t)
		}
	}
	mxAt := -1
	for i, t := range eff {
		if authorizesMX(t) {
			mxAt = i
			break
		}
	}
	var missing []string
	for _, inc := range includes {
		if !hasInclude(eff, inc[len("include:"):]) {
			missing = append(missing, inc)
		}
	}
	if mxAt >= 0 && len(missing) == 0 {
		return with(Keep, w, reasonSPFOK, ex)
	}
	a := with(Conflict, w, reasonSPFMerge, ex)
	a.Suggested = mergeSPF(have, mxAt, missing)
	return a
}

// mergeSPF keeps every existing term in order, inserts mx right after
// v=spf1 when missing and the missing includes right after mx. It returns ""
// when the record uses redirect=, which makes merging unsafe.
func mergeSPF(have []string, mxAt int, missing []string) string {
	for _, t := range have {
		if strings.HasPrefix(strings.ToLower(t), "redirect=") {
			return ""
		}
	}
	out := []string{"v=spf1"}
	rest := have[1:]
	if mxAt < 0 {
		out = append(out, "mx")
		out = append(out, missing...)
		out = append(out, rest...)
	} else {
		out = append(out, rest[:mxAt]...) // terms up to and including mx
		out = append(out, missing...)
		out = append(out, rest[mxAt:]...)
	}
	return strings.Join(out, " ")
}

// DKIMKey returns the p= value of a TXT record's content (quoted strings
// joined) with all whitespace removed, "" when there is none.
func DKIMKey(content string) string { return dkimKey(content) }

// dkimKey returns the p= value with all whitespace removed.
func dkimKey(content string) string {
	for _, tag := range strings.Split(normTXT(content), ";") {
		k, v, ok := strings.Cut(tag, "=")
		if ok && strings.TrimSpace(k) == "p" {
			return strings.Join(strings.Fields(v), "")
		}
	}
	return ""
}

func planDKIM(w Want, txt []cloudflare.Record) Action {
	var dkim, foreign []cloudflare.Record
	for _, r := range txt {
		if isDKIM(r.Content) {
			dkim = append(dkim, r)
		} else {
			foreign = append(foreign, r)
		}
	}
	switch {
	case len(dkim) == 0 && len(foreign) == 0:
		return Action{Kind: Create, Want: w, Reason: reasonMissing}
	case len(dkim) == 0:
		// A non-DKIM TXT at our selector name is suspicious: never overwrite
		// it and never create alongside it.
		return conflict(w, reasonForeignTXT, foreign)
	case len(dkim) > 1:
		return conflict(w, reasonMultipleDKIM, append(dkim, foreign...))
	case len(foreign) > 0:
		return conflict(w, reasonMultipleTXT, append(dkim, foreign...))
	}
	if k := dkimKey(dkim[0].Content); k != "" && k == dkimKey(w.Content) {
		return with(Keep, w, reasonOK, dkim[0])
	}
	// Selectors (mb<date>...) are our namespace: replace the stale key.
	return with(Update, w, reasonDKIMChanged, dkim[0])
}

// normDMARC normalizes tag spacing and case for comparison.
func normDMARC(content string) string {
	var parts []string
	for _, t := range strings.Split(normTXT(content), ";") {
		if t = strings.TrimSpace(t); t != "" {
			k, v, _ := strings.Cut(t, "=")
			parts = append(parts, strings.ToLower(strings.TrimSpace(k))+"="+strings.ToLower(strings.TrimSpace(v)))
		}
	}
	return strings.Join(parts, ";")
}

func planDMARC(w Want, txt []cloudflare.Record) Action {
	var dm []cloudflare.Record
	for _, r := range txt {
		if hasTag(r.Content, "v=dmarc1") {
			dm = append(dm, r)
		}
	}
	switch len(dm) {
	case 0:
		return Action{Kind: Create, Want: w, Reason: reasonMissing}
	case 1:
		if normDMARC(dm[0].Content) == normDMARC(w.Content) {
			return with(Keep, w, reasonOK, dm[0])
		}
		return conflict(w, reasonDMARCDiffers, dm)
	}
	return conflict(w, reasonMultipleDMARC, dm)
}

func fqdn(s string) string { return normName(s) + "." }

// quoteTXT renders content as one or more quoted strings of at most 255 bytes.
func quoteTXT(content string) string {
	var chunks []string
	for len(content) > 255 {
		chunks = append(chunks, content[:255])
		content = content[255:]
	}
	chunks = append(chunks, content)
	for i, c := range chunks {
		c = strings.ReplaceAll(c, `\`, `\\`)
		chunks[i] = `"` + strings.ReplaceAll(c, `"`, `\"`) + `"`
	}
	return strings.Join(chunks, " ")
}

// ManualLines renders wants as copyable zone-file lines: name TYPE [prio] value.
func ManualLines(want []Want) []string {
	out := make([]string, 0, len(want))
	for _, w := range want {
		name := fqdn(w.Name)
		switch w.Type {
		case "MX":
			out = append(out, fmt.Sprintf("%s MX %d %s", name, w.Priority, fqdn(w.Content)))
		case "TXT":
			out = append(out, name+" TXT "+quoteTXT(w.Content))
		case "CNAME":
			out = append(out, name+" CNAME "+fqdn(w.Content))
		case "SRV":
			if w.SRV != nil {
				out = append(out, fmt.Sprintf("%s SRV %d %d %d %s", name, w.SRV.Priority, w.SRV.Weight, w.SRV.Port, fqdn(w.SRV.Target)))
			}
		default:
			out = append(out, name+" "+w.Type+" "+w.Content)
		}
	}
	return out
}

func recordKey(r cloudflare.Record) string {
	var prio, srv string
	if r.Priority != nil {
		prio = strconv.Itoa(int(*r.Priority))
	}
	if r.Data != nil {
		srv = fmt.Sprintf("%d %d %d %s", r.Data.Priority, r.Data.Weight, r.Data.Port, r.Data.Target)
	}
	proxied := r.Proxied != nil && *r.Proxied
	return fmt.Sprintf("%q", []string{r.ID, strings.ToUpper(r.Type), normName(r.Name), r.Content, prio, srv, strconv.FormatBool(proxied)})
}

// PlanHash is a SHA-256 over the plan's decisions, independent of action
// order and of Reason/Purpose text, so a preview can be checked before apply.
func PlanHash(actions []Action) string {
	lines := make([]string, 0, len(actions))
	for _, a := range actions {
		w := a.Want
		var srv string
		if w.SRV != nil {
			srv = fmt.Sprintf("%d %d %d %s", w.SRV.Priority, w.SRV.Weight, w.SRV.Port, normName(w.SRV.Target))
		}
		parts := []string{a.Kind.String(), strings.ToUpper(w.Type), normName(w.Name), w.Content, strconv.Itoa(int(w.Priority)), srv, a.Suggested}
		if a.Existing != nil {
			parts = append(parts, recordKey(*a.Existing))
		}
		for _, o := range a.Others {
			parts = append(parts, recordKey(o))
		}
		lines = append(lines, fmt.Sprintf("%q", parts))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}
