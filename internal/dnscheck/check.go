// Package dnscheck verifies, through DNS lookups, that a domain and the
// server are set up for mail: MX, SPF, DKIM, DMARC, autoconfig names, the
// hostname's A/AAAA and PTR records, Cloudflare proxying and outbound port
// 25. It is pure apart from the injected Resolver and Dialer.
package dnscheck

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver is the subset of *net.Resolver the checks use.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
}

// Dialer opens the outbound port 25 test connection; *net.Dialer is one.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Timeouts. Lookups of one report run in parallel, so a whole report stays
// within a few lookup timeouts; callers bound it further (the panel: 20 s).
const (
	LookupTimeout = 5 * time.Second
	DialTimeout   = 5 * time.Second
)

// Port25Target is dialed to see whether outbound SMTP is open.
const Port25Target = "gmail-smtp-in.l.google.com:25"

// NewResolver returns the system resolver, or for a non-empty server
// ("1.1.1.1" or "1.1.1.1:53", from MAILBAA_DNS_SERVER) a pure-Go resolver
// that sends every query to that server.
func NewResolver(server string) Resolver {
	server = strings.TrimSpace(server)
	if server == "" {
		return net.DefaultResolver
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		},
	}
}

// Status is the outcome of one item; the order is ok < warn < fail.
type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

func (s Status) rank() int {
	switch s {
	case StatusFail:
		return 2
	case StatusWarn:
		return 1
	}
	return 0
}

// Item is one checked property. Key names it and Detail explains the
// outcome (both i18n keys); Arg is Detail's optional %s argument and Found
// what DNS actually returned, shown as is.
type Item struct {
	Key    string `json:"key"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Arg    string `json:"arg,omitempty"`
	Found  string `json:"found,omitempty"`
}

// Report is the result of one check run.
type Report struct {
	Items     []Item    `json:"items"`
	CheckedAt time.Time `json:"checked_at"`
}

// Worst returns the most severe status of the report (ok when empty).
func (r Report) Worst() Status {
	w := StatusOK
	for _, it := range r.Items {
		if it.Status.rank() > w.rank() {
			w = it.Status
		}
	}
	return w
}

// Params describes what a domain's records should be.
type Params struct {
	Domain        string
	Hostname      string
	DKIMSelector  string // empty: the domain has no DKIM key
	DKIMPublicB64 string
	PublicIPs     []string
	// SPFInclude is the relay's SPF include domain while a smarthost relay
	// is on: outbound mail leaves through the relay, so the SPF record
	// must carry include:<SPFInclude> (before "all").
	SPFInclude string
}

const lookupError = "check.lookup_error"

// norm lower-cases a DNS name and strips the trailing dot.
func norm(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

// isNotFound reports whether err means "no such records" rather than a
// failed query.
func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// lookup runs f with its own timeout derived from ctx.
func lookup[T any](ctx context.Context, f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	return f(ctx)
}

// runAll runs the checks in parallel and returns their items in order.
func runAll(checks ...func() Item) []Item {
	items := make([]Item, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items[i] = c()
		}()
	}
	wg.Wait()
	return items
}

// CheckDomain checks the records of p.Domain.
func CheckDomain(ctx context.Context, r Resolver, p Params) Report {
	p.Domain, p.Hostname = norm(p.Domain), norm(p.Hostname)
	items := runAll(
		func() Item { return checkMX(ctx, r, p) },
		func() Item { return checkSPF(ctx, r, p) },
		func() Item { return checkDKIM(ctx, r, p) },
		func() Item { return checkDMARC(ctx, r, p) },
		func() Item { return checkAutoconfig(ctx, r, p) },
	)
	return Report{Items: items, CheckedAt: time.Now().UTC()}
}

func checkMX(ctx context.Context, r Resolver, p Params) Item {
	it := Item{Key: "check.mx"}
	mx, err := lookup(ctx, func(c context.Context) ([]*net.MX, error) { return r.LookupMX(c, p.Domain) })
	if err != nil && !isNotFound(err) {
		it.Status, it.Detail = StatusWarn, lookupError
		return it
	}
	ours, others := false, []string{}
	var found []string
	for _, m := range mx {
		h := norm(m.Host)
		found = append(found, h)
		if h == p.Hostname {
			ours = true
		} else {
			others = append(others, h)
		}
	}
	it.Found = strings.Join(found, ", ")
	switch {
	case len(found) == 0:
		it.Status, it.Detail, it.Arg = StatusFail, "check.mx.missing", p.Hostname
	case !ours:
		it.Status, it.Detail, it.Arg = StatusFail, "check.mx.wrong", p.Hostname
	case len(others) > 0:
		it.Status, it.Detail = StatusWarn, "check.mx.other"
	default:
		it.Status, it.Detail = StatusOK, "check.mx.ok"
	}
	return it
}

// txt returns the TXT strings at name; not found is an empty list.
func txt(ctx context.Context, r Resolver, name string) ([]string, error) {
	recs, err := lookup(ctx, func(c context.Context) ([]string, error) { return r.LookupTXT(c, name) })
	if isNotFound(err) {
		return nil, nil
	}
	return recs, err
}

// firstField reports whether the record's first field is tag (case-insensitive).
func firstField(rec, tag string) bool {
	f := strings.Fields(rec)
	if len(f) == 0 {
		return false
	}
	first, _, _ := strings.Cut(f[0], ";")
	return strings.EqualFold(first, tag)
}

func checkSPF(ctx context.Context, r Resolver, p Params) Item {
	it := Item{Key: "check.spf"}
	recs, err := txt(ctx, r, p.Domain)
	if err != nil {
		it.Status, it.Detail = StatusWarn, lookupError
		return it
	}
	var spf []string
	for _, rec := range recs {
		if firstField(rec, "v=spf1") {
			spf = append(spf, rec)
		}
	}
	it.Found = strings.Join(spf, " | ")
	switch {
	case len(spf) == 0:
		it.Status, it.Detail = StatusFail, "check.spf.missing"
	case len(spf) > 1:
		it.Status, it.Detail = StatusFail, "check.spf.multiple"
	default:
		var lookupFailed bool
		it.Status, it.Detail, lookupFailed = spfVerdict(ctx, r, spf[0], p)
		if inc := norm(p.SPFInclude); inc != "" {
			switch {
			case !spfIncludes(spf[0], inc):
				it.Status, it.Detail, it.Arg = StatusFail, "check.spf.include_missing", inc
			case lookupFailed:
				// Do not turn an unfinished evaluation into "ok".
				it.Status, it.Detail = StatusWarn, lookupError
			case it.Detail != "check.spf.plus_all":
				it.Status, it.Detail = StatusOK, "check.spf.ok_relay"
			}
		}
	}
	return it
}

// spfIncludes reports whether spf has a pass "include:<inc>" term before
// any "all".
func spfIncludes(spf, inc string) bool {
	for _, term := range strings.Fields(spf)[1:] {
		t := strings.ToLower(term)
		if strings.TrimLeft(t, "+-~?") == "all" {
			return false
		}
		if arg, ok := strings.CutPrefix(strings.TrimPrefix(t, "+"), "include:"); ok && norm(arg) == inc {
			return true
		}
	}
	return false
}

// spfVerdict evaluates the pass terms of spf before any "all" against this
// server; lookupFailed reports a failed lookup on the way. Only what can
// be decided is decided: a record that may cover us through include:,
// redirect=, exists: or ptr is a warning, not a failure.
func spfVerdict(ctx context.Context, r Resolver, spf string, p Params) (st Status, detail string, lookupFailed bool) {
	var mxNotOurs, plusAll, unverified, ipOnly, lookupErr bool
	// covers reports whether name resolves to one of the public IPs.
	covers := func(name string) bool {
		ips, err := lookup(ctx, func(c context.Context) ([]string, error) { return r.LookupHost(c, name) })
		if err != nil && !isNotFound(err) {
			lookupErr = true
		}
		return len(p.PublicIPs) > 0 && anyIn(ips, p.PublicIPs)
	}
	// mxCovers reports whether name's MX hosts include our hostname or
	// resolve to a public IP.
	mxCovers := func(name string) bool {
		mx, err := lookup(ctx, func(c context.Context) ([]*net.MX, error) { return r.LookupMX(c, name) })
		if err != nil && !isNotFound(err) {
			lookupErr = true
		}
		for _, m := range mx {
			if norm(m.Host) == p.Hostname || covers(norm(m.Host)) {
				return true
			}
		}
		return false
	}
terms:
	for _, term := range strings.Fields(spf)[1:] {
		t := strings.ToLower(term)
		if strings.HasPrefix(t, "redirect=") {
			unverified = true
			continue
		}
		if t[0] == '-' || t[0] == '~' || t[0] == '?' {
			if t[1:] == "all" {
				break
			}
			continue // not a pass
		}
		t = strings.TrimPrefix(t, "+")
		mech, arg, _ := strings.Cut(t, ":")
		if i := strings.IndexByte(mech, '/'); i >= 0 {
			mech = mech[:i]
		}
		if i := strings.IndexByte(arg, '/'); i >= 0 && mech != "ip4" && mech != "ip6" {
			arg = arg[:i]
		}
		arg = norm(arg)
		switch mech {
		case "all":
			plusAll = true
			break terms
		case "mx":
			if arg == "" || arg == p.Domain {
				// Our MX authorizes us only if the MX is ours.
				if mxCovers(p.Domain) {
					return StatusOK, "check.spf.ok", lookupErr
				}
				mxNotOurs = true
			} else if mxCovers(arg) {
				return StatusOK, "check.spf.ok", lookupErr
			}
		case "a":
			name := arg
			if name == "" {
				name = p.Domain
			}
			if name == p.Hostname || covers(name) {
				return StatusOK, "check.spf.ok", lookupErr
			}
		case "ip4", "ip6":
			if ipCovered(arg, p.PublicIPs) {
				return StatusOK, "check.spf.ok", lookupErr
			}
			ipOnly = true
		case "include", "exists", "ptr":
			unverified = true
		}
	}
	switch {
	case plusAll:
		return StatusWarn, "check.spf.plus_all", lookupErr
	case mxNotOurs:
		return StatusWarn, "check.spf.mx_not_ours", lookupErr
	case unverified:
		return StatusWarn, "check.spf.unverified", lookupErr
	case lookupErr:
		return StatusWarn, lookupError, lookupErr
	case ipOnly && len(p.PublicIPs) == 0:
		return StatusWarn, "check.no_public_ip", lookupErr
	}
	return StatusFail, "check.spf.no_server", lookupErr
}

// anyIn reports whether one of ips equals one of want (as addresses).
func anyIn(ips, want []string) bool {
	for _, a := range ips {
		if ipCovered(a, want) {
			return true
		}
	}
	return false
}

// ipCovered reports whether cidr (an address or a prefix) contains one of ips.
func ipCovered(cidr string, ips []string) bool {
	if !strings.Contains(cidr, "/") {
		a := net.ParseIP(cidr)
		for _, s := range ips {
			if b := net.ParseIP(s); a != nil && b != nil && a.Equal(b) {
				return true
			}
		}
		return false
	}
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	for _, s := range ips {
		if b := net.ParseIP(s); b != nil && n.Contains(b) {
			return true
		}
	}
	return false
}

// tagValue returns the value of tag in a "k=v; k=v" record.
func tagValue(rec, tag string) (string, bool) {
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(part, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func stripSpace(s string) string { return strings.Join(strings.Fields(s), "") }

// ErrLookup is returned by DKIMPublished when DNS could not be asked (an
// error other than "no such name"): the answer is unknown.
var ErrLookup = errors.New("dnscheck: DNS lookup failed")

// DKIMPublished reports whether the TXT record <selector>._domainkey.<domain>
// carries publicB64 (p= compared without whitespace, split strings joined).
// A missing name is (false, nil); a failed lookup is (false, ErrLookup).
func DKIMPublished(ctx context.Context, r Resolver, domain, selector, publicB64 string) (bool, error) {
	it := checkDKIM(ctx, r, Params{Domain: domain, DKIMSelector: selector, DKIMPublicB64: publicB64})
	if it.Detail == lookupError {
		return false, ErrLookup
	}
	return it.Status == StatusOK, nil
}

func checkDKIM(ctx context.Context, r Resolver, p Params) Item {
	it := Item{Key: "check.dkim"}
	if p.DKIMSelector == "" || p.DKIMPublicB64 == "" {
		it.Status, it.Detail = StatusFail, "check.dkim.no_key"
		return it
	}
	recs, err := txt(ctx, r, norm(p.DKIMSelector)+"._domainkey."+p.Domain)
	if err != nil {
		it.Status, it.Detail = StatusWarn, lookupError
		return it
	}
	want := stripSpace(p.DKIMPublicB64)
	// Each record on its own, then all strings joined, for resolvers that
	// return the strings of one record separately.
	cands := recs
	if len(recs) > 1 {
		cands = append(append([]string{}, recs...), strings.Join(recs, ""))
	}
	seen := false
	for _, rec := range cands {
		v, ok := tagValue(rec, "p")
		if !ok {
			continue
		}
		seen = true
		if stripSpace(v) == want {
			it.Status, it.Detail = StatusOK, "check.dkim.ok"
			return it
		}
	}
	if seen {
		it.Status, it.Detail = StatusFail, "check.dkim.mismatch"
	} else {
		it.Status, it.Detail = StatusFail, "check.dkim.missing"
	}
	return it
}

func checkDMARC(ctx context.Context, r Resolver, p Params) Item {
	it := Item{Key: "check.dmarc"}
	recs, err := txt(ctx, r, "_dmarc."+p.Domain)
	if err != nil {
		it.Status, it.Detail = StatusWarn, lookupError
		return it
	}
	var dmarc []string
	for _, rec := range recs {
		if c := strings.ToLower(stripSpace(rec)); c == "v=dmarc1" || strings.HasPrefix(c, "v=dmarc1;") {
			dmarc = append(dmarc, rec)
		}
	}
	it.Found = strings.Join(dmarc, " | ")
	switch len(dmarc) {
	case 0:
		it.Status, it.Detail = StatusWarn, "check.dmarc.missing"
	case 1:
		if pol, _ := tagValue(dmarc[0], "p"); strings.EqualFold(pol, "none") || pol == "" {
			it.Status, it.Detail = StatusWarn, "check.dmarc.none"
		} else {
			it.Status, it.Detail = StatusOK, "check.dmarc.ok"
		}
	default:
		it.Status, it.Detail = StatusWarn, "check.dmarc.multiple"
	}
	return it
}

func checkAutoconfig(ctx context.Context, r Resolver, p Params) Item {
	it := Item{Key: "check.autoconfig"}
	names := []string{"autoconfig." + p.Domain, "autodiscover." + p.Domain}
	const (
		nameMissing = iota
		nameOK
		nameError
	)
	res := make([]int, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := lookup(ctx, func(c context.Context) (string, error) { return r.LookupCNAME(c, name) })
			if err == nil && norm(c) == p.Hostname {
				res[i] = nameOK
				return
			}
			hs, herr := lookup(ctx, func(c context.Context) ([]string, error) { return r.LookupHost(c, name) })
			switch {
			case herr == nil && len(hs) > 0:
				res[i] = nameOK
			case herr != nil && !isNotFound(herr), err != nil && !isNotFound(err):
				res[i] = nameError
			}
		}()
	}
	wg.Wait()
	var missing []string
	failed := false
	for i, st := range res {
		switch st {
		case nameMissing:
			missing = append(missing, names[i])
		case nameError:
			failed = true
		}
	}
	switch {
	case len(missing) > 0:
		it.Status, it.Detail, it.Arg = StatusWarn, "check.autoconfig.missing", strings.Join(missing, ", ")
	case failed:
		it.Status, it.Detail = StatusWarn, lookupError
	default:
		it.Status, it.Detail = StatusOK, "check.autoconfig.ok"
	}
	return it
}

// --- server ---

// normIPs parses and canonicalizes ips, dropping invalid ones.
func normIPs(ips []string) []string {
	var out []string
	for _, s := range ips {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			out = append(out, ip.String())
		}
	}
	sort.Strings(out)
	return out
}

// CheckServer checks the hostname's A/AAAA and PTR records, that it is not
// behind the Cloudflare proxy, and that outbound port 25 is open.
func CheckServer(ctx context.Context, r Resolver, d Dialer, hostname string, publicIPs []string) Report {
	hostname = norm(hostname)
	pubs := normIPs(publicIPs)
	resolved, herr := lookup(ctx, func(c context.Context) ([]string, error) { return r.LookupHost(c, hostname) })
	got := normIPs(resolved)
	items := runAll(
		func() Item { return checkHostA(got, herr, pubs) },
		func() Item { return checkPTR(ctx, r, hostname, pubs) },
		func() Item { return checkNotProxied(got, herr) },
		func() Item { return checkPort25(ctx, d) },
	)
	return Report{Items: items, CheckedAt: time.Now().UTC()}
}

func checkHostA(got []string, err error, pubs []string) Item {
	it := Item{Key: "check.host_a", Found: strings.Join(got, ", ")}
	switch {
	case len(pubs) == 0:
		it.Status, it.Detail = StatusWarn, "check.no_public_ip"
	case err != nil && !isNotFound(err):
		it.Status, it.Detail = StatusWarn, lookupError
	case len(got) == 0:
		it.Status, it.Detail, it.Arg = StatusFail, "check.host_a.missing", strings.Join(pubs, ", ")
	case strings.Join(got, ",") != strings.Join(pubs, ","):
		missing, extra := setDiff(pubs, got), setDiff(got, pubs)
		switch {
		case len(extra) == 0: // only expected addresses, some absent
			it.Status, it.Detail, it.Arg = StatusFail, "check.host_a.missing_ip", strings.Join(missing, ", ")
		case len(missing) == 0: // all expected present, plus others
			it.Status, it.Detail, it.Arg = StatusWarn, "check.host_a.extra", strings.Join(extra, ", ")
		default:
			it.Status, it.Detail, it.Arg = StatusFail, "check.host_a.mismatch", strings.Join(pubs, ", ")
		}
	default:
		it.Status, it.Detail = StatusOK, "check.host_a.ok"
	}
	return it
}

// setDiff returns the elements of a that are not in b.
func setDiff(a, b []string) []string {
	var out []string
	for _, x := range a {
		found := false
		for _, y := range b {
			found = found || x == y
		}
		if !found {
			out = append(out, x)
		}
	}
	return out
}

func checkPTR(ctx context.Context, r Resolver, hostname string, pubs []string) Item {
	it := Item{Key: "check.ptr"}
	if len(pubs) == 0 {
		it.Status, it.Detail = StatusWarn, "check.no_public_ip"
		return it
	}
	type res struct {
		names []string
		err   error
	}
	out := make([]res, len(pubs))
	var wg sync.WaitGroup
	for i, ip := range pubs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := lookup(ctx, func(c context.Context) ([]string, error) { return r.LookupAddr(c, ip) })
			out[i] = res{n, err}
		}()
	}
	wg.Wait()
	bad, unsure := false, false
	var found []string
	for i, ip := range pubs {
		o := out[i]
		if o.err != nil && !isNotFound(o.err) {
			unsure = true
			continue
		}
		var names []string
		match := false
		for _, n := range o.names {
			names = append(names, norm(n))
			match = match || norm(n) == hostname
		}
		if !match {
			bad = true
			v := "-"
			if len(names) > 0 {
				v = strings.Join(names, ", ")
			}
			found = append(found, ip+" → "+v)
		}
	}
	it.Found = strings.Join(found, "; ")
	switch {
	case bad:
		it.Status, it.Detail, it.Arg = StatusFail, "check.ptr.wrong", hostname
	case unsure:
		it.Status, it.Detail = StatusWarn, lookupError
	default:
		it.Status, it.Detail = StatusOK, "check.ptr.ok"
	}
	return it
}

func checkNotProxied(got []string, err error) Item {
	it := Item{Key: "check.not_proxied"}
	if len(got) == 0 {
		it.Status, it.Detail = StatusWarn, "check.not_proxied.unknown"
		if err != nil && !isNotFound(err) {
			it.Detail = lookupError
		}
		return it
	}
	var cf []string
	for _, ip := range got {
		if isCloudflare(ip) {
			cf = append(cf, ip)
		}
	}
	if len(cf) > 0 {
		it.Status, it.Detail, it.Found = StatusFail, "check.not_proxied.proxied", strings.Join(cf, ", ")
	} else {
		it.Status, it.Detail = StatusOK, "check.not_proxied.ok"
	}
	return it
}

func checkPort25(ctx context.Context, d Dialer) Item {
	it := Item{Key: "check.port25_out"}
	ctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", Port25Target)
	if err != nil {
		it.Status, it.Detail = StatusWarn, "check.port25_out.blocked"
		return it
	}
	conn.Close()
	it.Status, it.Detail = StatusOK, "check.port25_out.ok"
	return it
}

// cloudflareRanges are Cloudflare's published proxy ranges.
// Source: https://www.cloudflare.com/ips/ (ips-v4, ips-v6), copied 2026-12.
var cloudflareRanges = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

var cloudflareNets = func() []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cloudflareRanges))
	for _, c := range cloudflareRanges {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}()

// isCloudflare reports whether ip is inside a Cloudflare proxy range.
func isCloudflare(ip string) bool {
	a := net.ParseIP(ip)
	if a == nil {
		return false
	}
	for _, n := range cloudflareNets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}
