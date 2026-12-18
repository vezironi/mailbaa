package dnscheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeResolver answers from maps; a missing name is NXDOMAIN.
type fakeResolver struct {
	mx    map[string][]*net.MX
	txt   map[string][]string
	host  map[string][]string
	addr  map[string][]string
	cname map[string]string
	err   error // returned by every lookup when set
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.host[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.addr[addr]; ok {
		return v, nil
	}
	return nil, notFound(addr)
}

func (f *fakeResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.cname[name]; ok {
		return v, nil
	}
	return "", notFound(name)
}

const (
	host = "mail.example.net"
	ip4  = "203.0.113.9"
	ip6  = "2001:db8::1"
	pub  = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest"
)

func params() Params {
	return Params{Domain: "own.com", Hostname: host, DKIMSelector: "mb1", DKIMPublicB64: pub, PublicIPs: []string{ip4, ip6}}
}

// goodDomain is a zone where everything is set up as the wizard does it.
func goodDomain() *fakeResolver {
	return &fakeResolver{
		mx: map[string][]*net.MX{"own.com": {{Host: "Mail.Example.NET.", Pref: 10}}},
		txt: map[string][]string{
			"own.com":                {"google-site-verification=abc", "v=spf1 mx -all"},
			"mb1._domainkey.own.com": {"v=DKIM1; k=rsa; p=" + pub[:20] + " " + pub[20:]},
			"_dmarc.own.com":         {"v=DMARC1; p=quarantine; rua=mailto:postmaster@own.com"},
		},
		cname: map[string]string{"autoconfig.own.com": host + ".", "autodiscover.own.com": host + "."},
		host:  map[string][]string{host: {ip4, ip6}},
	}
}

func item(t *testing.T, r Report, key string) Item {
	t.Helper()
	for _, it := range r.Items {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("no item %s in %+v", key, r.Items)
	return Item{}
}

func expect(t *testing.T, r Report, key string, want Status, detail string) {
	t.Helper()
	it := item(t, r, key)
	if it.Status != want || (detail != "" && it.Detail != detail) {
		t.Fatalf("%s = %s (%s), want %s (%s); found %q", key, it.Status, it.Detail, want, detail, it.Found)
	}
}

func TestCheckDomainAllOK(t *testing.T) {
	r := CheckDomain(context.Background(), goodDomain(), params())
	for _, k := range []string{"check.mx", "check.spf", "check.dkim", "check.dmarc", "check.autoconfig"} {
		expect(t, r, k, StatusOK, "")
	}
	if len(r.Items) != 5 || r.Worst() != StatusOK || r.CheckedAt.IsZero() {
		t.Fatalf("report: %+v", r)
	}
}

func TestCheckDomainOtherMXWarn(t *testing.T) {
	f := goodDomain()
	f.mx["own.com"] = append(f.mx["own.com"], &net.MX{Host: "mx.google.com.", Pref: 5})
	r := CheckDomain(context.Background(), f, params())
	expect(t, r, "check.mx", StatusWarn, "check.mx.other")
	if !strings.Contains(item(t, r, "check.mx").Found, "mx.google.com") {
		t.Fatalf("foreign MX not reported: %+v", item(t, r, "check.mx"))
	}
	f.mx["own.com"] = []*net.MX{{Host: "mx.google.com.", Pref: 5}}
	expect(t, CheckDomain(context.Background(), f, params()), "check.mx", StatusFail, "check.mx.wrong")
	delete(f.mx, "own.com")
	expect(t, CheckDomain(context.Background(), f, params()), "check.mx", StatusFail, "check.mx.missing")
}

func TestCheckTwoSPFFail(t *testing.T) {
	f := goodDomain()
	f.txt["own.com"] = []string{"v=spf1 mx -all", "V=SPF1 include:_spf.google.com ~all"}
	expect(t, CheckDomain(context.Background(), f, params()), "check.spf", StatusFail, "check.spf.multiple")
}

func TestCheckSPFRules(t *testing.T) {
	cases := []struct {
		spf    string
		domain string
		mod    func(f *fakeResolver, p *Params)
		want   Status
		detail string
	}{
		{"v=spf1 +mx ~all", "own.com", nil, StatusOK, ""},
		{"v=spf1 ip4:203.0.113.0/24 -all", "own.com", nil, StatusOK, ""},
		{"v=spf1 ip4:203.0.113.9 -all", "own.com", nil, StatusOK, ""},
		{"v=spf1 ip6:2001:db8::/32 -all", "own.com", nil, StatusOK, ""},
		{"v=spf1 a -all", host, nil, StatusOK, ""},
		// R22: "a" on the domain resolving to us passes.
		{"v=spf1 a -all", "own.com", func(f *fakeResolver, _ *Params) { f.host["own.com"] = []string{ip4} }, StatusOK, ""},
		{"v=spf1 a:web.own.com -all", "own.com", func(f *fakeResolver, _ *Params) { f.host["web.own.com"] = []string{ip6} }, StatusOK, ""},
		{"v=spf1 mx:relay.org -all", "own.com", func(f *fakeResolver, _ *Params) { f.mx["relay.org"] = []*net.MX{{Host: host + "."}} }, StatusOK, ""},
		{"v=spf1 a -all", "own.com", nil, StatusFail, "check.spf.no_server"},
		{"v=spf1 -all mx", "own.com", nil, StatusFail, "check.spf.no_server"},
		{"v=spf1 -mx ~all", "own.com", nil, StatusFail, "check.spf.no_server"},
		{"v=spf1 ip4:198.51.100.0/24 -all", "own.com", nil, StatusFail, "check.spf.no_server"},
		// Cannot be verified here: warn, never a false fail.
		{"v=spf1 include:_spf.google.com ~all", "own.com", nil, StatusWarn, "check.spf.unverified"},
		{"v=spf1 redirect=_spf.own.com", "own.com", nil, StatusWarn, "check.spf.unverified"},
		{"v=spf1 exists:%{i}.spf.own.com -all", "own.com", nil, StatusWarn, "check.spf.unverified"},
		{"v=spf1 ptr -all", "own.com", nil, StatusWarn, "check.spf.unverified"},
		{"v=spf1 ip4:203.0.113.9 -all", "own.com", func(_ *fakeResolver, p *Params) { p.PublicIPs = nil }, StatusWarn, "check.no_public_ip"},
		{"v=spf1 +all", "own.com", nil, StatusWarn, "check.spf.plus_all"},
		{"v=spf1 mx -all", "own.com", func(f *fakeResolver, _ *Params) { f.mx["own.com"] = []*net.MX{{Host: "mx.google.com."}} }, StatusWarn, "check.spf.mx_not_ours"},
	}
	for _, c := range cases {
		f := goodDomain()
		p := params()
		p.Domain = c.domain
		f.txt[c.domain] = []string{c.spf}
		if _, ok := f.mx[c.domain]; !ok {
			f.mx[c.domain] = []*net.MX{{Host: host, Pref: 10}}
		}
		if c.mod != nil {
			c.mod(f, &p)
		}
		r := CheckDomain(context.Background(), f, p)
		it := item(t, r, "check.spf")
		if it.Status != c.want || (c.detail != "" && it.Detail != c.detail) {
			t.Errorf("%q on %s: %s %s", c.spf, c.domain, it.Status, it.Detail)
		}
	}
	f := goodDomain()
	f.txt["own.com"] = []string{"google-site-verification=abc"}
	expect(t, CheckDomain(context.Background(), f, params()), "check.spf", StatusFail, "check.spf.missing")
}

func TestCheckDKIMMismatchFail(t *testing.T) {
	f := goodDomain()
	f.txt["mb1._domainkey.own.com"] = []string{"v=DKIM1; k=rsa; p=OTHERKEY"}
	expect(t, CheckDomain(context.Background(), f, params()), "check.dkim", StatusFail, "check.dkim.mismatch")
	delete(f.txt, "mb1._domainkey.own.com")
	expect(t, CheckDomain(context.Background(), f, params()), "check.dkim", StatusFail, "check.dkim.missing")
	// One record split into its strings by a resolver that does not join them.
	f.txt["mb1._domainkey.own.com"] = []string{"v=DKIM1; k=rsa; p=" + pub[:10], pub[10:]}
	expect(t, CheckDomain(context.Background(), f, params()), "check.dkim", StatusOK, "")
	p := params()
	p.DKIMSelector, p.DKIMPublicB64 = "", ""
	expect(t, CheckDomain(context.Background(), f, p), "check.dkim", StatusFail, "check.dkim.no_key")
}

func TestCheckDMARCNoneWarn(t *testing.T) {
	f := goodDomain()
	f.txt["_dmarc.own.com"] = []string{"v=DMARC1; p=none"}
	expect(t, CheckDomain(context.Background(), f, params()), "check.dmarc", StatusWarn, "check.dmarc.none")
	delete(f.txt, "_dmarc.own.com")
	expect(t, CheckDomain(context.Background(), f, params()), "check.dmarc", StatusWarn, "check.dmarc.missing")
	f.txt["_dmarc.own.com"] = []string{"v=DMARC1; p=reject", "v=DMARC1; p=none"}
	expect(t, CheckDomain(context.Background(), f, params()), "check.dmarc", StatusWarn, "check.dmarc.multiple")
}

func TestCheckAutoconfig(t *testing.T) {
	f := goodDomain()
	delete(f.cname, "autodiscover.own.com")
	r := CheckDomain(context.Background(), f, params())
	expect(t, r, "check.autoconfig", StatusWarn, "check.autoconfig.missing")
	if item(t, r, "check.autoconfig").Arg != "autodiscover.own.com" {
		t.Fatalf("arg: %+v", item(t, r, "check.autoconfig"))
	}
	// An A record instead of a CNAME is fine as long as the name resolves.
	f.host["autodiscover.own.com"] = []string{ip4}
	expect(t, CheckDomain(context.Background(), f, params()), "check.autoconfig", StatusOK, "")
}

// errOn fails lookups of one name with a resolver error.
type errOn struct {
	*fakeResolver
	name string
}

func (e errOn) LookupCNAME(ctx context.Context, n string) (string, error) {
	if n == e.name {
		return "", &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return e.fakeResolver.LookupCNAME(ctx, n)
}

func (e errOn) LookupHost(ctx context.Context, n string) ([]string, error) {
	if n == e.name {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return e.fakeResolver.LookupHost(ctx, n)
}

func TestCheckAutoconfigLookupError(t *testing.T) {
	f := goodDomain()
	delete(f.cname, "autoconfig.own.com")
	r := CheckDomain(context.Background(), errOn{f, "autoconfig.own.com"}, params())
	expect(t, r, "check.autoconfig", StatusWarn, "check.lookup_error")
}

func TestCheckLookupErrorWarns(t *testing.T) {
	f := goodDomain()
	f.err = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	r := CheckDomain(context.Background(), f, params())
	for _, it := range r.Items {
		if it.Key == "check.dkim" || it.Key == "check.mx" || it.Key == "check.spf" {
			if it.Status != StatusWarn || it.Detail != "check.lookup_error" {
				t.Fatalf("%s on timeout: %+v", it.Key, it)
			}
		}
	}
}

type fakeDialer struct {
	err   error
	addr  string
	conns int
}

type nopConn struct {
	net.Conn
	closed *bool
}

func (c nopConn) Close() error { *c.closed = true; return nil }

func (d *fakeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.addr = addr
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("no deadline")
	}
	if d.err != nil {
		return nil, d.err
	}
	d.conns++
	closed := false
	lastClosed = &closed
	return nopConn{closed: &closed}, nil
}

var lastClosed *bool

func goodServer() *fakeResolver {
	return &fakeResolver{
		host: map[string][]string{host: {ip4, ip6}},
		addr: map[string][]string{ip4: {"Mail.Example.Net."}, ip6: {"other.example.", host}},
	}
}

func TestCheckServerAllOK(t *testing.T) {
	d := &fakeDialer{}
	r := CheckServer(context.Background(), goodServer(), d, host, []string{ip4, ip6})
	for _, k := range []string{"check.host_a", "check.ptr", "check.not_proxied", "check.port25_out"} {
		expect(t, r, k, StatusOK, "")
	}
	if d.addr != "gmail-smtp-in.l.google.com:25" || lastClosed == nil || !*lastClosed {
		t.Fatalf("dial %q closed=%v", d.addr, lastClosed)
	}
}

func TestCheckHostAMismatch(t *testing.T) {
	f := goodServer()
	f.host[host] = []string{"192.0.2.50"}
	r := CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4})
	expect(t, r, "check.host_a", StatusFail, "check.host_a.mismatch")
	// An AAAA that is not in the settings: a warning, never "delete it".
	f.host[host] = []string{ip4, ip6}
	r = CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4})
	expect(t, r, "check.host_a", StatusWarn, "check.host_a.extra")
	if it := item(t, r, "check.host_a"); it.Arg != ip6 {
		t.Fatalf("extra arg: %+v", it)
	}
	// An expected address absent, nothing foreign.
	f.host[host] = []string{ip4}
	r = CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4, ip6})
	expect(t, r, "check.host_a", StatusFail, "check.host_a.missing_ip")
	if it := item(t, r, "check.host_a"); it.Arg != ip6 {
		t.Fatalf("missing arg: %+v", it)
	}
	delete(f.host, host)
	r = CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4})
	expect(t, r, "check.host_a", StatusFail, "check.host_a.missing")
	r = CheckServer(context.Background(), goodServer(), &fakeDialer{}, host, nil)
	expect(t, r, "check.host_a", StatusWarn, "check.no_public_ip")
}

func TestCheckPTRMismatchFail(t *testing.T) {
	f := goodServer()
	f.addr[ip4] = []string{"vps-123.provider.example."}
	r := CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4, ip6})
	expect(t, r, "check.ptr", StatusFail, "check.ptr.wrong")
	if !strings.Contains(item(t, r, "check.ptr").Found, "vps-123.provider.example") {
		t.Fatalf("found: %+v", item(t, r, "check.ptr"))
	}
	delete(f.addr, ip4)
	expect(t, CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4}), "check.ptr", StatusFail, "check.ptr.wrong")
}

func TestCheckProxiedFail(t *testing.T) {
	f := goodServer()
	f.host[host] = []string{"104.16.0.1"}
	expect(t, CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4}), "check.not_proxied", StatusFail, "check.not_proxied.proxied")
	f.host[host] = []string{"2606:4700::6810:1"}
	expect(t, CheckServer(context.Background(), f, &fakeDialer{}, host, []string{ip4}), "check.not_proxied", StatusFail, "check.not_proxied.proxied")
}

func TestPort25Unreachable(t *testing.T) {
	d := &fakeDialer{err: errors.New("connection timed out")}
	r := CheckServer(context.Background(), goodServer(), d, host, []string{ip4, ip6})
	expect(t, r, "check.port25_out", StatusWarn, "check.port25_out.blocked")
}

func TestReportWorst(t *testing.T) {
	r := Report{}
	if r.Worst() != StatusOK {
		t.Fatal("empty report")
	}
	r.Items = []Item{{Status: StatusOK}, {Status: StatusWarn}}
	if r.Worst() != StatusWarn {
		t.Fatal("warn")
	}
	r.Items = append(r.Items, Item{Status: StatusFail}, Item{Status: StatusWarn})
	if r.Worst() != StatusFail {
		t.Fatal("fail")
	}
}

func TestReportJSONRoundTrip(t *testing.T) {
	r := Report{Items: []Item{{Key: "check.mx", Status: StatusWarn, Detail: "check.mx.other", Arg: host, Found: "a, b"}},
		CheckedAt: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var got Report
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !got.CheckedAt.Equal(r.CheckedAt) || len(got.Items) != 1 || got.Items[0] != r.Items[0] {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestNewResolver(t *testing.T) {
	if NewResolver("") != Resolver(net.DefaultResolver) {
		t.Fatal("empty server must use the system resolver")
	}
	r, ok := NewResolver("1.1.1.1").(*net.Resolver)
	if !ok || !r.PreferGo || r.Dial == nil {
		t.Fatalf("custom resolver: %+v", r)
	}
}

func TestCloudflareRanges(t *testing.T) {
	for ip, want := range map[string]bool{"104.16.0.1": true, "172.64.1.1": true, ip4: false, "2a06:98c0::1": true, ip6: false} {
		if got := isCloudflare(ip); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestCheckSPFRelayInclude(t *testing.T) {
	p := params()
	p.SPFInclude = "AmazonSES.com"
	f := goodDomain()
	// The wizard's record with the relay include: ok.
	f.txt["own.com"] = []string{"v=spf1 mx include:amazonses.com -all"}
	expect(t, CheckDomain(context.Background(), f, p), "check.spf", StatusOK, "check.spf.ok_relay")
	// Mail leaves through the relay: our own server need not be covered.
	f.txt["own.com"] = []string{"v=spf1 +include:amazonses.com -all"}
	expect(t, CheckDomain(context.Background(), f, p), "check.spf", StatusOK, "check.spf.ok_relay")
	// Include after "-all" does not count; missing include fails.
	for _, rec := range []string{"v=spf1 mx -all", "v=spf1 mx -all include:amazonses.com", "v=spf1 mx include:other.com -all"} {
		f.txt["own.com"] = []string{rec}
		r := CheckDomain(context.Background(), f, p)
		expect(t, r, "check.spf", StatusFail, "check.spf.include_missing")
		if it := item(t, r, "check.spf"); it.Arg != "amazonses.com" {
			t.Fatalf("%q: arg %q", rec, it.Arg)
		}
	}
	// A failed lookup while evaluating the record stays a warning: the
	// include does not hide it.
	f.txt["own.com"] = []string{"v=spf1 mx include:amazonses.com -all"}
	f.mx = map[string][]*net.MX{}
	lf := &lookupFailMX{fakeResolver: f}
	expect(t, CheckDomain(context.Background(), lf, p), "check.spf", StatusWarn, lookupError)
	f = goodDomain()
	// +all stays a warning even with the include.
	f.txt["own.com"] = []string{"v=spf1 include:amazonses.com +all"}
	expect(t, CheckDomain(context.Background(), f, p), "check.spf", StatusWarn, "check.spf.plus_all")
}

// lookupFailMX fails every MX lookup (a SERVFAIL, not NXDOMAIN).
type lookupFailMX struct{ *fakeResolver }

func (l *lookupFailMX) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
}
