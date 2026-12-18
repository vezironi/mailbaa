package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/dnscheck"
	"mailbaa/internal/i18n"
)

// fakeDNS is a map-backed dnscheck.Resolver; a missing name is NXDOMAIN.
// The zero value answers NXDOMAIN to everything, so tests never touch the
// network.
type fakeDNS struct {
	mx    map[string][]*net.MX
	txt   map[string][]string
	host  map[string][]string
	addr  map[string][]string
	cname map[string]string
}

func nx(name string) error { return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true} }

func (f *fakeDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if v, ok := f.mx[n]; ok {
		return v, nil
	}
	return nil, nx(n)
}
func (f *fakeDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, nx(n)
}
func (f *fakeDNS) LookupHost(_ context.Context, n string) ([]string, error) {
	if v, ok := f.host[n]; ok {
		return v, nil
	}
	return nil, nx(n)
}
func (f *fakeDNS) LookupAddr(_ context.Context, a string) ([]string, error) {
	if v, ok := f.addr[a]; ok {
		return v, nil
	}
	return nil, nx(a)
}
func (f *fakeDNS) LookupCNAME(_ context.Context, n string) (string, error) {
	if v, ok := f.cname[n]; ok {
		return v, nil
	}
	return "", nx(n)
}

// noDial is a dnscheck.Dialer that always fails.
type noDial struct{}

func (noDial) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("offline test")
}

// goodOwnDNS answers like a correctly set up own.com (DKIM key PUBKEYOWN).
func goodOwnDNS() *fakeDNS {
	return &fakeDNS{
		mx: map[string][]*net.MX{"own.com": {{Host: testHost + ".", Pref: 10}}},
		txt: map[string][]string{
			"own.com":                {"v=spf1 mx -all"},
			"mb1._domainkey.own.com": {"v=DKIM1; k=rsa; p=PUBKEYOWN"},
			"_dmarc.own.com":         {"v=DMARC1; p=quarantine"},
		},
		cname: map[string]string{"autoconfig.own.com": testHost, "autodiscover.own.com": testHost},
		host:  map[string][]string{testHost: {"203.0.113.9"}},
		addr:  map[string][]string{"203.0.113.9": {testHost + "."}},
	}
}

func newCheckEnv(t *testing.T, dns *fakeDNS) *dnsEnv {
	t.Helper()
	e := newDNSEnv(t)
	e.h = New(Config{DB: e.db, PanelDB: e.pdb, DKIMDir: e.dkim, Now: e.clock.Now, SecretKey: e.key,
		NewCF: e.cf.provider, Log: e.logs, Resolver: dns, Dialer: noDial{}})
	return e
}

var badgeRe = regexp.MustCompile(`badge badge-(ok|warn|fail|none)`)

func TestDomainCheckSavedAndShown(t *testing.T) {
	dns := goodOwnDNS()
	dns.txt["_dmarc.own.com"] = []string{"v=DMARC1; p=none"}
	e := newCheckEnv(t, dns)
	s := e.loginAs("admin")

	home := expectStatus(t, e.get("/", s.c), 200, "home before")
	if strings.Count(home, tr("check.status.none")) != 2 {
		t.Fatalf("unchecked domains not marked:\n%s", home)
	}
	res := e.post(s, fmt.Sprintf("/domains/%d/dns/check", e.own.ID), nil)
	expectStatus(t, res, http.StatusSeeOther, "check")
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, fmt.Sprintf("/domains/%d", e.own.ID)) {
		t.Fatalf("redirect to %q", loc)
	}
	rep, ok, err := e.st.LastDNSCheck(e.own.ID)
	if err != nil || !ok {
		t.Fatalf("not saved: %v %v", ok, err)
	}
	if rep.Worst() != dnscheck.StatusWarn || !rep.CheckedAt.Equal(e.clock.Now()) {
		t.Fatalf("report: %+v", rep)
	}

	page := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), s.c), 200, "domain page")
	for _, want := range []string{tr("check.mx"), tr("check.mx.ok"), tr("check.dmarc.none"), tr("check.status.warn"), "2026-12-18 10:00"} {
		if !strings.Contains(page, want) {
			t.Fatalf("domain page lacks %q:\n%s", want, page)
		}
	}
	home = expectStatus(t, e.get("/", s.c), 200, "home after")
	if !strings.Contains(home, tr("check.status.warn")) || strings.Count(home, tr("check.status.none")) != 1 {
		t.Fatalf("home badges:\n%s", home)
	}
	if got := badgeRe.FindAllStringSubmatch(home, -1); len(got) != 2 {
		t.Fatalf("badges: %v", got)
	}

	// A failing item says what to do.
	delete(dns.mx, "own.com")
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/dns/check", e.own.ID), nil), http.StatusSeeOther, "check 2")
	page = expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), s.c), 200, "domain page 2")
	if !strings.Contains(page, tr("check.mx.missing", testHost)) || !strings.Contains(page, tr("check.status.fail")) {
		t.Fatalf("missing MX not explained:\n%s", page)
	}
}

func TestDomainAdminCheckOtherDomain404(t *testing.T) {
	e := newCheckEnv(t, goodOwnDNS())
	d := e.loginAs("dadmin")
	expectStatus(t, e.post(d, fmt.Sprintf("/domains/%d/dns/check", e.other.ID), nil), 404, "other domain")
	expectStatus(t, e.post(d, "/domains/9999/dns/check", nil), 404, "missing domain")
	if _, ok, _ := e.st.LastDNSCheck(e.other.ID); ok {
		t.Fatal("out-of-scope check stored")
	}
	expectStatus(t, e.post(d, fmt.Sprintf("/domains/%d/dns/check", e.own.ID), nil), http.StatusSeeOther, "own domain")
	if _, ok, _ := e.st.LastDNSCheck(e.own.ID); !ok {
		t.Fatal("own check not stored")
	}
	home := expectStatus(t, e.get("/", d.c), 200, "home")
	if strings.Contains(home, "other.com") {
		t.Fatal("other domain listed")
	}
}

func TestDomainCheckNeedsHostname(t *testing.T) {
	e := newCheckEnv(t, goodOwnDNS())
	if _, err := e.pdb.Exec(`DELETE FROM settings WHERE key='hostname'`); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	page := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/dns/check", e.own.ID), nil), http.StatusUnprocessableEntity, "no hostname")
	if !strings.Contains(page, tr("dns.hostname_missing")) {
		t.Fatalf("no hostname message:\n%s", page)
	}
}

func TestServerCheckSuperOnly(t *testing.T) {
	dns := goodOwnDNS()
	dns.addr["203.0.113.9"] = []string{"vps-1.provider.example."}
	e := newCheckEnv(t, dns)
	d := e.loginAs("dadmin")
	expectStatus(t, e.post(d, "/settings/dns/check", nil), 403, "domain admin")
	if _, ok, _ := e.st.LastServerDNSCheck(); ok {
		t.Fatal("domain admin ran the server check")
	}
	s := e.loginAs("admin")
	expectStatus(t, e.post(s, "/settings", url.Values{"public_ipv4": {"203.0.113.9"}}), http.StatusSeeOther, "save ip")
	expectStatus(t, e.post(s, "/settings/dns/check", nil), http.StatusSeeOther, "super")
	rep, ok, err := e.st.LastServerDNSCheck()
	if err != nil || !ok || rep.Worst() != dnscheck.StatusFail {
		t.Fatalf("server report: %+v %v %v", rep, ok, err)
	}
	page := expectStatus(t, e.get("/settings", s.c), 200, "settings")
	for _, want := range []string{tr("check.ptr.wrong", testHost), "vps-1.provider.example", tr("check.port25_out.blocked"), tr("check.host_a.ok"), tr("check.not_proxied.ok")} {
		if !strings.Contains(page, want) {
			t.Fatalf("settings lacks %q:\n%s", want, page)
		}
	}
}

func TestApplyRunsDomainCheck(t *testing.T) {
	e := newCheckEnv(t, goodOwnDNS())
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply")
	for _, want := range []string{tr("check.title"), tr("check.propagation"), tr("check.spf.ok")} {
		if !strings.Contains(page, want) {
			t.Fatalf("result page lacks %q:\n%s", want, page)
		}
	}
	if _, ok, _ := e.st.LastDNSCheck(e.own.ID); !ok {
		t.Fatal("check after apply not stored")
	}
}

func TestPreviewManualOnlyMessage(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 mx -all"))
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:_spf.google.com ~all"))
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply the rest")
	page := e.preview(s, e.ownDNS("/preview"), id)
	if !strings.Contains(page, tr("dns.manual_only")) || strings.Contains(page, tr("dns.no_changes")) {
		t.Fatalf("manual-only state not distinct:\n%s", page)
	}
}

func TestTokenVerify4xxInvalid(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	for _, err := range []error{
		&cloudflare.APIError{Status: 400, Code: 6003},
		&cloudflare.APIError{Status: 400, Code: 6111},
		&cloudflare.APIError{Status: 403, Code: 1000},
	} {
		e.cf.verifyErr = err
		page := expectStatus(t, e.post(s, "/cloudflare/tokens", url.Values{"label": {"x"}, "token": {superToken}}), http.StatusUnprocessableEntity, err.Error())
		if !strings.Contains(page, tr("error.cf_token_invalid")) {
			t.Fatalf("%v: page:\n%s", err, page)
		}
	}
	e.cf.verifyErr = &cloudflare.APIError{Status: 429, Code: 10000}
	expectStatus(t, e.post(s, "/cloudflare/tokens", url.Values{"label": {"x"}, "token": {superToken}}), http.StatusBadGateway, "rate limited")
}

func TestCheckKeysTranslated(t *testing.T) {
	src, err := os.ReadFile("../dnscheck/check.go")
	if err != nil {
		t.Fatal(err)
	}
	keys := regexp.MustCompile(`"(check\.[a-z0-9_.]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(keys) < 30 {
		t.Fatalf("found only %d keys", len(keys))
	}
	keys = append(keys, []string{"", "check.status.ok"}, []string{"", "check.status.warn"}, []string{"", "check.status.fail"},
		[]string{"", "check.status.none"}, []string{"", "check.result.ok"}, []string{"", "check.result.warn"}, []string{"", "check.result.fail"})
	for _, k := range keys {
		if i18n.T("tr", k[1]) == k[1] {
			t.Errorf("untranslated: %s", k[1])
		}
	}
}

func TestApplySkipsCheckWithoutTimeBudget(t *testing.T) {
	e := newCheckEnv(t, goodOwnDNS())
	e.h.(*Server).checkMinBudget = time.Hour // more than an apply ever has
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply")
	if !strings.Contains(page, tr("check.skipped")) || strings.Contains(page, tr("check.propagation")) {
		t.Fatalf("skip not shown:\n%s", page)
	}
	if _, ok, _ := e.st.LastDNSCheck(e.own.ID); ok {
		t.Fatal("check ran without budget")
	}
}

func TestCheckAlreadyRunningNotice(t *testing.T) {
	e := newCheckEnv(t, goodOwnDNS())
	srv := e.h.(*Server)
	s := e.loginAs("admin")

	unlock, _ := srv.lockApply(fmt.Sprintf("check:%d", e.own.ID))
	res := e.post(s, fmt.Sprintf("/domains/%d/dns/check", e.own.ID), nil)
	expectStatus(t, res, http.StatusSeeOther, "busy domain")
	loc := res.Header.Get("Location")
	if !strings.Contains(loc, "warn=check_running") {
		t.Fatalf("redirect %q", loc)
	}
	unlock()
	if _, ok, _ := e.st.LastDNSCheck(e.own.ID); ok {
		t.Fatal("ran while busy")
	}
	// Browsers do not send the fragment.
	page := expectStatus(t, e.get(strings.Split(loc, "#")[0], s.c), 200, "domain page")
	if !strings.Contains(page, tr("check.running")) {
		t.Fatalf("no notice:\n%s", page)
	}

	unlock, _ = srv.lockApply("check:server")
	res = e.post(s, "/settings/dns/check", nil)
	expectStatus(t, res, http.StatusSeeOther, "busy server")
	unlock()
	page = expectStatus(t, e.get(strings.Split(res.Header.Get("Location"), "#")[0], s.c), 200, "settings")
	if !strings.Contains(page, tr("check.running")) {
		t.Fatalf("no notice on settings:\n%s", page)
	}
}
