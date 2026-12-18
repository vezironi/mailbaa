package web

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/dkim"
	"mailbaa/internal/store"
)

// DeleteRecord makes fakeCF usable by the DKIM cleanup (the wizard's
// dnsProvider has no delete).
func (f *fakeCF) DeleteRecord(ctx context.Context, zoneID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.write(); err != nil {
		return err
	}
	for i, r := range f.recs[zoneID] {
		if r.ID == id {
			f.deletes = append(f.deletes, r)
			f.recs[zoneID] = append(f.recs[zoneID][:i:i], f.recs[zoneID][i+1:]...)
			return nil
		}
	}
	return &cloudflare.APIError{Status: 404, Code: 81044}
}

func (e *dnsEnv) dkimPost(s session, id int64, action string, f url.Values) *http.Response {
	return e.post(s, fmt.Sprintf("/domains/%d/dkim/%s", id, action), f)
}

func (e *dnsEnv) selectorsMap() string {
	b, err := os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *dnsEnv) state(sel string) string {
	var st string
	if err := e.pdb.QueryRow(`SELECT state FROM dkim_keys WHERE domain_id=? AND selector=?`, e.own.ID, sel).Scan(&st); err != nil {
		e.t.Fatalf("state of %s: %v", sel, err)
	}
	return st
}

func TestRotateShowsPendingAndPreview(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("dadmin")
	if err := dkim.WriteFiles(e.dkim, e.st); err != nil {
		t.Fatal(err)
	}
	before := e.selectorsMap()

	res := e.dkimPost(s, e.own.ID, "rotate", nil)
	expectStatus(t, res, http.StatusSeeOther, "rotate")
	sel, pub, ok, err := e.st.PendingDKIMKey(e.own.ID)
	if err != nil || !ok || sel != "mb20261218" {
		t.Fatalf("pending = %q %v %v", sel, ok, err)
	}
	if e.selectorsMap() != before {
		t.Fatal("selectors.map changed by rotate")
	}
	page := expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "domain page")
	for _, want := range []string{sel + "._domainkey.own.com", dkim.TXTValue(pub), tr("dkim.activate"), "mb1._domainkey.own.com"} {
		if !strings.Contains(html.UnescapeString(page), html.UnescapeString(want)) {
			t.Fatalf("domain page lacks %q:\n%s", want, page)
		}
	}

	// The wizard creates the pending record and keeps the active one.
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "mb1._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBKEYOWN"))
	tok := e.addToken(s, "Benim", ownToken)
	prev := e.preview(s, e.ownDNS("/preview"), tok)
	if !strings.Contains(prev, sel+"._domainkey.own.com") || !strings.Contains(prev, tr("dns.purpose.dkim_pending")) {
		t.Fatalf("preview lacks the pending record:\n%s", prev)
	}
	res = e.apply(s, e.ownDNS("/apply"), tok, planHash(t, prev), nil)
	expectStatus(t, res, 200, "apply")
	if got := e.cf.find("z-own", "TXT", sel+"._domainkey.own.com"); len(got) != 1 || got[0].Content != dkim.TXTValue(pub) {
		t.Fatalf("pending record not created: %+v", got)
	}
	if got := e.cf.find("z-own", "TXT", "mb1._domainkey.own.com"); len(got) != 1 || got[0].Content != "v=DKIM1; k=rsa; p=PUBKEYOWN" {
		t.Fatalf("active record touched: %+v", got)
	}

	// Rotating again keeps the same pending key.
	expectStatus(t, e.dkimPost(s, e.own.ID, "rotate", nil), http.StatusSeeOther, "rotate again")
	if sel2, pub2, _, _ := e.st.PendingDKIMKey(e.own.ID); sel2 != sel || pub2 != pub {
		t.Fatal("second rotate replaced the pending key")
	}
}

func TestActivateRequiresPublished(t *testing.T) {
	dns := goodOwnDNS()
	e := newCheckEnv(t, dns)
	if err := e.st.CreateDomainAlias("own.org", e.own.ID); err != nil {
		t.Fatal(err)
	}
	if err := dkim.WriteFiles(e.dkim, e.st); err != nil {
		t.Fatal(err)
	}
	before := e.selectorsMap()
	s := e.loginAs("dadmin")
	expectStatus(t, e.dkimPost(s, e.own.ID, "rotate", nil), http.StatusSeeOther, "rotate")
	sel, pub, _, _ := e.st.PendingDKIMKey(e.own.ID)

	// Not in DNS: 422, nothing changes.
	page := expectStatus(t, e.dkimPost(s, e.own.ID, "activate", nil), http.StatusUnprocessableEntity, "activate unpublished")
	if !strings.Contains(page, tr("dkim.error.not_published", sel+"._domainkey.own.com")) {
		t.Fatalf("no not_published error:\n%s", page)
	}
	if e.state(sel) != "pending" || e.state("mb1") != "active" || e.selectorsMap() != before {
		t.Fatal("state changed by a refused activation")
	}
	// A different key at the name is not "published".
	dns.txt[sel+"._domainkey.own.com"] = []string{"v=DKIM1; k=rsa; p=SOMETHINGELSE"}
	expectStatus(t, e.dkimPost(s, e.own.ID, "activate", nil), http.StatusUnprocessableEntity, "activate mismatch")

	// Published on the domain (split strings, spaces in p=). The alias
	// has no DKIM record for the old key either, so it does not block.
	half := len(pub) / 2
	dns.txt[sel+"._domainkey.own.com"] = []string{"v=DKIM1; k=rsa; p=" + pub[:half], " " + pub[half:]}
	// But once the alias publishes the old key, it must publish the new one too.
	dns.txt["mb1._domainkey.own.org"] = []string{"v=DKIM1; k=rsa; p=PUBKEYOWN"}
	page = expectStatus(t, e.dkimPost(s, e.own.ID, "activate", nil), http.StatusUnprocessableEntity, "activate alias missing")
	if !strings.Contains(page, tr("dkim.error.not_published", sel+"._domainkey.own.org")) {
		t.Fatalf("alias not named:\n%s", page)
	}
	if e.state(sel) != "pending" {
		t.Fatal("activated without the alias record")
	}
	dns.txt[sel+"._domainkey.own.org"] = []string{dkim.TXTValue(pub)}

	res := e.dkimPost(s, e.own.ID, "activate", nil)
	expectStatus(t, res, http.StatusSeeOther, "activate published")
	if e.state(sel) != "active" || e.state("mb1") != "retired" {
		t.Fatalf("states: %s %s", e.state(sel), e.state("mb1"))
	}
	want := "own.com " + sel + "\nown.org " + sel + "\n"
	if m := e.selectorsMap(); !strings.Contains(m, want) || strings.Contains(m, "own.com mb1") {
		t.Fatalf("selectors.map = %q", m)
	}
	// Nothing pending any more: activate is a 422.
	expectStatus(t, e.dkimPost(s, e.own.ID, "activate", nil), http.StatusUnprocessableEntity, "activate twice")
}

func TestActivateWriteFailureKeepsState(t *testing.T) {
	dns := goodOwnDNS()
	e := newCheckEnv(t, dns)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.h = New(Config{DB: e.db, PanelDB: e.pdb, DKIMDir: filepath.Join(blocker, "dkim"), Now: e.clock.Now, SecretKey: e.key,
		NewCF: e.cf.provider, Log: e.logs, Resolver: dns, Dialer: noDial{}})
	s := e.loginAs("admin")
	expectStatus(t, e.dkimPost(s, e.own.ID, "rotate", nil), http.StatusSeeOther, "rotate")
	sel, pub, _, _ := e.st.PendingDKIMKey(e.own.ID)
	dns.txt[sel+"._domainkey.own.com"] = []string{dkim.TXTValue(pub)}
	res := e.dkimPost(s, e.own.ID, "activate", nil)
	expectStatus(t, res, http.StatusSeeOther, "activate")
	if loc := res.Header.Get("Location"); !strings.Contains(loc, "warn=dkim") {
		t.Fatalf("no warning on write failure: %q", loc)
	}
	if e.state(sel) != "active" {
		t.Fatal("DB state rolled back")
	}
}

// retire inserts a retired key of own.com retired age ago.
func (e *dnsEnv) retire(sel, pub string, age time.Duration) {
	e.t.Helper()
	at := e.clock.Now().Add(-age).UTC().Format(time.RFC3339)
	if _, err := e.pdb.Exec(`INSERT INTO dkim_keys(domain_id, selector, private_pem, public_b64, state, activated_at, retired_at)
		VALUES(?,?,'priv',?,'retired',?,?)`, e.own.ID, sel, pub, at, at); err != nil {
		e.t.Fatal(err)
	}
}

func TestCleanupOnlyOldRetired(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.zones["own.org"] = "z-org"
	if err := e.st.CreateDomainAlias("own.org", e.own.ID); err != nil {
		t.Fatal(err)
	}
	e.retire("mbold8", "PUBOLD8", 8*24*time.Hour)
	e.retire("mbold6", "PUBOLD6", 6*24*time.Hour)
	if err := e.st.AddPendingDKIMKey(e.own.ID, "mbpend", "priv", "PUBPEND"); err != nil {
		t.Fatal(err)
	}
	txt := func(z, name, content string) cloudflare.Record {
		return e.cf.seed(z, cloudflare.NewRecord("TXT", name, content))
	}
	old8 := txt("z-own", "mbold8._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBOLD8")
	old8alias := txt("z-org", "mbold8._domainkey.own.org", `"v=DKIM1; k=rsa; p=PUB" "OLD8"`)
	keep := []cloudflare.Record{
		txt("z-own", "mbold8._domainkey.own.com", "v=DKIM1; k=rsa; p=FOREIGNKEY"), // same name, not our key
		txt("z-own", "mbold8._domainkey.own.com", "some verification token"),      // not DKIM at all
		txt("z-own", "mbold6._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBOLD6"),    // retired < 7 days
		txt("z-own", "mb1._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBKEYOWN"),     // active
		txt("z-own", "mbpend._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBPEND"),    // pending
		txt("z-own", "x.mbold8._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBOLD8"),  // other name
		txt("z-own", "own.com", "v=DKIM1; k=rsa; p=PUBOLD8"),                      // other name
		txt("z-other", "mbold8._domainkey.other.com", "v=DKIM1; k=rsa; p=PUBOLD8"),
	}

	s := e.loginAs("dadmin")
	page := expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "domain page")
	if !strings.Contains(page, tr("dkim.retired_note")) || !strings.Contains(page, "mbold8._domainkey.own.com") || !strings.Contains(page, "mbold8._domainkey.own.org") {
		t.Fatalf("no cleanup note for the old selector:\n%s", page)
	}
	if strings.Contains(page, "mbold6._domainkey") {
		t.Fatalf("cleanup offered for a 6 day old selector:\n%s", page)
	}

	// Without a token, or with someone else's token: 404, nothing deleted.
	superTok := e.addToken(e.loginAs("admin"), "Süper", superToken)
	expectStatus(t, e.dkimPost(s, e.own.ID, "cleanup", nil), http.StatusNotFound, "cleanup without token")
	expectStatus(t, e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(superTok, 10)}}), http.StatusNotFound, "cleanup with foreign token")
	if len(e.cf.deletes) != 0 {
		t.Fatal("deleted without a usable token")
	}

	tok := e.addToken(s, "Benim", ownToken)
	res := e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(tok, 10)}})
	expectStatus(t, res, http.StatusSeeOther, "cleanup")
	if loc := res.Header.Get("Location"); !strings.Contains(loc, "warn=dkim_cleaned") {
		t.Fatalf("redirect %q", loc)
	}
	got := map[string]bool{}
	for _, d := range e.cf.deletes {
		got[d.ID] = true
	}
	if len(e.cf.deletes) != 2 || !got[old8.ID] || !got[old8alias.ID] {
		t.Fatalf("deleted %+v, want only %s and %s", e.cf.deletes, old8.ID, old8alias.ID)
	}
	for _, k := range keep {
		if got[k.ID] {
			t.Fatalf("deleted a record that is not ours: %+v", k)
		}
	}
	if e.cf.tokens[len(e.cf.tokens)-1] != ownToken {
		t.Fatal("cleanup did not use the chosen token")
	}
	if !strings.Contains(e.logs.String(), "name=mbold8._domainkey.own.com action=delete result=ok") {
		t.Fatalf("delete not logged:\n%s", e.logs.String())
	}
	if e.state("mbold8") != "retired" || e.state("mb1") != "active" || e.state("mbpend") != "pending" {
		t.Fatal("cleanup changed key states")
	}

	// Run again: nothing left to delete.
	res = e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(tok, 10)}})
	expectStatus(t, res, http.StatusSeeOther, "cleanup again")
	if len(e.cf.deletes) != 2 || !strings.Contains(res.Header.Get("Location"), "warn=dkim_cleanup_none") {
		t.Fatalf("second cleanup: %d deletes, %q", len(e.cf.deletes), res.Header.Get("Location"))
	}
}

func TestDomainAdminRotateOtherDomain404(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("dadmin")
	tok := e.addToken(s, "Benim", ownToken)
	e.cf.seed("z-other", cloudflare.NewRecord("TXT", "mbx._domainkey.other.com", "v=DKIM1; k=rsa; p=PUBX"))
	for _, action := range []string{"rotate", "activate", "cleanup"} {
		res := e.dkimPost(s, e.other.ID, action, url.Values{"token_id": {strconv.FormatInt(tok, 10)}})
		expectStatus(t, res, http.StatusNotFound, action+" other domain")
	}
	if _, _, ok, _ := e.st.PendingDKIMKey(e.other.ID); ok {
		t.Fatal("pending key created for another domain")
	}
	if len(e.cf.deletes) != 0 {
		t.Fatal("deleted on another domain")
	}
	// GET is not a route for these.
	res := e.get(fmt.Sprintf("/domains/%d/dkim/rotate", e.own.ID), s.c)
	if res.StatusCode == http.StatusSeeOther || res.StatusCode == 200 {
		t.Fatalf("GET rotate = %d", res.StatusCode)
	}
	// Missing CSRF is refused.
	f := url.Values{}
	req := e.post(session{c: s.c, csrf: "wrong"}, fmt.Sprintf("/domains/%d/dkim/rotate", e.own.ID), f)
	if req.StatusCode != http.StatusForbidden {
		t.Fatalf("rotate without CSRF = %d", req.StatusCode)
	}
}

// errDNS wraps fakeDNS and fails TXT lookups of the listed names with a
// temporary (non-NXDOMAIN) error.
type errDNS struct {
	*fakeDNS
	fail map[string]bool
}

func (f *errDNS) LookupTXT(ctx context.Context, n string) ([]string, error) {
	if f.fail[n] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	return f.fakeDNS.LookupTXT(ctx, n)
}

func TestActivateRefusedOnLookupError(t *testing.T) {
	for _, tc := range []struct{ name, failing string }{
		{"alias old record", "mb1._domainkey.own.org"},
		{"domain pending record", "PENDING._domainkey.own.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := &errDNS{fakeDNS: goodOwnDNS(), fail: map[string]bool{}}
			e := newDNSEnv(t)
			e.h = New(Config{DB: e.db, PanelDB: e.pdb, DKIMDir: e.dkim, Now: e.clock.Now, SecretKey: e.key,
				NewCF: e.cf.provider, Log: e.logs, Resolver: dns, Dialer: noDial{}})
			if err := e.st.CreateDomainAlias("own.org", e.own.ID); err != nil {
				t.Fatal(err)
			}
			if err := dkim.WriteFiles(e.dkim, e.st); err != nil {
				t.Fatal(err)
			}
			before := e.selectorsMap()
			s := e.loginAs("dadmin")
			expectStatus(t, e.dkimPost(s, e.own.ID, "rotate", nil), http.StatusSeeOther, "rotate")
			sel, pub, _, _ := e.st.PendingDKIMKey(e.own.ID)
			// Everything published except what fails to resolve.
			dns.txt[sel+"._domainkey.own.com"] = []string{dkim.TXTValue(pub)}
			dns.txt[sel+"._domainkey.own.org"] = []string{dkim.TXTValue(pub)}
			dns.fail[strings.Replace(tc.failing, "PENDING", sel, 1)] = true
			page := expectStatus(t, e.dkimPost(s, e.own.ID, "activate", nil), http.StatusUnprocessableEntity, "activate")
			if !strings.Contains(page, tr("dkim.error.lookup_failed")) {
				t.Fatalf("no lookup_failed error:\n%s", page)
			}
			if e.state(sel) != "pending" || e.state("mb1") != "active" || e.selectorsMap() != before {
				t.Fatal("activated despite a failed lookup")
			}
		})
	}
}

func TestCleanupMarksCleaned(t *testing.T) {
	e := newDNSEnv(t)
	e.retire("mbold8", "PUBOLD8", 8*24*time.Hour)
	e.retire("mbgone", "PUBGONE", 9*24*time.Hour) // no record in Cloudflare
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "mbold8._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBOLD8"))
	s := e.loginAs("dadmin")
	tok := e.addToken(s, "Benim", ownToken)
	// The manual note alone never marks anything.
	expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "page")
	if ret, _ := e.st.RetiredDKIMKeys(e.own.ID); len(ret) != 2 || !ret[0].CleanedAt.IsZero() || !ret[1].CleanedAt.IsZero() {
		t.Fatalf("marked without cleanup: %+v", ret)
	}
	e.cf.writeErr = func(int) error { return &cloudflare.APIError{Status: 403, Code: 10000} }
	expectStatus(t, e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(tok, 10)}}), http.StatusSeeOther, "failed cleanup")
	// mbold8's delete failed: not marked. mbgone had nothing to delete.
	for _, k := range mustRetired(t, e) {
		if k.Selector == "mbold8" && !k.CleanedAt.IsZero() {
			t.Fatalf("marked after a failed delete: %+v", k)
		}
		if k.Selector == "mbgone" && k.CleanedAt.IsZero() {
			t.Fatalf("nothing to delete, yet not marked: %+v", k)
		}
	}
	e.clock.Add(time.Hour)
	e.cf.writeErr = nil
	expectStatus(t, e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(tok, 10)}}), http.StatusSeeOther, "cleanup")
	for _, k := range mustRetired(t, e) {
		if k.CleanedAt.IsZero() || (k.Selector == "mbold8" && !k.CleanedAt.Equal(e.clock.Now())) {
			t.Fatalf("not marked cleaned: %+v", k)
		}
	}
	page := expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "page after")
	if strings.Contains(page, "mbold8._domainkey") || strings.Contains(page, tr("dkim.cleanup")) {
		t.Fatalf("cleanup still offered:\n%s", page)
	}
}

func mustRetired(t *testing.T, e *dnsEnv) []store.DKIMKeyInfo {
	t.Helper()
	ret, err := e.st.RetiredDKIMKeys(e.own.ID)
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

func TestCleanupZoneNotFoundNotMarked(t *testing.T) {
	cleanup := func(e *dnsEnv, s session, tok int64) string {
		res := e.dkimPost(s, e.own.ID, "cleanup", url.Values{"token_id": {strconv.FormatInt(tok, 10)}})
		expectStatus(t, res, http.StatusSeeOther, "cleanup")
		return res.Header.Get("Location")
	}
	t.Run("no zone in the account", func(t *testing.T) {
		e := newDNSEnv(t)
		delete(e.cf.zones, "own.com") // token of the wrong account
		e.retire("mbold8", "PUBOLD8", 8*24*time.Hour)
		s := e.loginAs("dadmin")
		tok := e.addToken(s, "Benim", ownToken)
		loc := cleanup(e, s, tok)
		if !strings.Contains(loc, "warn=dkim_cleanup_unverified") || !strings.Contains(loc, "nozone=own.com") {
			t.Fatalf("redirect %q", loc)
		}
		if k := mustRetired(t, e); !k[0].CleanedAt.IsZero() {
			t.Fatalf("marked cleaned without a zone: %+v", k)
		}
		// Fragments are a browser matter; the test client would keep them in the query.
		page := expectStatus(t, e.get(strings.Split(loc, "#")[0], s.c), 200, "page")
		for _, want := range []string{tr("dkim.cleanup.unverified"), "own.com", "mbold8._domainkey.own.com", tr("dkim.cleanup")} {
			if !strings.Contains(page, want) {
				t.Fatalf("page lacks %q:\n%s", want, page)
			}
		}
	})
	t.Run("zone only for the domain, not the alias", func(t *testing.T) {
		e := newDNSEnv(t)
		if err := e.st.CreateDomainAlias("own.org", e.own.ID); err != nil { // no own.org zone
			t.Fatal(err)
		}
		e.retire("mbold8", "PUBOLD8", 8*24*time.Hour)
		e.cf.seed("z-own", cloudflare.NewRecord("TXT", "mbold8._domainkey.own.com", "v=DKIM1; k=rsa; p=PUBOLD8"))
		s := e.loginAs("dadmin")
		tok := e.addToken(s, "Benim", ownToken)
		loc := cleanup(e, s, tok)
		if len(e.cf.deletes) != 1 {
			t.Fatalf("deletes = %+v", e.cf.deletes)
		}
		if !strings.Contains(loc, "nozone=own.org") || strings.Contains(loc, "nozone=own.com") {
			t.Fatalf("redirect %q", loc)
		}
		if k := mustRetired(t, e); !k[0].CleanedAt.IsZero() {
			t.Fatalf("marked cleaned with an unchecked alias: %+v", k)
		}
		// Names not of this domain are not echoed.
		page := expectStatus(t, e.get(domainURL(e.own.ID)+"?warn=dkim_cleanup_unverified&nozone=evil.example", s.c), 200, "page")
		if strings.Contains(page, "evil.example") {
			t.Fatal("foreign name echoed")
		}
	})
}
