package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mailbaa/internal/dkim"
	"mailbaa/internal/i18n"
	"mailbaa/internal/store"
)

// scoped is a test fixture: two domains and a domain admin for the first.
type scoped struct {
	*env
	own, other store.Domain
}

func newScoped(t *testing.T) *scoped { t.Helper(); return newScopedWith(t, nil) }

func newScopedWith(t *testing.T, mod func(*Config)) *scoped {
	t.Helper()
	e := newEnvWith(t, mod)
	own, err := e.st.CreateDomain(store.Domain{Name: "own.com", Active: true, MaxMailboxes: 5})
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.st.CreateDomain(store.Domain{Name: "other.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateAdmin("dadmin", "password123", "domain", []int64{own.ID}); err != nil {
		t.Fatal(err)
	}
	return &scoped{env: e, own: own, other: other}
}

// session is a logged-in client: its cookie plus the session CSRF token.
type session struct {
	c    *http.Cookie
	csrf string
}

func (e *env) loginAs(user string) session {
	e.t.Helper()
	res := e.postLogin(user, "password123", "")
	if res.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("login %s: status %d", user, res.StatusCode)
	}
	c := cookie(res, sessionCookie)
	page := e.get("/", c)
	if page.StatusCode != 200 {
		e.t.Fatalf("GET / as %s: %d", user, page.StatusCode)
	}
	return session{c: c, csrf: formCSRF(e.t, body(e.t, page))}
}

func (e *env) post(s session, path string, f url.Values) *http.Response {
	if f == nil {
		f = url.Values{}
	}
	f.Set("csrf", s.csrf)
	req := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(s.c)
	return e.do(req)
}

func mailboxHash(t *testing.T, e *env, id int64) string {
	t.Helper()
	var h string
	if err := e.db.QueryRow(`SELECT password_hash FROM mailboxes WHERE id=?`, id).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

func expectStatus(t *testing.T, res *http.Response, want int, what string) string {
	t.Helper()
	b := body(t, res)
	if res.StatusCode != want {
		t.Fatalf("%s: status %d, want %d; body:\n%s", what, res.StatusCode, want, b)
	}
	return b
}

func TestDomainAdminCannotSeeOtherDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")

	notFound := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.other.ID), s.c), 404, "other domain")
	missing := expectStatus(t, e.get("/domains/99999", s.c), 404, "missing domain")
	if notFound != missing {
		t.Fatalf("out-of-scope and missing responses differ:\n%q\n%q", notFound, missing)
	}
	expectStatus(t, e.get("/domains/abc", s.c), 404, "non-numeric id")
	expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), s.c), 200, "own domain")

	home := expectStatus(t, e.get("/", s.c), 200, "home")
	if !strings.Contains(home, "own.com") || strings.Contains(home, "other.com") {
		t.Fatalf("home must list only own.com:\n%s", home)
	}
}

func TestDomainAdminCannotCreateMailboxInOtherDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	f := url.Values{"local_part": {"x"}, "password": {"password123"}}
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/mailboxes", e.other.ID), f), 404, "create in other")
	mbs, err := e.st.ListMailboxes(e.other.ID)
	if err != nil || len(mbs) != 0 {
		t.Fatalf("mailboxes in other domain: %v, %v", mbs, err)
	}
	// Aliases and domain aliases on the other domain are refused the same way.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/aliases", e.other.ID),
		url.Values{"local_part": {"info"}, "targets": {"a@b.com"}}), 404, "alias in other")
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/domain-aliases", e.other.ID),
		url.Values{"name": {"alias.com"}}), 404, "domain alias for other")
	if as, _ := e.st.ListAliases(e.other.ID); len(as) != 0 {
		t.Fatalf("aliases created: %v", as)
	}
	if das, _ := e.st.ListDomainAliases(e.other.ID); len(das) != 0 {
		t.Fatalf("domain aliases created: %v", das)
	}

	// The own domain works.
	res := e.post(s, fmt.Sprintf("/domains/%d/mailboxes", e.own.ID), f)
	expectStatus(t, res, http.StatusSeeOther, "create in own")
	if mbs, _ := e.st.ListMailboxes(e.own.ID); len(mbs) != 1 || mbs[0].Address != "x@own.com" {
		t.Fatalf("own mailboxes: %v", mbs)
	}
}

func TestDomainAdminCannotEditMailboxByID(t *testing.T) {
	e := newScoped(t)
	m, err := e.st.CreateMailbox(e.other.ID, "victim", "password123", "Victim", 0)
	if err != nil {
		t.Fatal(err)
	}
	before := mailboxHash(t, e.env, m.ID)
	s := e.loginAs("dadmin")
	base := fmt.Sprintf("/mailboxes/%d", m.ID)

	expectStatus(t, e.post(s, base+"/password", url.Values{"password": {"hijacked123"}}), 404, "password")
	if mailboxHash(t, e.env, m.ID) != before {
		t.Fatal("password changed")
	}
	expectStatus(t, e.get(base, s.c), 404, "GET mailbox")
	expectStatus(t, e.post(s, base, url.Values{"display_name": {"x"}, "quota": {"1"}, "active": {"0"}}), 404, "update")
	expectStatus(t, e.post(s, base+"/forwarding", url.Values{"targets": {"evil@x.com"}}), 404, "forwarding")
	expectStatus(t, e.post(s, base+"/delete", nil), 404, "delete")

	got, err := e.st.GetMailbox(m.ID)
	if err != nil || got.DisplayName != "Victim" || !got.Active {
		t.Fatalf("mailbox modified: %+v, %v", got, err)
	}
	if as, _ := e.st.ListAliases(e.other.ID); len(as) != 0 {
		t.Fatalf("forwarding created: %v", as)
	}
	// A missing mailbox id gives the identical answer.
	a := body(t, e.post(s, base+"/password", url.Values{"password": {"hijacked123"}}))
	b := body(t, e.post(s, "/mailboxes/99999/password", url.Values{"password": {"hijacked123"}}))
	if a != b {
		t.Fatalf("responses differ: %q vs %q", a, b)
	}
}

func TestDomainAdminCannotDeleteOtherAliases(t *testing.T) {
	e := newScoped(t)
	a, err := e.st.CreateAlias(e.other.ID, "info@other.com", []string{"x@y.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDomainAlias("other-alias.com", e.other.ID); err != nil {
		t.Fatal(err)
	}
	das, _ := e.st.ListDomainAliases(e.other.ID)
	s := e.loginAs("dadmin")
	expectStatus(t, e.post(s, fmt.Sprintf("/aliases/%d/delete", a.ID), nil), 404, "alias delete")
	expectStatus(t, e.post(s, fmt.Sprintf("/domain-aliases/%d/delete", das[0].ID), nil), 404, "domain alias delete")
	if _, err := e.st.GetAlias(a.ID); err != nil {
		t.Fatalf("alias gone: %v", err)
	}
	if _, err := e.st.GetDomainAlias(das[0].ID); err != nil {
		t.Fatalf("domain alias gone: %v", err)
	}
}

func TestDomainAdminCannotCreateDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	expectStatus(t, e.post(s, "/domains", url.Values{"name": {"new.com"}}), 403, "POST /domains")
	expectStatus(t, e.get("/domains/new", s.c), 403, "GET /domains/new")
	if _, err := e.st.GetDomainByName("new.com"); err == nil {
		t.Fatal("domain created")
	}
}

func TestDomainAdminCannotDeleteDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/delete", e.own.ID), nil), 403, "delete own")
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/delete", e.other.ID), nil), 404, "delete other")
	for _, id := range []int64{e.own.ID, e.other.ID} {
		if _, err := e.st.GetDomain(id); err != nil {
			t.Fatalf("domain %d deleted: %v", id, err)
		}
	}
}

func TestDomainAdminLimitFieldsIgnored(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	f := url.Values{"max_mailboxes": {"999"}, "max_total_quota": {"999"}, "max_mailbox_quota": {"999"},
		"send_limit_per_hour": {"999"}, "active": {"0"}, "default_quota": {"512"}}
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.own.ID), f), http.StatusSeeOther, "update own")
	d, err := e.st.GetDomain(e.own.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.MaxMailboxes != 5 || d.MaxTotalQuota != 0 || d.MaxMailboxQuota != 0 || d.SendLimitPerHour != 0 || !d.Active {
		t.Fatalf("limit fields changed: %+v", d)
	}
	if d.DefaultQuota != 512<<20 {
		t.Fatalf("default quota = %d, want %d", d.DefaultQuota, 512<<20)
	}
	// Updating another domain is 404.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.other.ID), f), 404, "update other")
}

func TestSuperEditsDomainLimits(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	f := url.Values{"max_mailboxes": {"7"}, "max_total_quota": {"2048"}, "max_mailbox_quota": {"1024"},
		"send_limit_per_hour": {"100"}, "active": {"0"}, "default_quota": {"256"}}
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.other.ID), f), http.StatusSeeOther, "update")
	d, _ := e.st.GetDomain(e.other.ID)
	if d.MaxMailboxes != 7 || d.MaxTotalQuota != 2048<<20 || d.MaxMailboxQuota != 1024<<20 ||
		d.SendLimitPerHour != 100 || d.Active || d.DefaultQuota != 256<<20 {
		t.Fatalf("domain = %+v", d)
	}
	bad := url.Values{"max_mailboxes": {"-1"}}
	b := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.other.ID), bad), 422, "negative")
	if !strings.Contains(b, i18n.T("tr", "error.invalid_number")) {
		t.Fatalf("missing message:\n%s", b)
	}
}

func TestSuperCreatesDomainWritesDKIM(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	res := e.post(s, "/domains", url.Values{"name": {"Şirket.com"}, "max_mailboxes": {"3"}})
	expectStatus(t, res, http.StatusSeeOther, "create")
	d, err := e.st.GetDomainByName("şirket.com")
	if err != nil {
		t.Fatal(err)
	}
	if loc := res.Header.Get("Location"); loc != fmt.Sprintf("/domains/%d", d.ID) {
		t.Fatalf("Location = %q", loc)
	}
	if d.MaxMailboxes != 3 || !d.Active {
		t.Fatalf("domain = %+v", d)
	}
	m, err := os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if err != nil {
		t.Fatal(err)
	}
	sel, _, err := e.st.ActiveDKIMKey(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m), d.Name+" "+sel) {
		t.Fatalf("selectors.map = %q, want line %q", m, d.Name+" "+sel)
	}
	// Duplicate and invalid names are 422 with a message.
	b := expectStatus(t, e.post(s, "/domains", url.Values{"name": {"şirket.com"}}), 422, "duplicate")
	if !strings.Contains(b, i18n.T("tr", "error.exists")) {
		t.Fatalf("missing exists message:\n%s", b)
	}
	b = expectStatus(t, e.post(s, "/domains", url.Values{"name": {"nodot"}}), 422, "invalid")
	if !strings.Contains(b, i18n.T("tr", "error.invalid_domain")) {
		t.Fatalf("missing invalid message:\n%s", b)
	}
	// The page shows the Unicode name.
	page := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", d.ID), s.c), 200, "page")
	if !strings.Contains(page, "şirket.com") {
		t.Fatalf("page lacks unicode name")
	}
}

func TestSuperDeletesDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	if err := dkim.EnsureForDomain(e.st, e.dkim, e.other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateMailbox(e.own.ID, "x", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	b := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/delete", e.own.ID), nil), 422, "non-empty")
	if !strings.Contains(b, i18n.T("tr", "error.domain_not_empty")) {
		t.Fatalf("missing message:\n%s", b)
	}
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/delete", e.other.ID), nil), http.StatusSeeOther, "empty")
	if _, err := e.st.GetDomain(e.other.ID); err == nil {
		t.Fatal("domain still exists")
	}
	m, _ := os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if strings.Contains(string(m), "other.com") {
		t.Fatalf("selectors.map still lists other.com: %q", m)
	}
	expectStatus(t, e.post(s, "/domains/99999/delete", nil), 404, "missing")
}

func TestLimitErrorShown(t *testing.T) {
	e := newEnv(t)
	d, err := e.st.CreateDomain(store.Domain{Name: "a.com", Active: true, MaxMailboxes: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateMailbox(d.ID, "first", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	res := e.post(s, fmt.Sprintf("/domains/%d/mailboxes", d.ID),
		url.Values{"local_part": {"second"}, "password": {"password123"}})
	b := expectStatus(t, res, 422, "over limit")
	if !strings.Contains(b, i18n.T("tr", "error.limit_exceeded")) {
		t.Fatalf("missing limit message:\n%s", b)
	}
	// The submitted local part is kept in the form, the password is not.
	if !strings.Contains(b, `value="second"`) || strings.Contains(b, "password123") {
		t.Fatalf("form state wrong:\n%s", b)
	}
	// Other validation errors are mapped too.
	cases := []struct {
		f   url.Values
		key string
	}{
		{url.Values{"local_part": {"bad name"}, "password": {"password123"}}, "error.invalid_address"},
		{url.Values{"local_part": {"ok"}, "password": {"short"}}, "error.password_too_short"},
		{url.Values{"local_part": {"ok"}, "password": {"password123"}, "quota": {"x"}}, "error.invalid_number"},
	}
	for _, c := range cases {
		b := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/mailboxes", d.ID), c.f), 422, c.key)
		if !strings.Contains(b, i18n.T("tr", c.key)) {
			t.Fatalf("%s: missing message:\n%s", c.key, b)
		}
	}
}

func TestDomainPageShowsDNSRecords(t *testing.T) {
	e := newEnv(t)
	if err := e.st.SetSetting("hostname", "mail.example.net"); err != nil {
		t.Fatal(err)
	}
	d, err := e.st.CreateDomain(store.Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := dkim.EnsureForDomain(e.st, e.dkim, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDomainAlias("b.com", d.ID); err != nil {
		t.Fatal(err)
	}
	sel, _, _ := e.st.ActiveDKIMKey(d.ID)
	s := e.loginAs("admin")
	b := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", d.ID), s.c), 200, "page")
	// The same records as the DNS wizard (dnsplan.DomainRecords), for the
	// domain and its active domain aliases.
	for _, want := range []string{
		"<td><code>a.com</code></td><td>MX</td><td><code class=\"wrap\">10 mail.example.net</code></td>",
		"v=DKIM1; k=rsa; p=",
		"v=spf1 mx -all",
		sel + "._domainkey.a.com",
		"_dmarc.a.com",
		"v=DMARC1; p=quarantine; rua=mailto:postmaster@a.com",
		"<td><code>autoconfig.a.com</code></td><td>CNAME</td><td><code class=\"wrap\">mail.example.net</code></td>",
		"<td><code>autodiscover.a.com</code></td><td>CNAME</td>",
		"<td><code>_submissions._tcp.a.com</code></td><td>SRV</td><td><code class=\"wrap\">0 1 465 mail.example.net</code></td>",
		"<td><code>_autodiscover._tcp.a.com</code></td><td>SRV</td><td><code class=\"wrap\">0 1 443 mail.example.net</code></td>",
		"<td><code>b.com</code></td><td>MX</td>",
		sel + "._domainkey.b.com",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestDomainPageDNSWithoutHostname(t *testing.T) {
	e := newEnv(t)
	d, err := e.st.CreateDomain(store.Domain{Name: "a.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	b := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", d.ID), s.c), 200, "page")
	if !strings.Contains(b, tr("dns.hostname_missing")) {
		t.Fatal("no hostname warning")
	}
	if strings.Contains(b, "<td>MX</td>") {
		t.Fatal("MX shown without a hostname")
	}
}

func TestMailboxLifecycle(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	res := e.post(s, fmt.Sprintf("/domains/%d/mailboxes", e.own.ID), url.Values{
		"local_part": {"Ali"}, "password": {"password123"}, "display_name": {"Ali"}, "quota": {"100"}})
	expectStatus(t, res, http.StatusSeeOther, "create")
	mbs, _ := e.st.ListMailboxes(e.own.ID)
	if len(mbs) != 1 || mbs[0].LocalPart != "ali" || mbs[0].Quota != 100<<20 {
		t.Fatalf("mailboxes = %+v", mbs)
	}
	m := mbs[0]
	base := fmt.Sprintf("/mailboxes/%d", m.ID)
	page := expectStatus(t, e.get(base, s.c), 200, "page")
	if !strings.Contains(page, "ali@own.com") {
		t.Fatal("page lacks address")
	}

	expectStatus(t, e.post(s, base, url.Values{"display_name": {"Ali V"}, "quota": {"200"}, "active": {"0"}}),
		http.StatusSeeOther, "update")
	got, _ := e.st.GetMailbox(m.ID)
	if got.DisplayName != "Ali V" || got.Quota != 200<<20 || got.Active {
		t.Fatalf("after update: %+v", got)
	}

	old := mailboxHash(t, e.env, m.ID)
	expectStatus(t, e.post(s, base+"/password", url.Values{"password": {"newpassword1"}}), http.StatusSeeOther, "password")
	if mailboxHash(t, e.env, m.ID) == old {
		t.Fatal("password unchanged")
	}
	b := expectStatus(t, e.post(s, base+"/password", url.Values{"password": {"x"}}), 422, "short password")
	if !strings.Contains(b, i18n.T("tr", "error.password_too_short")) {
		t.Fatal("missing short password message")
	}

	expectStatus(t, e.post(s, base+"/forwarding", url.Values{"targets": {"a@x.com, b@y.com"}, "keep_copy": {"on"}}),
		http.StatusSeeOther, "forwarding")
	as, _ := e.st.ListAliases(e.own.ID)
	if len(as) != 1 || strings.Join(as[0].Goto, ",") != "ali@own.com,a@x.com,b@y.com" {
		t.Fatalf("aliases = %+v", as)
	}
	page = expectStatus(t, e.get(base, s.c), 200, "page with forwarding")
	if !strings.Contains(page, "a@x.com") {
		t.Fatal("page lacks forwarding target")
	}
	expectStatus(t, e.post(s, base+"/forwarding", url.Values{"targets": {""}}), http.StatusSeeOther, "clear forwarding")
	if as, _ := e.st.ListAliases(e.own.ID); len(as) != 0 {
		t.Fatalf("forwarding not cleared: %+v", as)
	}

	expectStatus(t, e.post(s, base+"/delete", nil), http.StatusSeeOther, "delete")
	if _, err := e.st.GetMailbox(m.ID); err == nil {
		t.Fatal("mailbox still exists")
	}
}

func TestAliasLifecycle(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	res := e.post(s, fmt.Sprintf("/domains/%d/aliases", e.own.ID),
		url.Values{"local_part": {"info"}, "targets": {"a@x.com\nb@y.com"}})
	expectStatus(t, res, http.StatusSeeOther, "create alias")
	res = e.post(s, fmt.Sprintf("/domains/%d/aliases", e.own.ID),
		url.Values{"local_part": {""}, "targets": {"c@x.com"}})
	expectStatus(t, res, http.StatusSeeOther, "create catch-all")
	as, _ := e.st.ListAliases(e.own.ID)
	if len(as) != 2 || as[0].Source != "@own.com" || as[1].Source != "info@own.com" || len(as[1].Goto) != 2 {
		t.Fatalf("aliases = %+v", as)
	}
	b := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/aliases", e.own.ID),
		url.Values{"local_part": {"info"}, "targets": {"z@x.com"}}), 422, "duplicate")
	if !strings.Contains(b, i18n.T("tr", "error.exists")) {
		t.Fatal("missing exists message")
	}
	expectStatus(t, e.post(s, fmt.Sprintf("/aliases/%d/delete", as[1].ID), nil), http.StatusSeeOther, "delete")
	if _, err := e.st.GetAlias(as[1].ID); err == nil {
		t.Fatal("alias still exists")
	}

	// Domain alias: created by a super admin, DKIM map synced; the domain
	// admin may delete it because it targets its own domain.
	if err := dkim.EnsureForDomain(e.st, e.dkim, e.own.ID); err != nil {
		t.Fatal(err)
	}
	sup := e.loginAs("admin")
	expectStatus(t, e.post(sup, fmt.Sprintf("/domains/%d/domain-aliases", e.own.ID), url.Values{"name": {"own.net"}}),
		http.StatusSeeOther, "domain alias")
	das, _ := e.st.ListDomainAliases(e.own.ID)
	if len(das) != 1 || das[0].Name != "own.net" {
		t.Fatalf("domain aliases = %+v", das)
	}
	m, _ := os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if !strings.Contains(string(m), "own.net ") {
		t.Fatalf("selectors.map lacks alias: %q", m)
	}
	b = expectStatus(t, e.post(sup, fmt.Sprintf("/domains/%d/domain-aliases", e.own.ID), url.Values{"name": {"other.com"}}),
		422, "alias equal to existing domain")
	if !strings.Contains(b, i18n.T("tr", "error.exists")) {
		t.Fatal("missing exists message")
	}
	expectStatus(t, e.post(s, fmt.Sprintf("/domain-aliases/%d/delete", das[0].ID), nil), http.StatusSeeOther, "delete domain alias")
	m, _ = os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if strings.Contains(string(m), "own.net ") {
		t.Fatalf("selectors.map still lists alias: %q", m)
	}
}

func TestHomeShowsUsage(t *testing.T) {
	e := newScoped(t)
	if _, err := e.st.CreateMailbox(e.own.ID, "a", "password123", "", 300); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	b := expectStatus(t, e.get("/", s.c), 200, "home")
	if !strings.Contains(b, "own.com") || !strings.Contains(b, "other.com") {
		t.Fatal("super must see all domains")
	}
	if !strings.Contains(b, "/domains/new") {
		t.Fatal("super must see the create link")
	}
	s2 := e.loginAs("dadmin")
	if b := body(t, e.get("/", s2.c)); strings.Contains(b, "/domains/new") {
		t.Fatal("domain admin must not see the create link")
	}
}

func TestDKIMFailureKeepsDomain(t *testing.T) {
	e := newEnv(t)
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.h = New(Config{DB: e.db, PanelDB: e.pdb, DKIMDir: blocker, Now: e.clock.Now})
	s := e.loginAs("admin")
	res := e.post(s, "/domains", url.Values{"name": {"a.com"}})
	expectStatus(t, res, http.StatusSeeOther, "create")
	d, err := e.st.GetDomainByName("a.com")
	if err != nil {
		t.Fatalf("domain rolled back: %v", err)
	}
	loc := res.Header.Get("Location")
	if loc != fmt.Sprintf("/domains/%d?warn=dkim", d.ID) {
		t.Fatalf("Location = %q", loc)
	}
	b := expectStatus(t, e.get(loc, s.c), 200, "page")
	if !strings.Contains(b, i18n.T("tr", "warn.dkim_failed")) {
		t.Fatal("warning not shown")
	}
}

func TestDomainAdminCannotCreateDomainAlias(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	path := fmt.Sprintf("/domains/%d/domain-aliases", e.own.ID)
	expectStatus(t, e.post(s, path, url.Values{"name": {"gmail.com"}}), 403, "domain admin, own domain")
	var n int
	if err := e.db.QueryRow(`SELECT count(*) FROM domain_aliases`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("domain_aliases rows = %d, %v", n, err)
	}
	// Out of scope stays 404, and the create form is hidden.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/domain-aliases", e.other.ID),
		url.Values{"name": {"x.com"}}), 404, "domain admin, other domain")
	if b := body(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), s.c)); strings.Contains(b, `action="`+path+`"`) {
		t.Fatal("create form shown to domain admin")
	}

	sup := e.loginAs("admin")
	expectStatus(t, e.post(sup, path, url.Values{"name": {"own.net"}}), http.StatusSeeOther, "super")
	if das, _ := e.st.ListDomainAliases(e.own.ID); len(das) != 1 || das[0].Name != "own.net" {
		t.Fatalf("domain aliases = %+v", das)
	}
	if b := body(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), sup.c)); !strings.Contains(b, `action="`+path+`"`) {
		t.Fatal("create form hidden from super admin")
	}
}
