package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mailbaa/internal/store"
)

// The auto-configuration routes are public: no session, no CSRF token.
func TestAutoconfigRoutesPublic(t *testing.T) {
	e := newEnv(t)
	if err := e.st.SetSetting("hostname", "mail.example.net"); err != nil {
		t.Fatal(err)
	}
	d, err := e.st.CreateDomain(store.Domain{Name: "ornek.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateDomain(store.Domain{Name: "pasif.com", Active: false}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDomainAlias("takma.com", d.ID); err != nil {
		t.Fatal(err)
	}

	b := expectStatus(t, e.get("/mail/config-v1.1.xml?emailaddress=a@ornek.com", nil), 200, "thunderbird")
	if !strings.Contains(b, "<hostname>mail.example.net</hostname>") || !strings.Contains(b, `<emailProvider id="ornek.com">`) {
		t.Fatalf("thunderbird body:\n%s", b)
	}
	req := httptest.NewRequest("GET", "/.well-known/autoconfig/mail/config-v1.1.xml", nil)
	req.Host = "autoconfig.takma.com"
	expectStatus(t, e.do(req), 200, "alias via Host")

	pox := `<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>a@ornek.com</EMailAddress></Request></Autodiscover>`
	req = httptest.NewRequest("POST", "/autodiscover/autodiscover.xml", strings.NewReader(pox))
	req.Header.Set("Content-Type", "text/xml")
	b = expectStatus(t, e.do(req), 200, "autodiscover without CSRF")
	if !strings.Contains(b, "<LoginName>a@ornek.com</LoginName>") {
		t.Fatalf("pox body:\n%s", b)
	}
	req = httptest.NewRequest("POST", "/Autodiscover/Autodiscover.xml", strings.NewReader(pox))
	expectStatus(t, e.do(req), 200, "Autodiscover capitalised")
	expectStatus(t, e.get("/autodiscover/autodiscover.xml", nil), http.StatusMethodNotAllowed, "autodiscover GET")

	res := e.get("/mobileconfig?email=a@ornek.com", nil)
	expectStatus(t, res, 200, "mobileconfig")
	if ct := res.Header.Get("Content-Type"); ct != "application/x-apple-aspen-config" {
		t.Errorf("Content-Type = %q", ct)
	}

	var bodies []string
	for _, p := range []string{"/mail/config-v1.1.xml?emailaddress=a@pasif.com", "/mobileconfig?email=a@yok.com"} {
		res := e.get(p, nil)
		bodies = append(bodies, expectStatus(t, res, 404, p))
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control %q", p, res.Header.Get("Cache-Control"))
		}
	}
	if bodies[0] != bodies[1] || strings.Contains(bodies[0], "pasif") {
		t.Errorf("404 bodies %q", bodies)
	}

	// The rest of the panel still requires a session.
	if res := e.get("/", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET / without session: %d", res.StatusCode)
	}
}

func TestAutoconfigNoHostname404(t *testing.T) {
	e := newEnv(t)
	if _, err := e.st.CreateDomain(store.Domain{Name: "ornek.com", Active: true}); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, e.get("/mail/config-v1.1.xml?emailaddress=a@ornek.com", nil), 404, "no hostname")
}

func TestDomainPageClientSetup(t *testing.T) {
	s := newScoped(t)
	if _, err := s.st.CreateMailbox(s.own.ID, "ali", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	ss := s.loginAs("admin")
	b := expectStatus(t, s.get(fmt.Sprintf("/domains/%d", s.own.ID), ss.c), 200, "domain page")
	for _, want := range []string{`href="/mobileconfig?email=ali%40own.com"`, "autoconfig.own.com", "autodiscover.own.com"} {
		if !strings.Contains(b, want) {
			t.Errorf("domain page lacks %q", want)
		}
	}
}

func TestAutoconfigAliasLoginViaStore(t *testing.T) {
	e := newEnv(t)
	if err := e.st.SetSetting("hostname", "mail.example.net"); err != nil {
		t.Fatal(err)
	}
	d, err := e.st.CreateDomain(store.Domain{Name: "ornek.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDomainAlias("takma.com", d.ID); err != nil {
		t.Fatal(err)
	}
	pox := `<Autodiscover><Request><EMailAddress>ali@takma.com</EMailAddress></Request></Autodiscover>`
	b := expectStatus(t, e.do(httptest.NewRequest("POST", "/autodiscover/autodiscover.xml", strings.NewReader(pox))), 200, "pox alias")
	if !strings.Contains(b, "<LoginName>ali@ornek.com</LoginName>") {
		t.Fatalf("alias LoginName:\n%s", b)
	}
	b = expectStatus(t, e.get("/mail/config-v1.1.xml?emailaddress=ali@takma.com", nil), 200, "tb alias")
	if !strings.Contains(b, "<username>%EMAILLOCALPART%@ornek.com</username>") {
		t.Fatalf("alias username:\n%s", b)
	}
}

func TestDomainPageHidesProfileForInactive(t *testing.T) {
	s := newScoped(t)
	m, err := s.st.CreateMailbox(s.own.ID, "ali", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.CreateMailbox(s.own.ID, "veli", "password123", "", 0); err != nil {
		t.Fatal(err)
	}
	m.Active = false
	if err := s.st.UpdateMailbox(m); err != nil {
		t.Fatal(err)
	}
	ss := s.loginAs("admin")
	page := fmt.Sprintf("/domains/%d", s.own.ID)
	b := expectStatus(t, s.get(page, ss.c), 200, "domain page")
	if strings.Contains(b, "mobileconfig?email=ali%40own.com") || !strings.Contains(b, "mobileconfig?email=veli%40own.com") {
		t.Fatalf("profile links wrong for inactive mailbox")
	}
	d := s.own
	d.Active = false
	if err := s.st.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	b = expectStatus(t, s.get(page, ss.c), 200, "inactive domain page")
	if strings.Contains(b, "/mobileconfig?") {
		t.Fatal("profile link shown on inactive domain")
	}
}
