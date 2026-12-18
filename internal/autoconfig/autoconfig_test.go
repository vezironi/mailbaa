package autoconfig

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const host = "mail.example.net"

// hosted: ornek.com and xn--rnek-4qa.com (örnek.com) are active domains;
// takma.com is an active alias of ornek.com. pasif.com exists but is
// inactive, so the lookup reports it as not hosted.
func testHandler() http.Handler {
	return Handler(func(d string) (string, bool) {
		switch d {
		case "ornek.com", "xn--rnek-4qa.com":
			return d, true
		case "takma.com":
			return "ornek.com", true
		}
		return "", false
	}, host)
}

func do(t *testing.T, h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type tTBServer struct {
	Type       string `xml:"type,attr"`
	Hostname   string `xml:"hostname"`
	Port       int    `xml:"port"`
	SocketType string `xml:"socketType"`
	Username   string `xml:"username"`
	Auth       string `xml:"authentication"`
}

type tTBConfig struct {
	XMLName  xml.Name `xml:"clientConfig"`
	Provider struct {
		ID          string      `xml:"id,attr"`
		Domain      []string    `xml:"domain"`
		DisplayName string      `xml:"displayName"`
		Incoming    []tTBServer `xml:"incomingServer"`
		Outgoing    []tTBServer `xml:"outgoingServer"`
	} `xml:"emailProvider"`
}

func parseTB(t *testing.T, rec *httptest.ResponseRecorder) tTBConfig {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	var c tTBConfig
	if err := xml.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatalf("parse: %v\n%s", err, rec.Body.String())
	}
	return c
}

func checkTB(t *testing.T, c tTBConfig, domain string) {
	t.Helper()
	p := c.Provider
	if p.ID != domain || len(p.Domain) != 1 || p.Domain[0] != domain || p.DisplayName != "mailbaa" {
		t.Errorf("provider = %+v, want domain %s", p, domain)
	}
	want := map[string]tTBServer{
		"imap:993": {Type: "imap", Hostname: host, Port: 993, SocketType: "SSL", Username: "%EMAILADDRESS%", Auth: "password-cleartext"},
		"smtp:465": {Type: "smtp", Hostname: host, Port: 465, SocketType: "SSL", Username: "%EMAILADDRESS%", Auth: "password-cleartext"},
		"smtp:587": {Type: "smtp", Hostname: host, Port: 587, SocketType: "STARTTLS", Username: "%EMAILADDRESS%", Auth: "password-cleartext"},
	}
	all := append(append([]tTBServer{}, p.Incoming...), p.Outgoing...)
	if len(p.Incoming) != 1 || len(p.Outgoing) != 2 {
		t.Fatalf("servers = %+v", all)
	}
	for _, s := range all {
		key := s.Type + ":" + strconv.Itoa(s.Port)
		if w, ok := want[key]; !ok || w != s {
			t.Errorf("server %s = %+v, want %+v", key, s, w)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing servers: %v", want)
	}
}

func TestThunderbirdXML(t *testing.T) {
	h := testHandler()
	for _, path := range []string{"/mail/config-v1.1.xml", "/.well-known/autoconfig/mail/config-v1.1.xml"} {
		rec := do(t, h, httptest.NewRequest(http.MethodGet, path+"?emailaddress=Ali@ORNEK.com", nil))
		checkTB(t, parseTB(t, rec), "ornek.com")
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q", cc)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/xml") {
			t.Errorf("Content-Type = %q", ct)
		}
	}
	// Unicode domain in the address comes out as punycode.
	rec := do(t, h, httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=ali@%C3%B6rnek.com", nil))
	checkTB(t, parseTB(t, rec), "xn--rnek-4qa.com")
}

func TestThunderbirdFromHost(t *testing.T) {
	h := testHandler()
	req := httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml", nil)
	req.Host = "autoconfig.ornek.com"
	checkTB(t, parseTB(t, do(t, h, req)), "ornek.com")

	req = httptest.NewRequest(http.MethodGet, "/.well-known/autoconfig/mail/config-v1.1.xml", nil)
	req.Host = "AUTOCONFIG.Ornek.com:443"
	checkTB(t, parseTB(t, do(t, h, req)), "ornek.com")

	// The address parameter wins over Host.
	req = httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=a@ornek.com", nil)
	req.Host = "autoconfig.baska.com"
	checkTB(t, parseTB(t, do(t, h, req)), "ornek.com")

	// A Host without the autoconfig. prefix names no domain.
	req = httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml", nil)
	req.Host = "ornek.com"
	if rec := do(t, h, req); rec.Code != http.StatusNotFound {
		t.Fatalf("plain host: status %d", rec.Code)
	}
}

const tPOXRequest = `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>%s</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>`

type tPOXProtocol struct {
	Type         string
	Server       string
	Port         int
	LoginName    string
	SPA          string
	SSL          string
	AuthRequired string
}

type tPOXResponse struct {
	XMLName  xml.Name `xml:"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006 Autodiscover"`
	Response struct {
		XMLName xml.Name `xml:"http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a Response"`
		Account struct {
			AccountType string
			Action      string
			Protocol    []tPOXProtocol
		}
	}
}

func TestAutodiscoverPOX(t *testing.T) {
	h := testHandler()
	for _, path := range []string{"/autodiscover/autodiscover.xml", "/Autodiscover/Autodiscover.xml"} {
		body := strings.Replace(tPOXRequest, "%s", "Veli@Ornek.com", 1)
		rec := do(t, h, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %q", path, rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q", cc)
		}
		var r tPOXResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			t.Fatalf("parse: %v\n%s", err, rec.Body.String())
		}
		a := r.Response.Account
		if a.AccountType != "email" || a.Action != "settings" || len(a.Protocol) != 2 {
			t.Fatalf("account = %+v", a)
		}
		want := []tPOXProtocol{
			{Type: "IMAP", Server: host, Port: 993, LoginName: "veli@ornek.com", SPA: "off", SSL: "on", AuthRequired: "on"},
			{Type: "SMTP", Server: host, Port: 465, LoginName: "veli@ornek.com", SPA: "off", SSL: "on", AuthRequired: "on"},
		}
		for i := range want {
			if a.Protocol[i] != want[i] {
				t.Errorf("protocol %d = %+v, want %+v", i, a.Protocol[i], want[i])
			}
		}
	}
	// GET is not part of the POX protocol.
	if rec := do(t, h, httptest.NewRequest(http.MethodGet, "/autodiscover/autodiscover.xml", nil)); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: status %d", rec.Code)
	}
	// Malformed XML.
	if rec := do(t, h, httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", strings.NewReader("<Autodiscover"))); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed: status %d", rec.Code)
	}
}

func TestAutodiscoverBodyLimit(t *testing.T) {
	h := testHandler()
	pad := strings.Repeat(" ", 64<<10)
	body := strings.Replace(tPOXRequest, "%s", "a@ornek.com", 1) + pad
	rec := do(t, h, httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestMobileconfigNoPassword(t *testing.T) {
	h := testHandler()
	get := func(addr string) *httptest.ResponseRecorder {
		return do(t, h, httptest.NewRequest(http.MethodGet, "/mobileconfig?email="+addr, nil))
	}
	rec := get("Ali@ornek.com")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-apple-aspen-config" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	body := rec.Body.String()
	// Well-formed XML.
	dec := xml.NewDecoder(strings.NewReader(body))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("not well-formed: %v", err)
			}
			break
		}
	}
	for _, key := range regexp.MustCompile(`<key>([^<]*)</key>`).FindAllStringSubmatch(body, -1) {
		if strings.Contains(strings.ToLower(key[1]), "password") {
			t.Errorf("plist has password key %q", key[1])
		}
	}
	for _, want := range []string{
		"<string>com.apple.mail.managed</string>",
		"<string>ali@ornek.com</string>",
		"<key>IncomingMailServerHostName</key>\n\t\t\t<string>" + host + "</string>",
		"<key>IncomingMailServerPortNumber</key>\n\t\t\t<integer>993</integer>",
		"<key>OutgoingMailServerPortNumber</key>\n\t\t\t<integer>465</integer>",
		"<key>IncomingMailServerUseSSL</key>\n\t\t\t<true/>",
		"<key>OutgoingMailServerUseSSL</key>\n\t\t\t<true/>",
		"<string>com.ornek.mailbaa",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	uuids := regexp.MustCompile(`<key>PayloadUUID</key>\s*<string>([0-9A-F-]{36})</string>`).FindAllStringSubmatch(body, -1)
	if len(uuids) != 2 || uuids[0][1] == uuids[1][1] {
		t.Fatalf("PayloadUUIDs = %v", uuids)
	}
	if v := uuids[0][1][14]; v != '5' {
		t.Errorf("UUID version = %c, want 5", v)
	}
	// Deterministic: same address (any case) → identical profile.
	if again := get("ali@ORNEK.com").Body.String(); again != body {
		t.Error("profile not deterministic")
	}
	if other := get("veli@ornek.com").Body.String(); strings.Contains(other, uuids[0][1]) {
		t.Error("different addresses share a UUID")
	}
	// No address → 404.
	if rec := get(""); rec.Code != http.StatusNotFound {
		t.Errorf("empty email: %d", rec.Code)
	}
}

func TestUUIDv5Known(t *testing.T) {
	// RFC 9562 namespace DNS + "www.example.com" → 2ed6657d-e927-568b-95e1-2665a8aea6a2.
	ns := [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	if got := uuidV5(ns, "www.example.com"); got != "2ED6657D-E927-568B-95E1-2665A8AEA6A2" {
		t.Fatalf("uuidV5 = %s", got)
	}
}

func TestUnknownDomain404SameBody(t *testing.T) {
	h := testHandler()
	var first string
	reqs := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=a@yok.com", nil),
		httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=a@pasif.com", nil),
		httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=not-an-address", nil),
		httptest.NewRequest(http.MethodGet, "/mobileconfig?email=a@pasif.com", nil),
		httptest.NewRequest(http.MethodGet, "/mobileconfig?email=<x>@ornek.com", nil),
		httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", strings.NewReader(strings.Replace(tPOXRequest, "%s", "a@yok.com", 1))),
		httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", strings.NewReader(strings.Replace(tPOXRequest, "%s", "", 1))),
	}
	hostReq := httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml", nil)
	hostReq.Host = "autoconfig.pasif.com"
	reqs = append(reqs, hostReq)
	for i, req := range reqs {
		rec := do(t, h, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("req %d: status %d", i, rec.Code)
		}
		b := rec.Body.String()
		if strings.Contains(b, "ornek") || strings.Contains(b, "pasif") || strings.Contains(b, "yok") || strings.Contains(b, host) {
			t.Errorf("req %d: 404 body leaks: %q", i, b)
		}
		if i == 0 {
			first = b
		} else if b != first {
			t.Errorf("req %d: body %q differs from %q", i, b, first)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("req %d: Cache-Control = %q", i, cc)
		}
	}
}

func TestXMLEscaping(t *testing.T) {
	// A hostname with XML metacharacters (not realistic, but the output must
	// stay well-formed whatever the inputs).
	h := Handler(func(d string) (string, bool) { return d, true }, `mail.example.net"><x>&`)
	rec := do(t, h, httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=a@ornek.com", nil))
	if strings.Contains(rec.Body.String(), "<x>") {
		t.Fatalf("unescaped: %s", rec.Body.String())
	}
	rec = do(t, h, httptest.NewRequest(http.MethodGet, "/mobileconfig?email=a@ornek.com", nil))
	if strings.Contains(rec.Body.String(), "<x>") {
		t.Fatalf("unescaped plist: %s", rec.Body.String())
	}
}

// Users of an alias domain log in with <local>@<target-domain>: Dovecot only
// knows mailbox addresses on the target domain (R23).
func TestAliasDomainLoginName(t *testing.T) {
	h := testHandler()

	// Thunderbird: the address parameter and the Host form both apply.
	req := httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=Ali@takma.com", nil)
	c := parseTB(t, do(t, h, req))
	req = httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml", nil)
	req.Host = "autoconfig.takma.com"
	c2 := parseTB(t, do(t, h, req))
	for _, cfg := range []tTBConfig{c, c2} {
		if cfg.Provider.ID != "takma.com" || cfg.Provider.Domain[0] != "takma.com" {
			t.Errorf("provider = %+v", cfg.Provider)
		}
		all := append(append([]tTBServer{}, cfg.Provider.Incoming...), cfg.Provider.Outgoing...)
		if len(all) != 3 {
			t.Fatalf("servers = %+v", all)
		}
		for _, s := range all {
			if s.Username != "%EMAILLOCALPART%@ornek.com" {
				t.Errorf("%s:%d username = %q", s.Type, s.Port, s.Username)
			}
		}
	}

	// Outlook.
	body := strings.Replace(tPOXRequest, "%s", "Ali@takma.com", 1)
	rec := do(t, h, httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", strings.NewReader(body)))
	var r tPOXResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatalf("parse: %v\n%s", err, rec.Body.String())
	}
	if len(r.Response.Account.Protocol) != 2 {
		t.Fatalf("protocols %+v", r.Response.Account.Protocol)
	}
	for _, p := range r.Response.Account.Protocol {
		if p.LoginName != "ali@ornek.com" {
			t.Errorf("%s LoginName = %q", p.Type, p.LoginName)
		}
	}

	// Apple: usernames on the target, the account address stays the alias.
	pl := do(t, h, httptest.NewRequest(http.MethodGet, "/mobileconfig?email=Ali@takma.com", nil)).Body.String()
	for _, want := range []string{
		"<key>EmailAddress</key>\n\t\t\t<string>ali@takma.com</string>",
		"<key>IncomingMailServerUsername</key>\n\t\t\t<string>ali@ornek.com</string>",
		"<key>OutgoingMailServerUsername</key>\n\t\t\t<string>ali@ornek.com</string>",
		"<string>com.takma.mailbaa",
	} {
		if !strings.Contains(pl, want) {
			t.Errorf("profile lacks %q:\n%s", want, pl)
		}
	}
}

// A primary domain keeps the plain address as the login name.
func TestPrimaryDomainLoginName(t *testing.T) {
	h := testHandler()
	c := parseTB(t, do(t, h, httptest.NewRequest(http.MethodGet, "/mail/config-v1.1.xml?emailaddress=ali@ornek.com", nil)))
	for _, s := range append(append([]tTBServer{}, c.Provider.Incoming...), c.Provider.Outgoing...) {
		if s.Username != "%EMAILADDRESS%" {
			t.Errorf("username = %q", s.Username)
		}
	}
	pl := do(t, h, httptest.NewRequest(http.MethodGet, "/mobileconfig?email=ali@ornek.com", nil)).Body.String()
	if !strings.Contains(pl, "<key>IncomingMailServerUsername</key>\n\t\t\t<string>ali@ornek.com</string>") {
		t.Errorf("primary profile username wrong:\n%s", pl)
	}
	// Outlook primary LoginName is pinned in TestAutodiscoverPOX.
}
