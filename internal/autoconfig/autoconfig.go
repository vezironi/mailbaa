// Package autoconfig serves mail client auto-configuration: Thunderbird
// autoconfig (config-v1.1.xml), Outlook autodiscover (POX) and Apple
// .mobileconfig profiles. Every response points clients at the single server
// hostname; the requested domain is only echoed back after the lookup has
// confirmed it is hosted, so unknown names learn nothing.
package autoconfig

import (
	"bytes"
	"crypto/sha1"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"text/template"

	"mailbaa/internal/store"
)

// MaxPOXBody is the largest autodiscover request body accepted.
const MaxPOXBody = 64 << 10

const (
	poxResponseNS = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
	poxOutlookNS  = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"
)

// notFoundBody is the same for every refusal so responses do not reveal
// whether a domain exists, is inactive or was mistyped.
const notFoundBody = "not found\n"

// Handler serves the auto-configuration routes. lookup reports whether a
// (lowercase punycode) domain is hosted and active and returns its login
// domain: the domain itself, or the target domain for a domain alias
// (mailboxes only exist, and authenticate, on the target). hostname is the
// IMAP/SMTP server name put into every response.
func Handler(lookup func(domain string) (loginDomain string, ok bool), hostname string) http.Handler {
	h := &handler{lookup: lookup, hostname: strings.TrimSpace(hostname)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /mail/config-v1.1.xml", h.thunderbird)
	mux.HandleFunc("GET /.well-known/autoconfig/mail/config-v1.1.xml", h.thunderbird)
	mux.HandleFunc("POST /autodiscover/autodiscover.xml", h.autodiscover)
	mux.HandleFunc("POST /Autodiscover/Autodiscover.xml", h.autodiscover)
	mux.HandleFunc("GET /mobileconfig", h.mobileconfig)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

type handler struct {
	lookup   func(string) (string, bool)
	hostname string
}

// NotFound writes the constant 404 used for every refusal (no-store).
func NotFound(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, notFoundBody)
}

// hostedAddr is a normalized address on a hosted domain.
type hostedAddr struct {
	Address     string // as given, normalized: local@domain (punycode)
	Domain      string
	Login       string // the login name: local@login-domain
	LoginDomain string
}

// address parses addr and returns it normalized (lowercase local part,
// punycode domain) when its domain is hosted.
func (h *handler) address(addr string) (hostedAddr, bool) {
	local, domain, err := store.ParseAddress(addr)
	if err != nil {
		return hostedAddr{}, false
	}
	login, ok := h.lookup(domain)
	if !ok || login == "" {
		return hostedAddr{}, false
	}
	return hostedAddr{Address: local + "@" + domain, Domain: domain, Login: local + "@" + login, LoginDomain: login}, true
}

// --- Thunderbird ---

type tbServer struct {
	Type       string `xml:"type,attr"`
	Hostname   string `xml:"hostname"`
	Port       int    `xml:"port"`
	SocketType string `xml:"socketType"`
	Username   string `xml:"username"`
	Auth       string `xml:"authentication"`
}

type tbConfig struct {
	XMLName  xml.Name `xml:"clientConfig"`
	Version  string   `xml:"version,attr"`
	Provider struct {
		ID               string     `xml:"id,attr"`
		Domain           string     `xml:"domain"`
		DisplayName      string     `xml:"displayName"`
		DisplayShortName string     `xml:"displayShortName"`
		Incoming         []tbServer `xml:"incomingServer"`
		Outgoing         []tbServer `xml:"outgoingServer"`
	} `xml:"emailProvider"`
}

// thunderbird takes the domain from ?emailaddress=, else from a Host of the
// form autoconfig.<domain>.
func (h *handler) thunderbird(w http.ResponseWriter, r *http.Request) {
	var domain, login string
	if addr := r.URL.Query().Get("emailaddress"); addr != "" {
		a, ok := h.address(addr)
		if !ok {
			NotFound(w)
			return
		}
		domain, login = a.Domain, a.LoginDomain
	} else {
		host := r.Host
		if hp, _, err := net.SplitHostPort(host); err == nil {
			host = hp
		}
		rest, ok := strings.CutPrefix(strings.ToLower(host), "autoconfig.")
		if !ok {
			NotFound(w)
			return
		}
		d, _, err := store.NormalizeDomain(rest)
		if err != nil {
			NotFound(w)
			return
		}
		if login, ok = h.lookup(d); !ok || login == "" {
			NotFound(w)
			return
		}
		domain = d
	}
	// Alias-domain users log in on the target domain.
	username := "%EMAILADDRESS%"
	if login != domain {
		username = "%EMAILLOCALPART%@" + login
	}
	srv := func(typ string, port int, socket string) tbServer {
		return tbServer{Type: typ, Hostname: h.hostname, Port: port, SocketType: socket,
			Username: username, Auth: "password-cleartext"}
	}
	c := tbConfig{Version: "1.1"}
	c.Provider.ID = domain
	c.Provider.Domain = domain
	c.Provider.DisplayName = "mailbaa"
	c.Provider.DisplayShortName = "mailbaa"
	c.Provider.Incoming = []tbServer{srv("imap", 993, "SSL")}
	c.Provider.Outgoing = []tbServer{srv("smtp", 465, "SSL"), srv("smtp", 587, "STARTTLS")}
	writeXML(w, "application/xml; charset=utf-8", c)
}

func writeXML(w http.ResponseWriter, contentType string, v any) {
	out, err := xml.MarshalIndent(v, "", "  ")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	io.WriteString(w, xml.Header)
	w.Write(out)
	io.WriteString(w, "\n")
}

// --- Outlook (POX autodiscover) ---

type poxRequest struct {
	EMailAddress string `xml:"Request>EMailAddress"`
}

type poxProtocol struct {
	Type           string
	Server         string
	Port           int
	DomainRequired string
	LoginName      string
	SPA            string
	SSL            string
	AuthRequired   string
}

type poxResponse struct {
	XMLName  xml.Name `xml:"Autodiscover"`
	NS       string   `xml:"xmlns,attr"`
	Response struct {
		NS      string `xml:"xmlns,attr"`
		Account struct {
			AccountType string
			Action      string
			Protocol    []poxProtocol
		}
	}
}

func (h *handler) autodiscover(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPOXBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request too large", http.StatusBadRequest)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req poxRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a, ok := h.address(req.EMailAddress)
	if !ok {
		NotFound(w)
		return
	}
	proto := func(typ string, port int) poxProtocol {
		return poxProtocol{Type: typ, Server: h.hostname, Port: port, DomainRequired: "off",
			LoginName: a.Login, SPA: "off", SSL: "on", AuthRequired: "on"}
	}
	var resp poxResponse
	resp.NS = poxResponseNS
	resp.Response.NS = poxOutlookNS
	resp.Response.Account.AccountType = "email"
	resp.Response.Account.Action = "settings"
	resp.Response.Account.Protocol = []poxProtocol{proto("IMAP", 993), proto("SMTP", 465)}
	writeXML(w, "text/xml; charset=utf-8", resp)
}

// --- Apple .mobileconfig ---

// profileNamespace is the fixed UUIDv5 namespace for profile UUIDs.
var profileNamespace = [16]byte{0x3f, 0x6c, 0x2a, 0x9e, 0x51, 0xd4, 0x4b, 0x0a, 0x9c, 0x17, 0x6e, 0x2b, 0x8d, 0x40, 0x75, 0xe1}

// uuidV5 returns the RFC 9562 name-based (SHA-1) UUID of name in ns, in
// upper case as Apple tools write them.
func uuidV5(ns [16]byte, name string) string {
	sum := sha1.Sum(append(ns[:], name...))
	u := sum[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]))
}

// reverseDomain turns "ornek.com" into "com.ornek".
func reverseDomain(d string) string {
	labels := strings.Split(d, ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	return strings.Join(labels, ".")
}

type plistData struct {
	Address, Login, Hostname string
	ProfileID, ProfileUUID   string
	AccountID, AccountUUID   string
	DisplayName, Description string
}

// plistTmpl is a text/template: every value must go through x (XML escaping).
var plistTmpl = template.Must(template.New("plist").Funcs(template.FuncMap{"x": xmlEscape}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>EmailAccountDescription</key>
			<string>{{x .Address}}</string>
			<key>EmailAccountType</key>
			<string>EmailTypeIMAP</string>
			<key>EmailAddress</key>
			<string>{{x .Address}}</string>
			<key>IncomingMailServerAuthentication</key>
			<string>EmailAuthPassword</string>
			<key>IncomingMailServerHostName</key>
			<string>{{x .Hostname}}</string>
			<key>IncomingMailServerPortNumber</key>
			<integer>993</integer>
			<key>IncomingMailServerUseSSL</key>
			<true/>
			<key>IncomingMailServerUsername</key>
			<string>{{x .Login}}</string>
			<key>OutgoingMailServerAuthentication</key>
			<string>EmailAuthPassword</string>
			<key>OutgoingMailServerHostName</key>
			<string>{{x .Hostname}}</string>
			<key>OutgoingMailServerPortNumber</key>
			<integer>465</integer>
			<key>OutgoingMailServerUseSSL</key>
			<true/>
			<key>OutgoingMailServerUsername</key>
			<string>{{x .Login}}</string>
			<key>PayloadDisplayName</key>
			<string>{{x .Address}}</string>
			<key>PayloadIdentifier</key>
			<string>{{x .AccountID}}</string>
			<key>PayloadType</key>
			<string>com.apple.mail.managed</string>
			<key>PayloadUUID</key>
			<string>{{x .AccountUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>{{x .Description}}</string>
	<key>PayloadDisplayName</key>
	<string>{{x .DisplayName}}</string>
	<key>PayloadIdentifier</key>
	<string>{{x .ProfileID}}</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{{x .ProfileUUID}}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`))

func xmlEscape(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// mobileconfig serves an unsigned profile for ?email=. It carries no
// password: iOS/macOS asks for it on installation.
func (h *handler) mobileconfig(w http.ResponseWriter, r *http.Request) {
	a, ok := h.address(r.URL.Query().Get("email"))
	if !ok {
		NotFound(w)
		return
	}
	addr, domain := a.Address, a.Domain
	profileUUID := uuidV5(profileNamespace, "profile:"+addr)
	accountUUID := uuidV5(profileNamespace, "account:"+addr)
	base := reverseDomain(domain) + ".mailbaa"
	d := plistData{
		Address:     addr,
		Login:       a.Login,
		Hostname:    h.hostname,
		ProfileID:   base + "." + profileUUID,
		ProfileUUID: profileUUID,
		AccountID:   base + ".email." + accountUUID,
		AccountUUID: accountUUID,
		DisplayName: "E-posta: " + addr,
		Description: "IMAP/SMTP: " + h.hostname,
	}
	var buf bytes.Buffer
	if err := plistTmpl.Execute(&buf, d); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="mailbaa.mobileconfig"`)
	w.Write(buf.Bytes())
}
