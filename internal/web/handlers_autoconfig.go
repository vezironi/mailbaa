package web

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"mailbaa/internal/autoconfig"
	"mailbaa/internal/store"
)

// autoconfigPaths are the public client auto-configuration routes. They
// need no session or CSRF token and are mounted on the root mux.
var autoconfigPaths = []string{
	"/mail/config-v1.1.xml",
	"/.well-known/autoconfig/mail/config-v1.1.xml",
	"/autodiscover/autodiscover.xml",
	"/Autodiscover/Autodiscover.xml",
	"/mobileconfig",
}

// AutoconfigHandler serves Thunderbird, Outlook and Apple auto-configuration
// for the hosted domains in st (active domains and active aliases of active
// domains), pointing clients at the hostname setting. Alias-domain users get
// login names on the target domain, where their mailbox authenticates. Until the hostname is
// set every request gets the same 404 as an unknown domain.
func AutoconfigHandler(st *store.Store) http.Handler {
	lookup := func(domain string) (string, bool) {
		login, ok, err := st.HostedLoginDomain(domain)
		if err != nil {
			log.Printf("autoconfig: domain lookup failed: %v", err)
			return "", false
		}
		return login, ok
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, err := st.GetSetting("hostname")
		if err != nil || strings.TrimSpace(host) == "" {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				log.Printf("autoconfig: reading hostname failed: %v", err)
			}
			autoconfig.NotFound(w)
			return
		}
		autoconfig.Handler(lookup, host).ServeHTTP(w, r)
	})
}
