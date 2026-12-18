package web

import (
	"log"
	"net/http"
	"net/netip"
	"time"

	"mailbaa/internal/spam"
	"mailbaa/internal/store"
)

// rspamdMapTTL is the Expires the settings map is served with. Rspamd
// checks an HTTP map again at max(Expires, map_watch_interval); the
// interval is 30s too (docker/rspamd/local.d/options.inc), so a changed
// spam action takes effect within about a minute.
const rspamdMapTTL = 30 * time.Second

// RspamdSettingsHandler serves GET /rspamd/settings on the internal
// listener: the rspamd settings map for the per-domain spam action
// (spam.RspamdSettings over store.JunkDomainNames), polled by rspamd
// (docker/rspamd/rspamd.conf.override). Only rspamd's fixed address is
// answered (403 otherwise). The list of junk domains is not secret, so no
// token is needed; rspamd mounts no shared volume (ruling R33).
func RspamdSettingsHandler(st *store.Store, rspamd netip.Addr) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || src.Addr().Unmap() != rspamd {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		names, err := st.JunkDomainNames()
		if err != nil {
			// 5xx: rspamd keeps the map it has and retries.
			log.Printf("web: rspamd settings map: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Expires", time.Now().Add(rspamdMapTTL).UTC().Format(http.TimeFormat))
		w.Write(spam.RspamdSettings(names))
	})
}
