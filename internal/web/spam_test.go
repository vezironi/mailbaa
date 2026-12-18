package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"mailbaa/internal/i18n"
	"mailbaa/internal/store"
)

func TestRspamdSettingsEndpoint(t *testing.T) {
	e := newScoped(t)
	d := e.own
	d.SpamAction = store.SpamJunk
	if err := e.st.UpdateDomain(d); err != nil {
		t.Fatal(err)
	}
	h := RspamdSettingsHandler(e.st, netip.MustParseAddr("172.31.250.40"))
	get := func(method, from string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/rspamd/settings", nil)
		req.RemoteAddr = from
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := get("GET", "172.31.250.40:50000")
	if rec.Code != 200 {
		t.Fatalf("rspamd: %d %s", rec.Code, rec.Body)
	}
	b := rec.Body.String()
	if !strings.Contains(b, `"@own.com"`) || strings.Contains(b, "other.com") {
		t.Fatalf("body:\n%s", b)
	}
	if rec.Header().Get("Expires") == "" {
		t.Fatal("no Expires header (rspamd re-polls the map when it expires)")
	}
	// Only rspamd's fixed address may read it.
	if rec := get("GET", "172.31.250.10:50000"); rec.Code != 403 {
		t.Fatalf("dovecot: %d", rec.Code)
	}
	if rec := get("GET", "[::ffff:172.31.250.40]:1"); rec.Code != 200 {
		t.Fatalf("mapped v4: %d", rec.Code)
	}
	if rec := get("POST", "172.31.250.40:1"); rec.Code != 405 {
		t.Fatalf("POST: %d", rec.Code)
	}
}

func TestDomainAdminSetsSpamAction(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	page := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), s.c), 200, "domain page")
	if !strings.Contains(page, `name="spam_action"`) || !strings.Contains(page, i18n.T("tr", "domain.spam_junk")) {
		t.Fatalf("no spam action field for a domain admin:\n%s", page)
	}
	// The hint says that score >= 6 always goes to Junk; the action only
	// decides >= 15 (ruling R36).
	if !strings.Contains(page, "6 ve üstü olan posta her zaman alıcının Junk klasörüne konur") || !strings.Contains(page, "15 ve üstü") {
		t.Fatalf("spam hint does not explain the thresholds:\n%s", page)
	}
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.own.ID), url.Values{"spam_action": {"junk"}, "default_quota": {"1024"}}),
		http.StatusSeeOther, "set junk")
	if d, _ := e.st.GetDomain(e.own.ID); d.SpamAction != store.SpamJunk {
		t.Fatalf("spam action = %q", d.SpamAction)
	}
	// A form without the field keeps it.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.own.ID), url.Values{"default_quota": {"1024"}}),
		http.StatusSeeOther, "no field")
	if d, _ := e.st.GetDomain(e.own.ID); d.SpamAction != store.SpamJunk {
		t.Fatalf("spam action reset to %q", d.SpamAction)
	}
	b := expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.own.ID), url.Values{"spam_action": {"discard"}}),
		http.StatusUnprocessableEntity, "invalid")
	if !strings.Contains(b, i18n.T("tr", "error.invalid_spam_action")) {
		t.Fatalf("no error message:\n%s", b)
	}
	// Other domains stay out of scope.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d", e.other.ID), url.Values{"spam_action": {"junk"}}), 404, "other")
	if d, _ := e.st.GetDomain(e.other.ID); d.SpamAction != store.SpamReject {
		t.Fatalf("other domain changed: %q", d.SpamAction)
	}
}
