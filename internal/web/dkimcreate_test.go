package web

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A domain left without an active DKIM key (key creation failed when the
// domain was created) can get one from its page.
func TestDKIMCreateWhenMissing(t *testing.T) {
	e := newScoped(t)
	if err := e.st.SetSetting("hostname", testHost); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("dadmin")
	action := fmt.Sprintf(`action="/domains/%d/dkim/create"`, e.own.ID)
	page := expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "page")
	if !strings.Contains(page, action) || !strings.Contains(page, tr("dkim.create")) {
		t.Fatalf("no create button on a domain without DKIM:\n%s", page)
	}

	// Outside the scope: 404, nothing created.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/dkim/create", e.other.ID), nil), http.StatusNotFound, "other domain")
	if _, _, err := e.st.ActiveDKIMKey(e.other.ID); err == nil {
		t.Fatal("key created for another domain")
	}
	// Wrong CSRF: refused.
	res := e.post(session{c: s.c, csrf: "wrong"}, fmt.Sprintf("/domains/%d/dkim/create", e.own.ID), url.Values{})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("create without CSRF = %d", res.StatusCode)
	}
	if _, _, err := e.st.ActiveDKIMKey(e.own.ID); err == nil {
		t.Fatal("key created without CSRF")
	}

	res = e.post(s, fmt.Sprintf("/domains/%d/dkim/create", e.own.ID), nil)
	expectStatus(t, res, http.StatusSeeOther, "create")
	sel, _, err := e.st.ActiveDKIMKey(e.own.ID)
	if err != nil {
		t.Fatalf("no active key after create: %v", err)
	}
	m, err := os.ReadFile(filepath.Join(e.dkim, "selectors.map"))
	if err != nil || !strings.Contains(string(m), "own.com") {
		t.Fatalf("selectors.map not written: %q %v", m, err)
	}
	page = expectStatus(t, e.get(domainURL(e.own.ID), s.c), 200, "page after")
	if strings.Contains(page, action) {
		t.Fatal("create button still shown with an active key")
	}
	if !strings.Contains(page, sel+"._domainkey.own.com") {
		t.Fatal("new key's record not shown")
	}
	// A second create keeps the existing key.
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/dkim/create", e.own.ID), nil), http.StatusSeeOther, "create again")
	if again, _, _ := e.st.ActiveDKIMKey(e.own.ID); again != sel {
		t.Fatalf("key replaced: %s -> %s", sel, again)
	}
}
