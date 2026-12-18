package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mailbaa/internal/i18n"
)

const sixTargets = "a@x.com, b@x.com, c@x.com, d@x.com, e@x.com, f@x.com"

// Ruling R41: the admin mailbox page refuses more than 5 forwarding
// targets with a clear 422.
func TestAdminForwardingCap(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	expectStatus(t, e.post(s, fmt.Sprintf("/domains/%d/mailboxes", e.own.ID), url.Values{
		"local_part": {"ali"}, "password": {"password123"}}), http.StatusSeeOther, "create")
	mbs, _ := e.st.ListMailboxes(e.own.ID)
	base := fmt.Sprintf("/mailboxes/%d", mbs[0].ID)
	b := expectStatus(t, e.post(s, base+"/forwarding", url.Values{"targets": {sixTargets}}), 422, "6 targets")
	if !strings.Contains(b, i18n.T("tr", "error.too_many_forwards")) {
		t.Fatal("no clear message for too many targets")
	}
	if as, _ := e.st.ListAliases(e.own.ID); len(as) != 0 {
		t.Fatalf("forwarding stored: %+v", as)
	}
}

// /me has the same cap.
func TestMeForwardingCap(t *testing.T) {
	e := newMeEnv(t)
	c := e.meLogin("ali@ornek.test", e.aliPW)
	_, csrf := e.mePage(c)
	res := e.mePost(c, "/me/forwarding", url.Values{"csrf": {csrf}, "targets": {sixTargets}})
	b := expectStatus(t, res, 422, "6 targets on /me")
	if !strings.Contains(b, i18n.T("tr", "error.too_many_forwards")) {
		t.Fatal("no clear message for too many targets")
	}
	res = e.mePost(c, "/me/forwarding", url.Values{"csrf": {csrf}, "targets": {"a@x.com, b@x.com, c@x.com, d@x.com, e@x.com"}})
	expectStatus(t, res, http.StatusSeeOther, "5 targets on /me")
}
