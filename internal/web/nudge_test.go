package web

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"mailbaa/internal/secret"
)

// OnDomainsChanged runs after every change that can add an autoconfig or
// autodiscover name the certificate manager should look at now.
func TestOnDomainsChangedCalled(t *testing.T) {
	var calls atomic.Int32
	cf := newFakeCF()
	e := newScopedWith(t, func(c *Config) {
		c.OnDomainsChanged = func() { calls.Add(1) }
		c.SecretKey = bytes.Repeat([]byte{7}, secret.KeySize)
		c.NewCF = cf.provider
		c.Log = &syncBuf{}
	})
	if err := e.st.SetSetting("hostname", testHost); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	expect := func(want int32, what string) {
		t.Helper()
		if got := calls.Load(); got != want {
			t.Fatalf("%s: OnDomainsChanged called %d times, want %d", what, got, want)
		}
	}

	expectStatus(t, e.post(s, "/domains", url.Values{"name": {"yeni.com"}}), http.StatusSeeOther, "create")
	expect(1, "domain create")
	d, err := e.st.GetDomainByName("yeni.com")
	if err != nil {
		t.Fatal(err)
	}
	// A rejected create does not count.
	expectStatus(t, e.post(s, "/domains", url.Values{"name": {"yeni.com"}}), 422, "duplicate")
	expect(1, "duplicate create")

	path := fmt.Sprintf("/domains/%d", d.ID)
	expectStatus(t, e.post(s, path, url.Values{"active": {"0"}}), http.StatusSeeOther, "deactivate")
	expect(1, "deactivation")
	expectStatus(t, e.post(s, path, url.Values{"active": {"1"}}), http.StatusSeeOther, "reactivate")
	expect(2, "re-activation")
	expectStatus(t, e.post(s, path, url.Values{"default_quota": {"200"}}), http.StatusSeeOther, "other update")
	expect(2, "update of an active domain")

	expectStatus(t, e.post(s, path+"/domain-aliases", url.Values{"name": {"takma.com"}}), http.StatusSeeOther, "domain alias")
	expect(3, "domain alias create")

	// Wizard: an apply that writes nothing does not nudge, one that writes does.
	res := e.post(s, "/cloudflare/tokens", url.Values{"label": {"t"}, "token": {superToken}})
	expectStatus(t, res, http.StatusSeeOther, "add token")
	var tokID int64
	if err := e.pdb.QueryRow(`SELECT id FROM cf_tokens WHERE label='t'`).Scan(&tokID); err != nil {
		t.Fatal(err)
	}
	de := &dnsEnv{scoped: e, cf: cf}
	ownApply := fmt.Sprintf("/domains/%d/dns", e.own.ID)
	if err := e.st.AddDKIMKey(e.own.ID, "mb1", "priv", "PUBKEYOWN"); err != nil {
		t.Fatal(err)
	}
	hash := planHash(t, de.preview(s, ownApply+"/preview", tokID))
	expectStatus(t, de.apply(s, ownApply+"/apply", tokID, "stale", nil), http.StatusConflict, "stale apply")
	expect(3, "stale apply")
	expectStatus(t, de.apply(s, ownApply+"/apply", tokID, hash, nil), 200, "apply")
	expect(4, "wizard apply")
	hash = planHash(t, de.preview(s, ownApply+"/preview", tokID))
	expectStatus(t, de.apply(s, ownApply+"/apply", tokID, hash, nil), 200, "apply again")
	expect(4, "apply with nothing to write")
}
