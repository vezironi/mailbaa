package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"mailbaa/internal/store"
)

var newKeyRe = regexp.MustCompile(`id="new-api-key">(mb_[0-9a-f]{32})<`)

// createAPIKey creates a key on /account and returns it.
func (e *env) createAPIKey(s session, label string) string {
	e.t.Helper()
	page := expectStatus(e.t, e.post(s, "/account/apikeys", url.Values{"label": {label}}), 200, "create API key")
	m := newKeyRe.FindStringSubmatch(page)
	if m == nil {
		e.t.Fatalf("new key not shown:\n%s", page)
	}
	return m[1]
}

func (e *env) api(method, path, key, jsonBody string) (*http.Response, map[string]any, []any) {
	e.t.Helper()
	var req *http.Request
	if jsonBody != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(jsonBody))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res := e.do(req)
	b := body(e.t, res)
	if ct := res.Header.Get("Content-Type"); res.StatusCode != http.StatusNoContent && !strings.HasPrefix(ct, "application/json") {
		e.t.Fatalf("%s %s: content type %q body %s", method, path, ct, b)
	}
	var obj map[string]any
	var arr []any
	if strings.HasPrefix(strings.TrimSpace(b), "[") {
		json.Unmarshal([]byte(b), &arr)
	} else if b != "" {
		json.Unmarshal([]byte(b), &obj)
	}
	return res, obj, arr
}

func TestAPIKeyShownOnce(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	key := e.createAPIKey(s, "ci")
	page := expectStatus(t, e.get("/account", s.c), 200, "account page")
	if strings.Contains(page, key) {
		t.Fatal("key shown again on the account page")
	}
	if !strings.Contains(page, "ci") || !strings.Contains(page, key[:7]) {
		t.Fatalf("key not listed by label/prefix:\n%s", page)
	}
	var n int
	e.pdb.QueryRow(`SELECT count(*) FROM api_keys WHERE key_hash=?`, store.HashAPIKey(key)).Scan(&n)
	if n != 1 {
		t.Fatal("sha256 of the key not stored")
	}
	res, _, arr := e.api("GET", "/api/v1/domains", key, "")
	if res.StatusCode != 200 || arr == nil {
		t.Fatalf("GET domains: %d", res.StatusCode)
	}
	// Deleting the key revokes it.
	keys, _ := e.st.ListAPIKeys(1)
	expectStatus(t, e.post(s, "/account/apikeys/"+itoa(keys[0].ID)+"/delete", nil), 303, "delete key")
	if res, obj, _ := e.api("GET", "/api/v1/domains", key, ""); res.StatusCode != 401 || obj["error"] != "unauthorized" {
		t.Fatalf("revoked key: %d %v", res.StatusCode, obj)
	}
}

func TestAPIRejectsCookieAuth(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	req := httptest.NewRequest("GET", "/api/v1/domains", nil)
	req.AddCookie(s.c)
	res := e.do(req)
	if res.StatusCode != 401 {
		t.Fatalf("cookie-only API request: %d", res.StatusCode)
	}
	// A cookie plus CSRF header does not help either.
	req = httptest.NewRequest("POST", "/api/v1/domains/1/aliases", strings.NewReader(`{}`))
	req.AddCookie(s.c)
	req.Header.Set("X-CSRF-Token", s.csrf)
	if res := e.do(req); res.StatusCode != 401 {
		t.Fatalf("cookie+csrf API POST: %d", res.StatusCode)
	}
	for _, h := range []string{"", "Basic YWRtaW46cGFzc3dvcmQxMjM=", "Bearer ", "Bearer mb_nothex", "Bearer mb_00000000000000000000000000000000"} {
		req := httptest.NewRequest("GET", "/api/v1/domains", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		if res := e.do(req); res.StatusCode != 401 {
			t.Fatalf("auth %q: %d", h, res.StatusCode)
		}
	}
}

func TestAPIInactiveOwner(t *testing.T) {
	e := newScoped(t)
	da := e.loginAs("dadmin")
	key := e.createAPIKey(da, "k")
	a, _ := e.st.GetAdminByUsername("dadmin")
	a.Active = false
	if err := e.st.UpdateAdmin(a); err != nil {
		t.Fatal(err)
	}
	if res, _, _ := e.api("GET", "/api/v1/domains", key, ""); res.StatusCode != 401 {
		t.Fatalf("inactive owner: %d", res.StatusCode)
	}
}

func TestAPIAuthFailuresRateLimited(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 10; i++ {
		if res, _, _ := e.api("GET", "/api/v1/domains", "mb_00000000000000000000000000000000", ""); res.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	if res, obj, _ := e.api("GET", "/api/v1/domains", "mb_00000000000000000000000000000000", ""); res.StatusCode != 429 || obj["error"] != "rate_limited" {
		t.Fatalf("11th bad key: %d %v", res.StatusCode, obj)
	}
}

func TestAPIKeyScopedToDomainAdmin(t *testing.T) {
	dv := &fakeAgent{}
	e := newScopedWith(t, withAgents(&fakeAgent{}, dv))
	da := e.loginAs("dadmin")
	key := e.createAPIKey(da, "scoped")

	_, _, arr := e.api("GET", "/api/v1/domains", key, "")
	if len(arr) != 1 || arr[0].(map[string]any)["name"] != "own.com" {
		t.Fatalf("domains: %v", arr)
	}
	other, own := itoa(e.other.ID), itoa(e.own.ID)
	// Every route answers 404 for the other domain, like a missing one.
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/v1/domains/" + other + "/mailboxes", ""},
		{"POST", "/api/v1/domains/" + other + "/mailboxes", `{"local_part":"x","password":"password123"}`},
		{"POST", "/api/v1/domains/" + other + "/aliases", `{"source_local":"x","goto":["a@b.com"]}`},
		{"GET", "/api/v1/domains/99999/mailboxes", ""},
	} {
		res, obj, _ := e.api(tc.method, tc.path, key, tc.body)
		if res.StatusCode != 404 || obj["error"] != "not_found" {
			t.Fatalf("%s %s: %d %v", tc.method, tc.path, res.StatusCode, obj)
		}
	}
	om, err := e.st.CreateMailbox(e.other.ID, "boss", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	oa, err := e.st.CreateAlias(e.other.ID, "info@other.com", []string{"boss@other.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/v1/mailboxes/" + itoa(om.ID), "/api/v1/aliases/" + itoa(oa.ID)} {
		if res, _, _ := e.api("DELETE", p, key, ""); res.StatusCode != 404 {
			t.Fatalf("DELETE %s: %d", p, res.StatusCode)
		}
	}
	if _, err := e.st.GetMailbox(om.ID); err != nil {
		t.Fatal("other domain's mailbox deleted")
	}

	// Own domain: create, list, conflict, validation, delete.
	res, obj, _ := e.api("POST", "/api/v1/domains/"+own+"/mailboxes", key,
		`{"local_part":"Ali","password":"password123","display_name":"Ali","quota_mib":100}`)
	if res.StatusCode != 201 || obj["address"] != "ali@own.com" || obj["quota_mib"] != float64(100) {
		t.Fatalf("create mailbox: %d %v", res.StatusCode, obj)
	}
	mid := int64(obj["id"].(float64))
	if res, obj, _ := e.api("POST", "/api/v1/domains/"+own+"/mailboxes", key, `{"local_part":"ali","password":"password123"}`); res.StatusCode != 409 || obj["error"] != "exists" {
		t.Fatalf("duplicate: %d %v", res.StatusCode, obj)
	}
	if res, obj, _ := e.api("POST", "/api/v1/domains/"+own+"/mailboxes", key, `{"local_part":"veli","password":"short"}`); res.StatusCode != 422 || obj["error"] != "password_too_short" {
		t.Fatalf("short password: %d %v", res.StatusCode, obj)
	}
	if res, obj, _ := e.api("POST", "/api/v1/domains/"+own+"/mailboxes", key, `{"local_part":`); res.StatusCode != 400 || obj["error"] != "bad_request" {
		t.Fatalf("bad JSON: %d %v", res.StatusCode, obj)
	}
	if res, _, _ := e.api("POST", "/api/v1/domains/"+own+"/mailboxes", key, `{"local_part":"x","password":"password123","quota_mib":-1}`); res.StatusCode != 422 {
		t.Fatalf("negative quota: %d", res.StatusCode)
	}
	_, _, arr = e.api("GET", "/api/v1/domains/"+own+"/mailboxes", key, "")
	if len(arr) != 1 || arr[0].(map[string]any)["address"] != "ali@own.com" {
		t.Fatalf("mailboxes: %v", arr)
	}
	res, obj, _ = e.api("POST", "/api/v1/domains/"+own+"/aliases", key, `{"source_local":"info","goto":["ali@own.com","x@example.org"]}`)
	if res.StatusCode != 201 || obj["source"] != "info@own.com" {
		t.Fatalf("create alias: %d %v", res.StatusCode, obj)
	}
	aid := int64(obj["id"].(float64))
	if res, _, _ := e.api("DELETE", "/api/v1/aliases/"+itoa(aid), key, ""); res.StatusCode != 204 {
		t.Fatalf("delete alias: %d", res.StatusCode)
	}
	if res, _, _ := e.api("DELETE", "/api/v1/mailboxes/"+itoa(mid), key, ""); res.StatusCode != 204 {
		t.Fatalf("delete mailbox: %d", res.StatusCode)
	}
	if !dv.called("maildir:ali@own.com") {
		t.Fatalf("Maildir not removed via the agent: %v", dv.calls)
	}
	if res, _, _ := e.api("DELETE", "/api/v1/mailboxes/"+itoa(mid), key, ""); res.StatusCode != 404 {
		t.Fatalf("delete again: %d", res.StatusCode)
	}
}

func TestAPIValidKeysDoNotConsumeBudget(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	key := e.createAPIKey(s, "k")
	for i := 0; i < 9; i++ {
		e.api("GET", "/api/v1/domains", "mb_00000000000000000000000000000000", "")
	}
	for i := 0; i < 20; i++ {
		if res, _, _ := e.api("GET", "/api/v1/domains", key, ""); res.StatusCode != 200 {
			t.Fatalf("valid request %d: %d", i, res.StatusCode)
		}
	}
	// API failures use their own budget: web login still works.
	e.api("GET", "/api/v1/domains", "mb_00000000000000000000000000000000", "")
	if res, _, _ := e.api("GET", "/api/v1/domains", "mb_00000000000000000000000000000000", ""); res.StatusCode != 429 {
		t.Fatalf("11th bad key: %d", res.StatusCode)
	}
	if res := e.postLogin("admin", "password123", ""); cookie(res, sessionCookie) == nil {
		t.Fatal("API failures blocked the web login")
	}
	// A blocked IP gets 429 even for a valid key (no oracle).
	if res, _, _ := e.api("GET", "/api/v1/domains", key, ""); res.StatusCode != 429 {
		t.Fatalf("valid key from blocked IP: %d", res.StatusCode)
	}
}

func TestAPIBearerCaseAndBarePath(t *testing.T) {
	e := newEnv(t)
	s := e.loginAs("admin")
	key := e.createAPIKey(s, "k")
	req := httptest.NewRequest("GET", "/api/v1/domains", nil)
	req.Header.Set("Authorization", "bearer "+key)
	if res := e.do(req); res.StatusCode != 200 {
		t.Fatalf("lowercase bearer: %d", res.StatusCode)
	}
	if res, obj, _ := e.api("GET", "/api/v1", "", ""); res.StatusCode != 401 || obj["error"] != "unauthorized" {
		t.Fatalf("/api/v1 without key: %d %v", res.StatusCode, obj)
	}
	if res, obj, _ := e.api("GET", "/api/v1", key, ""); res.StatusCode != 404 || obj["error"] != "not_found" {
		t.Fatalf("/api/v1 with key: %d %v", res.StatusCode, obj)
	}
}
