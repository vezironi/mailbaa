package web

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mailbaa/internal/store"
)

func TestDomainAdminCannotOpenAdmins(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("dadmin")
	expectStatus(t, e.get("/admins", s.c), 403, "GET /admins")
	expectStatus(t, e.post(s, "/admins", url.Values{"username": {"x"}, "password": {"password123"}, "role": {"super"}}), 403, "POST /admins")
	expectStatus(t, e.post(s, "/admins/1/delete", nil), 403, "delete")
	expectStatus(t, e.post(s, "/admins/1/password", url.Values{"password": {"password123"}}), 403, "password")
}

func TestSuperAssignsDomains(t *testing.T) {
	e := newScoped(t)
	third, err := e.st.CreateDomain(store.Domain{Name: "third.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	res := e.post(s, "/admins", url.Values{
		"username": {"Helper"}, "password": {"password123"}, "role": {"domain"},
		"domains": {strconv.FormatInt(e.own.ID, 10), strconv.FormatInt(third.ID, 10)},
	})
	expectStatus(t, res, 303, "create")
	a, err := e.st.GetAdminByUsername("helper")
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		var n int
		if err := e.pdb.QueryRow(`SELECT COUNT(*) FROM admin_domains WHERE admin_id=?`, a.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 2 {
		t.Fatalf("admin_domains rows = %d, want 2", n)
	}
	// Update down to one domain, then to a nonexistent one.
	expectStatus(t, e.post(s, "/admins/"+strconv.FormatInt(a.ID, 10), url.Values{
		"role": {"domain"}, "active": {"1"}, "domains": {strconv.FormatInt(third.ID, 10)},
	}), 303, "update")
	if n := count(); n != 1 {
		t.Fatalf("after update rows = %d, want 1", n)
	}
	expectStatus(t, e.post(s, "/admins/"+strconv.FormatInt(a.ID, 10), url.Values{
		"role": {"domain"}, "active": {"1"}, "domains": {"9999"},
	}), 422, "nonexistent domain")
	expectStatus(t, e.post(s, "/admins/9999", url.Values{"role": {"domain"}}), 404, "unknown admin")
}

func TestCannotDeleteLastSuperViaUI(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	adm, _ := e.st.GetAdminByUsername("admin")
	id := strconv.FormatInt(adm.ID, 10)
	expectStatus(t, e.post(s, "/admins/"+id+"/delete", nil), 422, "delete last super")
	expectStatus(t, e.post(s, "/admins/"+id, url.Values{"role": {"domain"}, "active": {"1"}}), 422, "demote last super")
	if _, err := e.st.GetAdminByUsername("admin"); err != nil {
		t.Fatal(err)
	}
}

func TestAdminsPageHidesHashes(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	b := expectStatus(t, e.get("/admins", s.c), 200, "GET /admins")
	if strings.Contains(b, "$2") || !strings.Contains(b, "dadmin") {
		t.Fatalf("unexpected page:\n%s", b)
	}
	// Password change works and short passwords are rejected.
	d, _ := e.st.GetAdminByUsername("dadmin")
	path := "/admins/" + strconv.FormatInt(d.ID, 10) + "/password"
	expectStatus(t, e.post(s, path, url.Values{"password": {"short"}}), 422, "short")
	expectStatus(t, e.post(s, path, url.Values{"password": {"newpassword1"}}), 303, "change")
	if _, err := e.st.CheckAdminLogin("dadmin", "newpassword1"); err != nil {
		t.Fatal(err)
	}
}

func TestAdminCreateNonexistentDomain(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	expectStatus(t, e.post(s, "/admins", url.Values{
		"username": {"ghost"}, "password": {"password123"}, "role": {"domain"}, "domains": {"9999"},
	}), 422, "create with nonexistent domain")
	if _, err := e.st.GetAdminByUsername("ghost"); err == nil {
		t.Fatal("admin was created")
	}
}

func TestAdminUnknownIDPasswordDelete404(t *testing.T) {
	e := newScoped(t)
	s := e.loginAs("admin")
	expectStatus(t, e.post(s, "/admins/9999/password", url.Values{"password": {"password123"}}), 404, "password")
	expectStatus(t, e.post(s, "/admins/9999/delete", nil), 404, "delete")
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	e := newScoped(t)
	self1 := e.loginAs("admin")
	self2 := e.loginAs("admin")
	dad := e.loginAs("dadmin")

	// Changing another admin's password ends all of that admin's sessions.
	d, _ := e.st.GetAdminByUsername("dadmin")
	path := "/admins/" + strconv.FormatInt(d.ID, 10) + "/password"
	expectStatus(t, e.post(self1, path, url.Values{"password": {"newpassword1"}}), 303, "change other")
	expectStatus(t, e.get("/", dad.c), 303, "dadmin old session")
	expectStatus(t, e.get("/", self2.c), 200, "unrelated session")

	// Changing one's own password keeps the current session only.
	a, _ := e.st.GetAdminByUsername("admin")
	path = "/admins/" + strconv.FormatInt(a.ID, 10) + "/password"
	expectStatus(t, e.post(self1, path, url.Values{"password": {"newpassword2"}}), 303, "change self")
	expectStatus(t, e.get("/", self1.c), 200, "current session")
	expectStatus(t, e.get("/", self2.c), 303, "other own session")
}
