package web

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"mailbaa/internal/secret"
)

// A stored token sealed with another key (secret.key lost or replaced)
// gives a 422 telling the admin to delete and re-add it, not a 500.
func TestUndecryptableTokenIs422(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	if err := e.st.SetSetting("public_ipv4", "203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	other, err := secret.Seal(bytes.Repeat([]byte{9}, secret.KeySize), []byte(superToken))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pdb.Exec(`UPDATE cf_tokens SET token_enc=? WHERE id=?`, other, id); err != nil {
		t.Fatal(err)
	}
	f := func() url.Values { return url.Values{"token_id": {strconv.FormatInt(id, 10)}} }
	for _, path := range []string{
		e.ownDNS("/preview"),
		e.ownDNS("/apply"),
		"/settings/dns/preview",
		fmt.Sprintf("/domains/%d/dkim/cleanup", e.own.ID),
	} {
		res := e.post(s, path, f())
		b := expectStatus(t, res, http.StatusUnprocessableEntity, path)
		if !strings.Contains(b, "Bu token çözülemedi; silip yeniden ekleyin") {
			t.Fatalf("%s: message missing:\n%s", path, b)
		}
	}
	if e.cf.writes != 0 {
		t.Fatal("wrote to Cloudflare")
	}
}
