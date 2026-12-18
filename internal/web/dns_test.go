package web

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"mailbaa/internal/cloudflare"
	"mailbaa/internal/i18n"
	"mailbaa/internal/secret"
)

const (
	superToken = "superTOKEN_aaaaBBBBccccDDDDeeee1234"
	ownToken   = "domainTOKEN_ffffGGGGhhhhIIII5678"
	testHost   = "mail.example.net"
)

// fakeCF is an in-memory Cloudflare account. Every client built by NewCF
// shares it; the tokens they were built with are recorded.
type fakeCF struct {
	mu        sync.Mutex
	zones     map[string]string // zone name -> id
	recs      map[string][]cloudflare.Record
	nextID    int
	verifyErr error
	tokens    []string
	creates   []cloudflare.Record
	updates   []cloudflare.Record
	deletes   []cloudflare.Record
	writes    int
	writeErr  func(n int) error // called with the 1-based write number
	listErr   map[string]error  // by zone id
}

func newFakeCF() *fakeCF {
	return &fakeCF{
		zones: map[string]string{"own.com": "z-own", "other.com": "z-other", "example.net": "z-net"},
		recs:  map[string][]cloudflare.Record{},
	}
}

func (f *fakeCF) provider(token string) dnsProvider {
	f.mu.Lock()
	f.tokens = append(f.tokens, token)
	f.mu.Unlock()
	return f
}

func (f *fakeCF) VerifyToken(ctx context.Context) error { return f.verifyErr }

func (f *fakeCF) FindZone(ctx context.Context, name string) (cloudflare.Zone, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	labels := strings.Split(strings.ToLower(name), ".")
	for i := 0; len(labels)-i >= 2; i++ {
		cand := strings.Join(labels[i:], ".")
		if id, ok := f.zones[cand]; ok {
			return cloudflare.Zone{ID: id, Name: cand}, nil
		}
	}
	return cloudflare.Zone{}, cloudflare.ErrZoneNotFound
}

func (f *fakeCF) ListRecords(ctx context.Context, zoneID, name string) ([]cloudflare.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.listErr[zoneID]; err != nil {
		return nil, err
	}
	var out []cloudflare.Record
	for _, r := range f.recs[zoneID] {
		if strings.EqualFold(r.Name, name) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeCF) write() error {
	f.writes++
	if f.writeErr != nil {
		return f.writeErr(f.writes)
	}
	return nil
}

func (f *fakeCF) CreateRecord(ctx context.Context, zoneID string, r cloudflare.Record) (cloudflare.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.write(); err != nil {
		return cloudflare.Record{}, err
	}
	f.creates = append(f.creates, r)
	f.nextID++
	r.ID = "r" + strconv.Itoa(f.nextID)
	f.recs[zoneID] = append(f.recs[zoneID], r)
	return r, nil
}

func (f *fakeCF) UpdateRecord(ctx context.Context, zoneID, id string, r cloudflare.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.write(); err != nil {
		return err
	}
	f.updates = append(f.updates, r)
	for i, old := range f.recs[zoneID] {
		if old.ID == id {
			r.ID = id
			f.recs[zoneID][i] = r
			return nil
		}
	}
	return &cloudflare.APIError{Status: 404, Code: 81044}
}

// seed adds an existing record (as if created outside mailbaa).
func (f *fakeCF) seed(zoneID string, r cloudflare.Record) cloudflare.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID = "seed" + strconv.Itoa(f.nextID)
	f.recs[zoneID] = append(f.recs[zoneID], r)
	return r
}

func (f *fakeCF) find(zoneID, typ, name string) []cloudflare.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []cloudflare.Record
	for _, r := range f.recs[zoneID] {
		if r.Type == typ && r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type dnsEnv struct {
	*scoped
	cf   *fakeCF
	logs *syncBuf
	key  []byte
}

func newDNSEnv(t *testing.T) *dnsEnv {
	t.Helper()
	cf := newFakeCF()
	logs := &syncBuf{}
	key := bytes.Repeat([]byte{7}, secret.KeySize)
	e := newScopedWith(t, func(c *Config) {
		c.SecretKey = key
		c.NewCF = cf.provider
		c.Log = logs
	})
	if err := e.st.SetSetting("hostname", testHost); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddDKIMKey(e.own.ID, "mb1", "priv", "PUBKEYOWN"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddDKIMKey(e.other.ID, "mb1", "priv", "PUBKEYOTHER"); err != nil {
		t.Fatal(err)
	}
	return &dnsEnv{scoped: e, cf: cf, logs: logs, key: key}
}

// addToken adds a token through the UI and returns its id.
func (e *dnsEnv) addToken(s session, label, tok string) int64 {
	e.t.Helper()
	res := e.post(s, "/cloudflare/tokens", url.Values{"label": {label}, "token": {tok}})
	expectStatus(e.t, res, http.StatusSeeOther, "add token")
	var id int64
	if err := e.pdb.QueryRow(`SELECT id FROM cf_tokens WHERE label=?`, label).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// tr is the translated text as it appears in HTML.
func tr(key string, args ...any) string {
	return template.HTMLEscapeString(i18n.T("tr", key, args...))
}

var hashRe = regexp.MustCompile(`name="plan_hash" value="([0-9a-f]+)"`)

func planHash(t *testing.T, html string) string {
	t.Helper()
	m := hashRe.FindStringSubmatch(html)
	if m == nil {
		t.Fatalf("no plan_hash in page:\n%s", html)
	}
	return m[1]
}

func (e *dnsEnv) preview(s session, path string, tokenID int64) string {
	e.t.Helper()
	res := e.post(s, path, url.Values{"token_id": {strconv.FormatInt(tokenID, 10)}})
	return expectStatus(e.t, res, 200, "preview "+path)
}

func (e *dnsEnv) apply(s session, path string, tokenID int64, hash string, choices map[int]string, extra ...url.Values) *http.Response {
	f := url.Values{"token_id": {strconv.FormatInt(tokenID, 10)}, "plan_hash": {hash}}
	for _, x := range extra {
		for k, v := range x {
			f[k] = v
		}
	}
	for i, c := range choices {
		f.Set(fmt.Sprintf("choice_%d", i), c)
	}
	return e.post(s, path, f)
}

func (e *dnsEnv) ownDNS(suffix string) string {
	return fmt.Sprintf("/domains/%d/dns%s", e.own.ID, suffix)
}

// Row indexes in dnsplan.DomainRecords order.
const (
	rowMX = iota
	rowSPF
	rowDKIM
	rowDMARC
)

func TestTokenAddVerifiesAndEncrypts(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "Ana hesap", "  "+superToken+"  ")

	var enc, last4 string
	var admin int64
	if err := e.pdb.QueryRow(`SELECT token_enc, last4, admin_id FROM cf_tokens WHERE id=?`, id).Scan(&enc, &last4, &admin); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, superToken) || strings.Contains(enc, "superTOKEN") {
		t.Fatalf("token stored in clear: %q", enc)
	}
	if plain, err := secret.Open(e.key, enc); err != nil || string(plain) != superToken {
		t.Fatalf("sealed token does not open to the trimmed token: %q, %v", plain, err)
	}
	if last4 != "1234" {
		t.Fatalf("last4 = %q", last4)
	}
	if len(e.cf.tokens) != 1 || e.cf.tokens[0] != superToken {
		t.Fatalf("VerifyToken not called with the token: %v", e.cf.tokens)
	}
	page := expectStatus(t, e.get("/cloudflare/tokens", s.c), 200, "token list")
	if !strings.Contains(page, "Ana hesap") || !strings.Contains(page, "1234") || strings.Contains(page, "superTOKEN") {
		t.Fatalf("list must show label and last4 only:\n%s", page)
	}

	// Delete: own token works, then it is gone.
	expectStatus(t, e.post(s, fmt.Sprintf("/cloudflare/tokens/%d/delete", id), nil), http.StatusSeeOther, "delete")
	if toks, _ := e.st.ListCFTokens(admin); len(toks) != 0 {
		t.Fatalf("token not deleted: %v", toks)
	}
}

func TestTokenInvalid422(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.verifyErr = cloudflare.ErrUnauthorized
	s := e.loginAs("admin")
	res := e.post(s, "/cloudflare/tokens", url.Values{"label": {"Yanlış"}, "token": {superToken}})
	page := expectStatus(t, res, http.StatusUnprocessableEntity, "invalid token")
	if !strings.Contains(page, tr("error.cf_token_invalid")) {
		t.Fatalf("no invalid-token message:\n%s", page)
	}
	if strings.Contains(page, superToken) {
		t.Fatal("submitted token echoed back")
	}
	if !strings.Contains(page, `value="Yanlış"`) {
		t.Fatal("label not kept")
	}
	var n int
	e.pdb.QueryRow(`SELECT count(*) FROM cf_tokens`).Scan(&n)
	if n != 0 {
		t.Fatalf("invalid token stored (%d rows)", n)
	}
	// Malformed tokens are refused without asking Cloudflare.
	e.cf.verifyErr = nil
	before := len(e.cf.tokens)
	for _, bad := range []string{"", "has space inside", strings.Repeat("a", 600)} {
		res := e.post(s, "/cloudflare/tokens", url.Values{"label": {"x"}, "token": {bad}})
		expectStatus(t, res, http.StatusUnprocessableEntity, "malformed token "+bad)
	}
	if len(e.cf.tokens) != before {
		t.Fatal("malformed token sent to Cloudflare")
	}
}

func TestDomainAdminCannotUseOthersToken(t *testing.T) {
	e := newDNSEnv(t)
	sup := e.loginAs("admin")
	supID := e.addToken(sup, "super", superToken)
	d := e.loginAs("dadmin")

	page := expectStatus(t, e.get("/cloudflare/tokens", d.c), 200, "dadmin tokens")
	if strings.Contains(page, ">super<") || strings.Contains(page, "1234") {
		t.Fatalf("other admin's token listed:\n%s", page)
	}
	expectStatus(t, e.get(e.ownDNS(""), d.c), 200, "own dns page")
	expectStatus(t, e.post(d, e.ownDNS("/preview"), url.Values{"token_id": {strconv.FormatInt(supID, 10)}}), 404, "preview with other's token")
	expectStatus(t, e.apply(d, e.ownDNS("/apply"), supID, strings.Repeat("0", 64), nil), 404, "apply with other's token")
	expectStatus(t, e.post(d, fmt.Sprintf("/cloudflare/tokens/%d/delete", supID), nil), 404, "delete other's token")
	if toks, _ := e.st.ListCFTokens(1); len(toks) != 1 {
		t.Fatalf("super's token touched: %v", toks)
	}
	if len(e.cf.tokens) != 1 { // only the super's own verification
		t.Fatalf("other's token was used: %d clients", len(e.cf.tokens))
	}
}

func TestDomainAdminDNSOtherDomain404(t *testing.T) {
	e := newDNSEnv(t)
	d := e.loginAs("dadmin")
	id := e.addToken(d, "mine", ownToken)
	other := fmt.Sprintf("/domains/%d/dns", e.other.ID)
	expectStatus(t, e.get(other, d.c), 404, "other dns page")
	expectStatus(t, e.post(d, other+"/preview", url.Values{"token_id": {strconv.FormatInt(id, 10)}}), 404, "other preview")
	expectStatus(t, e.apply(d, other+"/apply", id, strings.Repeat("0", 64), nil), 404, "other apply")
	expectStatus(t, e.get("/domains/9999/dns", d.c), 404, "missing domain")
	if len(e.cf.tokens) != 1 {
		t.Fatalf("Cloudflare used for an out-of-scope domain: %v", len(e.cf.tokens))
	}
}

func TestPreviewShowsConflictsWithDefaultSkip(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:_spf.google.com ~all"))
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)

	for _, want := range []string{
		tr("dns.reason.spf_merge"),
		"v=spf1 mx include:_spf.google.com ~all", // suggested merge shown
		tr("dns.purpose.mx"),
		tr("dns.kind.create"),
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("preview lacks %q:\n%s", want, page)
		}
	}
	name := fmt.Sprintf("choice_%d", rowSPF)
	skip := regexp.MustCompile(`name="` + name + `" value="skip"[^>]*checked`)
	if !skip.MatchString(page) {
		t.Fatalf("skip is not the default for the SPF conflict:\n%s", page)
	}
	for _, v := range []string{"merge", "overwrite"} {
		if !strings.Contains(page, `name="`+name+`" value="`+v+`"`) {
			t.Fatalf("no %s option", v)
		}
	}
	if regexp.MustCompile(`value="(merge|overwrite)"[^>]*checked`).MatchString(page) {
		t.Fatal("a destructive option is preselected")
	}
	if e.cf.writes != 0 {
		t.Fatal("preview wrote to Cloudflare")
	}
}

func TestApplyCreatesRecordsNotProxied(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply")

	if len(e.cf.creates) != 9 || len(e.cf.updates) != 0 {
		t.Fatalf("creates=%d updates=%d", len(e.cf.creates), len(e.cf.updates))
	}
	for _, r := range e.cf.creates {
		if r.Proxied == nil || *r.Proxied || r.TTL != 1 {
			t.Fatalf("record not proxied=false ttl=1: %+v", r)
		}
	}
	if mx := e.cf.find("z-own", "MX", "own.com"); len(mx) != 1 || mx[0].Content != testHost || *mx[0].Priority != 10 {
		t.Fatalf("MX: %+v", mx)
	}
	if dk := e.cf.find("z-own", "TXT", "mb1._domainkey.own.com"); len(dk) != 1 || !strings.HasSuffix(dk[0].Content, "p=PUBKEYOWN") {
		t.Fatalf("DKIM: %+v", dk)
	}
	if !strings.Contains(page, tr("dns.result.created")) {
		t.Fatalf("result page:\n%s", page)
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "dns apply admin=admin domain=own.com type=MX name=own.com action=create result=ok") {
		t.Fatalf("apply not logged:\n%s", logs)
	}
	if n := strings.Count(logs, "dns apply "); n != 9 {
		t.Fatalf("%d log lines, want 9", n)
	}
}

func TestApplySkipsConflictByDefault(t *testing.T) {
	e := newDNSEnv(t)
	spf := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:_spf.google.com ~all"))
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply")

	got := e.cf.find("z-own", "TXT", "own.com")
	if len(got) != 1 || got[0] != spf {
		t.Fatalf("existing SPF changed or a second SPF added: %+v", got)
	}
	if len(e.cf.updates) != 0 || len(e.cf.creates) != 8 {
		t.Fatalf("creates=%d updates=%d", len(e.cf.creates), len(e.cf.updates))
	}
	if !strings.Contains(page, tr("dns.result.skipped")) {
		t.Fatalf("skip not reported:\n%s", page)
	}
}

func TestApplyMergeSPF(t *testing.T) {
	e := newDNSEnv(t)
	spf := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:_spf.google.com ~all"))
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, map[int]string{rowSPF: "merge"}), 200, "apply")

	got := e.cf.find("z-own", "TXT", "own.com")
	if len(got) != 1 || got[0].ID != spf.ID || got[0].Content != "v=spf1 mx include:_spf.google.com ~all" {
		t.Fatalf("SPF after merge: %+v", got)
	}
	if got[0].Proxied == nil || *got[0].Proxied || got[0].TTL != 1 {
		t.Fatalf("merged record: %+v", got[0])
	}
}

func TestApplyOverwriteSPFReplacesExisting(t *testing.T) {
	e := newDNSEnv(t)
	spf := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:_spf.google.com ~all"))
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, map[int]string{rowSPF: "overwrite"}), 200, "apply")
	got := e.cf.find("z-own", "TXT", "own.com")
	if len(got) != 1 || got[0].ID != spf.ID || got[0].Content != "v=spf1 mx -all" {
		t.Fatalf("SPF after overwrite: %+v", got)
	}
}

func TestApplyRefusesChoicesNotOffered(t *testing.T) {
	e := newDNSEnv(t)
	// Two SPF records: only skip is offered; a forged overwrite must not
	// touch either. A foreign MX: only skip/add; overwrite must not touch it.
	a := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 a -all"))
	b := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 include:x.com -all"))
	p := uint16(5)
	mx := cloudflare.NewRecord("MX", "own.com", "mx.google.com")
	mx.Priority = &p
	mx = e.cf.seed("z-own", mx)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)
	if strings.Contains(page, fmt.Sprintf(`name="choice_%d" value="overwrite"`, rowSPF)) ||
		strings.Contains(page, fmt.Sprintf(`name="choice_%d" value="overwrite"`, rowMX)) {
		t.Fatalf("overwrite offered where it must not be:\n%s", page)
	}
	if !strings.Contains(page, fmt.Sprintf(`name="choice_%d" value="add"`, rowMX)) {
		t.Fatal("MX add option missing")
	}
	hash := planHash(t, page)
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash,
		map[int]string{rowSPF: "overwrite", rowMX: "overwrite"}), 200, "apply")
	if got := e.cf.find("z-own", "TXT", "own.com"); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("SPF records changed: %+v", got)
	}
	if got := e.cf.find("z-own", "MX", "own.com"); len(got) != 1 || got[0] != mx {
		t.Fatalf("MX changed: %+v", got)
	}

	// Add creates ours next to the foreign MX and leaves it alone.
	hash = planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, map[int]string{rowMX: "add"}), 200, "apply add")
	got := e.cf.find("z-own", "MX", "own.com")
	if len(got) != 2 || got[0] != mx || got[1].Content != testHost {
		t.Fatalf("MX after add: %+v", got)
	}
}

func TestApplyPlanChanged409(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 a -all"))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), http.StatusConflict, "changed")
	if !strings.Contains(page, tr("dns.error.changed")) {
		t.Fatalf("no changed message:\n%s", page)
	}
	if e.cf.writes != 0 {
		t.Fatal("wrote despite changed plan")
	}
	// The 409 page is a fresh preview that can be applied directly.
	if planHash(t, page) == hash {
		t.Fatal("409 page carries the stale hash")
	}
}

func TestApplyBusy409(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	srv := e.h.(*Server)
	unlock, ok := srv.lockApply(fmt.Sprintf("domain:%d", e.own.ID))
	if !ok {
		t.Fatal("lock not free")
	}
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), http.StatusConflict, "busy")
	if !strings.Contains(page, tr("dns.error.busy")) {
		t.Fatalf("no busy message:\n%s", page)
	}
	unlock()
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "after unlock")
}

func TestApplyPartialForbidden(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.writeErr = func(n int) error {
		if n == 1 {
			return nil
		}
		return cloudflare.ErrUnauthorized
	}
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	page := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "partial")
	if n := strings.Count(page, tr("dns.result.created")); n != 1 {
		t.Fatalf("%d created rows, want 1:\n%s", n, page)
	}
	if n := strings.Count(page, tr("dns.error.cf_forbidden")); n != 8 {
		t.Fatalf("%d forbidden rows, want 8:\n%s", n, page)
	}
	if e.cf.writes != 9 {
		t.Fatalf("stopped after the first error: %d writes", e.cf.writes)
	}
	if !strings.Contains(e.logs.String(), "result=err") {
		t.Fatalf("failure not logged:\n%s", e.logs.String())
	}
}

func TestApplySecondRunAllKeep(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	hash := planHash(t, e.preview(s, e.ownDNS("/preview"), id))
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "first")
	writes := e.cf.writes

	page := e.preview(s, e.ownDNS("/preview"), id)
	if strings.Contains(page, `class="kind-create"`) || strings.Contains(page, `name="choice_`) {
		t.Fatalf("second preview is not all-keep:\n%s", page)
	}
	if !strings.Contains(page, tr("dns.no_changes")) {
		t.Fatalf("no 'nothing to do' message:\n%s", page)
	}
	res := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, planHash(t, page), nil), 200, "second")
	if e.cf.writes != writes {
		t.Fatal("second run wrote to Cloudflare")
	}
	if n := strings.Count(res, tr("dns.result.unchanged")); n != 9 {
		t.Fatalf("%d unchanged rows, want 9", n)
	}
}

func TestPreviewIncludesDomainAliases(t *testing.T) {
	e := newDNSEnv(t)
	if err := e.st.CreateDomainAlias("alias.own.com", e.own.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateDomainAlias("elsewhere.org", e.own.ID); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)
	if !strings.Contains(page, "mb1._domainkey.alias.own.com") {
		t.Fatalf("alias DKIM missing:\n%s", page)
	}
	if !strings.Contains(page, tr("dns.warn.zone_not_found", "elsewhere.org")) {
		t.Fatalf("missing-zone warning for alias:\n%s", page)
	}
	hash := planHash(t, page)
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil), 200, "apply")
	if dk := e.cf.find("z-own", "TXT", "mb1._domainkey.alias.own.com"); len(dk) != 1 || !strings.HasSuffix(dk[0].Content, "p=PUBKEYOWN") {
		t.Fatalf("alias DKIM: %+v", dk)
	}
	if len(e.cf.creates) != 18 {
		t.Fatalf("creates=%d, want 18", len(e.cf.creates))
	}
}

func TestPreviewZoneNotFound(t *testing.T) {
	e := newDNSEnv(t)
	delete(e.cf.zones, "own.com")
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	res := e.post(s, e.ownDNS("/preview"), url.Values{"token_id": {strconv.FormatInt(id, 10)}})
	page := expectStatus(t, res, http.StatusUnprocessableEntity, "no zone")
	if !strings.Contains(page, tr("dns.error.zone_not_found", "own.com")) || strings.Contains(page, "plan_hash") {
		t.Fatalf("page:\n%s", page)
	}
}

func TestDNSPageManualMode(t *testing.T) {
	e := newDNSEnv(t)
	d := e.loginAs("dadmin")
	page := expectStatus(t, e.get(e.ownDNS(""), d.c), 200, "dns page")
	for _, want := range []string{"own.com. MX 10 mail.example.net.", `&#34;v=spf1 mx -all&#34;`, "/cloudflare/tokens"} {
		if !strings.Contains(page, want) {
			t.Fatalf("dns page lacks %q:\n%s", want, page)
		}
	}
	dom := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", e.own.ID), d.c), 200, "domain page")
	if !strings.Contains(dom, e.ownDNS("")) {
		t.Fatal("domain page has no wizard link")
	}
}

func TestSettingsSuperOnly(t *testing.T) {
	e := newDNSEnv(t)
	d := e.loginAs("dadmin")
	expectStatus(t, e.get("/settings", d.c), 403, "get settings")
	expectStatus(t, e.post(d, "/settings", url.Values{"public_ipv4": {"203.0.113.9"}}), 403, "post settings")
	expectStatus(t, e.post(d, "/settings/dns/preview", url.Values{"token_id": {"1"}}), 403, "server preview")
	expectStatus(t, e.post(d, "/settings/dns/apply", url.Values{"token_id": {"1"}}), 403, "server apply")
	if _, err := e.st.GetSetting("public_ipv4"); err == nil {
		t.Fatal("domain admin changed a setting")
	}
	home := expectStatus(t, e.get("/", d.c), 200, "home")
	if strings.Contains(home, `href="/settings"`) {
		t.Fatal("settings link shown to domain admin")
	}
}

func TestSettingsValidatesIPs(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	for _, f := range []url.Values{
		{"public_ipv4": {"2001:db8::1"}},
		{"public_ipv4": {"999.1.1.1"}},
		{"public_ipv6": {"203.0.113.9"}},
		{"public_ipv6": {"::ffff:203.0.113.9"}},
		{"public_ipv4": {"::ffff:203.0.113.9"}},
	} {
		expectStatus(t, e.post(s, "/settings", f), http.StatusUnprocessableEntity, fmt.Sprint(f))
	}
	expectStatus(t, e.post(s, "/settings", url.Values{"public_ipv4": {" 203.0.113.9 "}, "public_ipv6": {"2001:DB8::1"}}), http.StatusSeeOther, "valid")
	if v, _ := e.st.GetSetting("public_ipv4"); v != "203.0.113.9" {
		t.Fatalf("ipv4 = %q", v)
	}
	if v, _ := e.st.GetSetting("public_ipv6"); v != "2001:db8::1" {
		t.Fatalf("ipv6 = %q", v)
	}
	expectStatus(t, e.post(s, "/settings", url.Values{"public_ipv4": {""}, "public_ipv6": {""}}), http.StatusSeeOther, "empty")
	if v, err := e.st.GetSetting("public_ipv6"); err != nil || v != "" {
		t.Fatalf("ipv6 after clearing = %q, %v", v, err)
	}
}

func TestSettingsDefaultFromEnv(t *testing.T) {
	e := newScopedWith(t, func(c *Config) { c.DefaultPublicIP = "198.51.100.4" })
	s := e.loginAs("admin")
	page := expectStatus(t, e.get("/settings", s.c), 200, "settings")
	if !strings.Contains(page, `value="198.51.100.4"`) {
		t.Fatalf("env default not shown:\n%s", page)
	}
}

func TestServerRecordsPreview(t *testing.T) {
	e := newDNSEnv(t)
	old := e.cf.seed("z-net", cloudflare.NewRecord("A", testHost, "192.0.2.50"))
	s := e.loginAs("admin")
	expectStatus(t, e.post(s, "/settings", url.Values{"public_ipv4": {"203.0.113.9"}, "public_ipv6": {"2001:db8::1"}}), http.StatusSeeOther, "save")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, "/settings/dns/preview", id)
	for _, want := range []string{testHost, "203.0.113.9", "2001:db8::1", tr("dns.reason.other_address"), "192.0.2.50"} {
		if !strings.Contains(page, want) {
			t.Fatalf("server preview lacks %q:\n%s", want, page)
		}
	}
	hash := planHash(t, page)
	// Default: the foreign A stays, AAAA is created.
	expectStatus(t, e.apply(s, "/settings/dns/apply", id, hash, nil), 200, "apply")
	if a := e.cf.find("z-net", "A", testHost); len(a) != 1 || a[0] != old {
		t.Fatalf("A touched without a choice: %+v", a)
	}
	if aaaa := e.cf.find("z-net", "AAAA", testHost); len(aaaa) != 1 || aaaa[0].Content != "2001:db8::1" {
		t.Fatalf("AAAA: %+v", aaaa)
	}
	// Overwrite replaces the A record in place.
	hash = planHash(t, e.preview(s, "/settings/dns/preview", id))
	expectStatus(t, e.apply(s, "/settings/dns/apply", id, hash, map[int]string{0: "overwrite"}), 200, "overwrite")
	if a := e.cf.find("z-net", "A", testHost); len(a) != 1 || a[0].ID != old.ID || a[0].Content != "203.0.113.9" {
		t.Fatalf("A after overwrite: %+v", a)
	}
	if !strings.Contains(e.logs.String(), "domain="+testHost+" type=A name="+testHost+" action=update result=ok") {
		t.Fatalf("server apply log:\n%s", e.logs.String())
	}
}

func TestTokenNeverInLogsOrHTML(t *testing.T) {
	e := newDNSEnv(t)
	var std syncBuf
	log.SetOutput(&std)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	e.cf.writeErr = func(n int) error {
		if n%2 == 0 {
			return &cloudflare.APIError{Status: 400, Code: 81057, Message: "bad " + ownToken}
		}
		return nil
	}
	d := e.loginAs("dadmin")
	var pages []string
	res := e.post(d, "/cloudflare/tokens", url.Values{"label": {"mine"}, "token": {ownToken}})
	pages = append(pages, body(t, res))
	pages = append(pages, expectStatus(t, e.get("/cloudflare/tokens", d.c), 200, "list"))
	var id int64
	e.pdb.QueryRow(`SELECT id FROM cf_tokens`).Scan(&id)
	pages = append(pages, expectStatus(t, e.get(e.ownDNS(""), d.c), 200, "dns"))
	p := e.preview(d, e.ownDNS("/preview"), id)
	pages = append(pages, p)
	pages = append(pages, body(t, e.apply(d, e.ownDNS("/apply"), id, planHash(t, p), nil)))
	e.cf.verifyErr = cloudflare.ErrUnauthorized
	pages = append(pages, body(t, e.post(d, "/cloudflare/tokens", url.Values{"label": {"x"}, "token": {ownToken}})))

	for i, pg := range pages {
		if strings.Contains(pg, ownToken) || strings.Contains(pg, "domainTOKEN") {
			t.Fatalf("page %d contains the token:\n%s", i, pg)
		}
	}
	if strings.Contains(e.logs.String(), "domainTOKEN") || strings.Contains(std.String(), "domainTOKEN") {
		t.Fatalf("token logged:\n%s\n%s", e.logs.String(), std.String())
	}
	if !strings.Contains(pages[4], "81057") {
		t.Fatalf("API error code not shown:\n%s", pages[4])
	}
}

// Every Reason/Purpose key dnsplan can emit has a Turkish text.
func TestDNSPlanKeysTranslated(t *testing.T) {
	src, err := os.ReadFile("../dnsplan/plan.go")
	if err != nil {
		t.Fatal(err)
	}
	keys := regexp.MustCompile(`"(dns\.(?:reason|purpose)\.[a-z0-9_]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(keys) < 25 {
		t.Fatalf("found only %d keys", len(keys))
	}
	var missing []string
	for _, k := range keys {
		if i18n.T("tr", k[1]) == k[1] {
			missing = append(missing, k[1])
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("untranslated: %v", missing)
	}
}

func TestUpdateRowsNeedTheirCheckbox(t *testing.T) {
	e := newDNSEnv(t)
	p20 := uint16(20)
	mx := cloudflare.NewRecord("MX", "own.com", testHost)
	mx.Priority, mx.TTL, mx.Comment = &p20, 300, "mx-c"
	mx = e.cf.seed("z-own", mx)
	dk := cloudflare.NewRecord("TXT", "mb1._domainkey.own.com", "v=DKIM1; k=rsa; p=OLDKEY")
	dk.TTL, dk.Comment = 3600, "keep me"
	dk = e.cf.seed("z-own", dk)
	on := true
	cn := cloudflare.NewRecord("CNAME", "autoconfig.own.com", testHost)
	cn.Proxied = &on
	cn = e.cf.seed("z-own", cn)
	spf := e.cf.seed("z-own", cloudflare.NewRecord("TXT", "own.com", "v=spf1 a -all"))
	const rowAutoconfig = 4

	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)
	for _, i := range []int{rowMX, rowDKIM, rowAutoconfig} {
		if !regexp.MustCompile(fmt.Sprintf(`name="update_%d" value="1"[^>]*checked`, i)).MatchString(page) {
			t.Fatalf("update row %d has no checked box:\n%s", i, page)
		}
	}
	if strings.Contains(page, fmt.Sprintf(`name="update_%d"`, rowSPF)) {
		t.Fatal("checkbox on a non-update row")
	}
	for _, want := range []string{
		tr("dns.update_change", "MX 20 "+testHost, "10 "+testHost),
		tr("dns.reason.mx_priority", 10),
		`class="kind-update"`, `class="kind-conflict"`, `class="kind-create"`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("preview lacks %q:\n%s", want, page)
		}
	}

	// MX and DKIM checked, autoconfig unchecked, a forged update_ on the SPF conflict.
	hash := planHash(t, page)
	res := expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, nil, url.Values{
		fmt.Sprintf("update_%d", rowMX):   {"1"},
		fmt.Sprintf("update_%d", rowDKIM): {"1"},
		fmt.Sprintf("update_%d", rowSPF):  {"1"},
	}), 200, "apply")
	got := e.cf.find("z-own", "MX", "own.com")
	if len(got) != 1 || got[0].ID != mx.ID || *got[0].Priority != 10 || got[0].TTL != 300 || got[0].Comment != "mx-c" || *got[0].Proxied {
		t.Fatalf("MX after update: %+v", got)
	}
	got = e.cf.find("z-own", "TXT", "mb1._domainkey.own.com")
	if len(got) != 1 || got[0].ID != dk.ID || !strings.HasSuffix(got[0].Content, "p=PUBKEYOWN") || got[0].TTL != 3600 || got[0].Comment != "keep me" {
		t.Fatalf("DKIM after update: %+v", got)
	}
	if got := e.cf.find("z-own", "CNAME", "autoconfig.own.com"); len(got) != 1 || got[0] != cn {
		t.Fatalf("unchecked row changed: %+v", got)
	}
	if got := e.cf.find("z-own", "TXT", "own.com"); len(got) != 1 || got[0] != spf {
		t.Fatalf("forged update_ changed the SPF conflict: %+v", got)
	}
	if len(e.cf.updates) != 2 {
		t.Fatalf("%d updates, want 2", len(e.cf.updates))
	}
	if !strings.Contains(res, tr("dns.result.skipped")) {
		t.Fatalf("unchecked row not reported as skipped:\n%s", res)
	}
}

func TestMXOursNextToForeignIsInformational(t *testing.T) {
	e := newDNSEnv(t)
	p := uint16(5)
	foreign := cloudflare.NewRecord("MX", "own.com", "mx.google.com")
	foreign.Priority = &p
	e.cf.seed("z-own", foreign)
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)
	if !strings.Contains(page, tr("dns.reason.other_mx_add")) || !strings.Contains(page, tr("dns.choice.add")) {
		t.Fatalf("add case text:\n%s", page)
	}
	hash := planHash(t, page)
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, hash, map[int]string{rowMX: "add"}), 200, "add")

	page = e.preview(s, e.ownDNS("/preview"), id)
	if strings.Contains(page, `name="choice_`) || strings.Contains(page, `type="submit">`+tr("dns.apply_button")) {
		t.Fatalf("informational MX conflict still asks for a choice/apply:\n%s", page)
	}
	if !strings.Contains(page, tr("dns.reason.other_mx_ours")) || strings.Contains(page, tr("dns.reason.other_mx_add")) {
		t.Fatalf("ours-present text:\n%s", page)
	}
}

func TestTokenVerifyOtherErrorsUnreachable(t *testing.T) {
	e := newDNSEnv(t)
	s := e.loginAs("admin")
	for _, err := range []error{&cloudflare.APIError{Status: 500, Code: 1000}, context.DeadlineExceeded} {
		e.cf.verifyErr = err
		res := e.post(s, "/cloudflare/tokens", url.Values{"label": {"x"}, "token": {superToken}})
		page := expectStatus(t, res, http.StatusBadGateway, fmt.Sprint(err))
		if !strings.Contains(page, tr("error.cf_unreachable")) || strings.Contains(page, tr("error.cf_token_invalid")) {
			t.Fatalf("%v: page:\n%s", err, page)
		}
	}
}

func TestAliasListForbiddenWarns(t *testing.T) {
	e := newDNSEnv(t)
	e.cf.zones["alias.org"] = "z-alias"
	e.cf.listErr = map[string]error{"z-alias": cloudflare.ErrUnauthorized}
	if err := e.st.CreateDomainAlias("alias.org", e.own.ID); err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	id := e.addToken(s, "t", superToken)
	page := e.preview(s, e.ownDNS("/preview"), id)
	if !strings.Contains(page, tr("dns.warn.zone_forbidden", "alias.org")) || strings.Contains(page, "_domainkey.alias.org") {
		t.Fatalf("alias list error not a warning:\n%s", page)
	}
	expectStatus(t, e.apply(s, e.ownDNS("/apply"), id, planHash(t, page), nil), 200, "apply")
	if len(e.cf.creates) != 9 {
		t.Fatalf("creates=%d", len(e.cf.creates))
	}
}
