// Command shots seeds a fresh mailbaa panel through its own forms and saves
// PNG screenshots of every panel page at desktop and phone widths (some
// also at 1024 and 900 px). It runs inside the screenshot container
// (test/ui/screenshots.sh), next to the panel, the fake Cloudflare API and
// Chromium; it is not part of the mailbaa build.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chromedp/chromedp"
)

// ownPNG matches the files this program writes; only those are removed
// before a run, never anything else in the output directory.
var ownPNG = regexp.MustCompile(`^\d{2,3}-[a-z0-9]+(-[a-z0-9]+)*-(desktop|laptop|tablet|mobile)\.png$`)

func removeOwn(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range ents {
		if !e.IsDir() && ownPNG.MatchString(e.Name()) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				log.Fatal(err)
			}
		}
	}
}

type viewport struct {
	name          string
	width, height int64
	mobile        bool
}

var viewports = []viewport{
	{"desktop", 1440, 900, false},
	{"laptop", 1024, 768, false},
	{"tablet", 900, 1000, false},
	{"mobile", 390, 844, true},
}

// Seed data: one long name (60+ characters) to test wrapping, one IDN, and
// ornek.test, the zone the fake Cloudflare API (test/e2e/cfmock) serves.
const (
	shortDomain = "ornek.com.tr"
	longDomain  = "posta-sunucusu-icin-uzun-bir-ad.kurumsal-ornek-sirketi.com.tr"
	idnDomain   = "şirket.com.tr"
	cfDomain    = "ornek.test"
	cfToken     = "test-token" // the only token cfmock accepts
	password    = "password123"
)

// agentDown makes the fake agent answer 503 (the "agent unreachable" shots).
var agentDown atomic.Bool

// fakeAgent stands in for both mailbaa-agents (the container maps the
// postfix and dovecot hostnames to 127.0.0.1): quota usage for the seeded
// mailboxes, two deferred messages and some log lines. Screenshot seed
// data only.
func fakeAgent(addr string) {
	mib := int64(1 << 20)
	quota := []map[string]any{
		{"address": "ali@" + shortDomain, "bytes": 734 * mib},
		{"address": "ayse@" + shortDomain, "bytes": 1331 * mib},
		{"address": "destek@" + shortDomain, "bytes": 96 * mib},
		{"address": "fatura@" + shortDomain, "bytes": 12 * mib},
		{"address": "bilgi-islem-departmani-duyurulari@" + longDomain, "bytes": 220 * mib},
		{"address": "info@xn--irket-idb.com.tr", "bytes": 3 * mib},
	}
	now := time.Now().Unix()
	queue := []map[string]any{
		{"id": "4F2A91C03B", "queue": "deferred", "sender": "ali@" + shortDomain, "recipients": []string{"satis@example.net"},
			"size": 48213, "arrival": now - 3600, "reason": "connect to mx.example.net[192.0.2.25]:25: Connection timed out"},
		{"id": "7D1E55B2A9", "queue": "deferred", "sender": "destek@" + shortDomain, "recipients": []string{"musteri@example.org"},
			"size": 9120, "arrival": now - 600, "reason": "host mx.example.org[198.51.100.7] said: 450 4.2.0 Mailbox busy"},
	}
	t := time.Now().UTC().Add(-20 * time.Minute)
	stamp := func(i int) string { return t.Add(time.Duration(i) * 37 * time.Second).Format(time.RFC3339) }
	logs := []string{
		stamp(0) + " mail postfix/smtpd[412]: connect from mx.example.net[192.0.2.25]",
		stamp(1) + " mail postfix/smtpd[412]: 3B1C2A0F4E: client=mx.example.net[192.0.2.25]",
		stamp(2) + " mail postfix/cleanup[418]: 3B1C2A0F4E: message-id=<20261218101500.4411@example.net>",
		stamp(3) + " mail postfix/qmgr[97]: 3B1C2A0F4E: from=<satis@example.net>, size=18233, nrcpt=1 (queue active)",
		stamp(4) + " mail postfix/lmtp[421]: 3B1C2A0F4E: to=<ali@" + shortDomain + ">, relay=dovecot[172.31.249.10]:24, delay=0.31, delays=0.12/0.01/0.05/0.13, dsn=2.0.0, status=sent (250 2.0.0 <ali@" + shortDomain + "> qH1kJ0Y7Y2Y9AQAA8m1nKQ Saved)",
		stamp(5) + " mail postfix/qmgr[97]: 3B1C2A0F4E: removed",
		stamp(6) + " mail postfix/smtp[430]: 4F2A91C03B: to=<satis@example.net>, relay=none, delay=3601, delays=3571/0.02/30/0, dsn=4.4.1, status=deferred (connect to mx.example.net[192.0.2.25]:25: Connection timed out)",
		stamp(7) + " mail postfix/smtpd[412]: disconnect from mx.example.net[192.0.2.25] ehlo=2 starttls=1 mail=1 rcpt=1 data=1 quit=1 commands=7",
	}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		if agentDown.Load() {
			http.Error(w, `{"error":"down"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /quota", func(w http.ResponseWriter, r *http.Request) { reply(w, quota) })
	mux.HandleFunc("GET /queue", func(w http.ResponseWriter, r *http.Request) { reply(w, queue) })
	mux.HandleFunc("GET /logs", func(w http.ResponseWriter, r *http.Request) { reply(w, logs) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { reply(w, map[string]any{}) })
	go func() { log.Fatal(http.ListenAndServe(addr, mux)) }()
}

// totpCode is RFC 6238 (SHA-1, 30 s, 6 digits), enough to finish the 2FA
// setup the panel shows.
func totpCode(secret string, now time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil {
		log.Fatalf("totp secret %q: %v", secret, err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

func main() {
	base := flag.String("base", "http://localhost:8080", "panel URL (must be localhost: the session cookie is Secure)")
	out := flag.String("out", "/out", "output directory")
	chrome := flag.String("chrome", "/usr/bin/chromium", "Chromium binary")
	agentAddr := flag.String("agent", "", "serve a fake mailbaa-agent on this address (empty: none)")
	flag.Parse()
	if *agentAddr != "" {
		fakeAgent(*agentAddr)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	removeOwn(*out)
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(*chrome),
		chromedp.NoSandbox,
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("font-render-hinting", "none"),
	)
	actx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancel()
	// Newer Chromium sends CDP enum values this cdproto does not know;
	// those events are irrelevant here, so their decode errors are dropped.
	ctx, cancel := chromedp.NewContext(actx, chromedp.WithErrorf(func(string, ...any) {}))
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	r := &runner{ctx: ctx, base: *base, out: *out}
	r.run()
	if r.failed {
		os.Exit(1)
	}
}

type runner struct {
	ctx    context.Context
	base   string
	out    string
	n      int
	failed bool
}

func (r *runner) must(what string, actions ...chromedp.Action) {
	if err := chromedp.Run(r.ctx, actions...); err != nil {
		log.Fatalf("%s: %v", what, err)
	}
}

func (r *runner) url(path string) string { return r.base + path }

// openAll opens every "add new" disclosure so its fields can be filled.
var openAll = chromedp.Evaluate(`document.querySelectorAll('details').forEach(d => d.open = true)`, nil)

// submit fills fields (CSS selector -> value) and submits the form that
// holds the first one, then waits for the next page.
func (r *runner) submit(what, path string, fields [][2]string, button string) string {
	var loc string
	acts := []chromedp.Action{}
	if path != "" {
		acts = append(acts, chromedp.Navigate(r.url(path)), chromedp.WaitReady("body", chromedp.ByQuery), openAll)
	}
	for _, f := range fields {
		if f[1] == "" {
			continue
		}
		acts = append(acts, chromedp.WaitVisible(f[0], chromedp.ByQuery), chromedp.SetValue(f[0], f[1], chromedp.ByQuery))
	}
	acts = append(acts,
		chromedp.Click(button, chromedp.ByQuery),
		chromedp.Sleep(400*time.Millisecond),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.Location(&loc),
	)
	r.must(what, acts...)
	return strings.TrimPrefix(loc, r.base)
}

func (r *runner) login(user string) {
	r.submit("login "+user, "/login", [][2]string{{"#username", user}, {"#password", password}}, `form[action="/login"] button[type="submit"]`)
}

func (r *runner) logout() {
	r.must("logout", chromedp.EmulateViewport(viewports[0].width, viewports[0].height), chromedp.Navigate(r.url("/account")),
		chromedp.WaitReady("body", chromedp.ByQuery), chromedp.Click(`.topbar-user button[type="submit"]`, chromedp.ByQuery), chromedp.WaitVisible("#username", chromedp.ByQuery))
}

// pick returns the viewports named in list ("desktop,mobile"); empty
// means desktop and mobile, the two widths every page is shot at.
func pick(list string) []viewport {
	if list == "" {
		list = "desktop,mobile"
	}
	var vs []viewport
	for _, v := range viewports {
		for _, n := range strings.Split(list, ",") {
			if n == v.name {
				vs = append(vs, v)
			}
		}
	}
	return vs
}

func emulate(v viewport) chromedp.Action {
	opts := []chromedp.EmulateViewportOption{chromedp.EmulateScale(1)}
	if v.mobile {
		opts = append(opts, chromedp.EmulateMobile, chromedp.EmulateTouch)
	}
	return chromedp.EmulateViewport(v.width, v.height, opts...)
}

func (r *runner) save(name string, v viewport, acts []chromedp.Action) {
	var buf []byte
	if strings.HasSuffix(name, "-menu") {
		// The open drawer is a viewport state: no full-page capture.
		acts = append(acts, chromedp.CaptureScreenshot(&buf))
	} else {
		acts = append(acts, chromedp.FullScreenshot(&buf, 100))
	}
	if err := chromedp.Run(r.ctx, acts...); err != nil {
		log.Printf("shot %s %s: %v", name, v.name, err)
		r.failed = true
		return
	}
	r.n++
	file := filepath.Join(r.out, fmt.Sprintf("%02d-%s-%s.png", r.n, name, v.name))
	if err := os.WriteFile(file, buf, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Println(file)
}

// shot loads path at each listed viewport; prep runs after load (e.g.
// opening the menu).
func (r *runner) shot(name, path, list string, prep ...chromedp.Action) {
	for _, v := range pick(list) {
		acts := []chromedp.Action{emulate(v), chromedp.Navigate(r.url(path)), chromedp.WaitReady("body", chromedp.ByQuery)}
		acts = append(acts, prep...)
		acts = append(acts, chromedp.Sleep(400*time.Millisecond))
		r.save(name, v, acts)
	}
}

// shotHere captures the page already loaded (a POST result that cannot be
// reloaded) at each listed viewport, by resizing it.
func (r *runner) shotHere(name, list string) {
	for _, v := range pick(list) {
		r.save(name, v, []chromedp.Action{emulate(v), chromedp.Sleep(400 * time.Millisecond)})
	}
	r.must("reset viewport", emulate(viewports[0]))
}

func (r *runner) createDomain(name string) string {
	loc := r.submit("create "+name, "/domains/new", [][2]string{{"#name", name}}, `form[action="/domains"] button[type="submit"]`)
	if !strings.HasPrefix(loc, "/domains/") {
		log.Fatalf("create %s: landed on %s", name, loc)
	}
	return strings.TrimPrefix(loc, "/domains/")
}

func (r *runner) createMailbox(domainID, local, display, quota string) {
	r.submit("mailbox "+local, "/domains/"+domainID, [][2]string{
		{"#mb_local", local}, {"#mb_password", password}, {"#mb_display", display}, {"#mb_quota", quota},
	}, fmt.Sprintf(`form[action="/domains/%s/mailboxes"] button[type="submit"]`, domainID))
}

func (r *runner) run() {
	r.shot("login", "/login", "")
	r.shot("mailbox-login", "/me/login", "")

	r.login("admin")
	r.shot("cftokens-empty", "/cloudflare/tokens", "desktop")
	r.shot("domain-new", "/domains/new", "")
	short := r.createDomain(shortDomain)
	long := r.createDomain(longDomain)
	idn := r.createDomain(idnDomain)
	cf := r.createDomain(cfDomain)
	r.createMailbox(short, "ali", "Ali Yılmaz", "2048")
	r.createMailbox(short, "ayse", "Ayşe Demir", "2048")
	r.createMailbox(short, "destek", "Destek", "1024")
	r.createMailbox(short, "fatura", "", "")
	r.createMailbox(long, "bilgi-islem-departmani-duyurulari", "Bilgi İşlem Departmanı Duyuruları", "")
	r.createMailbox(idn, "info", "", "")
	r.submit("alias", "/domains/"+short, [][2]string{
		{"#al_local", "info"}, {"#al_targets", "ali@" + shortDomain + "\nayse@" + shortDomain},
	}, fmt.Sprintf(`form[action="/domains/%s/aliases"] button[type="submit"]`, short))
	r.must("domain admin",
		chromedp.Navigate(r.url("/admins")),
		chromedp.WaitVisible("#username", chromedp.ByQuery),
		chromedp.SetValue("#username", "bayi", chromedp.ByQuery),
		chromedp.SetValue(`form[action="/admins"] #password`, password, chromedp.ByQuery),
		chromedp.SetValue("#role", "domain", chromedp.ByQuery),
		chromedp.Click(fmt.Sprintf(`form[action="/admins"] input[name="domains"][value="%s"]`, short), chromedp.ByQuery),
		chromedp.Click(`form[action="/admins"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.Sleep(500*time.Millisecond),
		chromedp.WaitReady("body", chromedp.ByQuery),
	)

	var mailboxPath string
	r.must("find mailbox", chromedp.Navigate(r.url("/domains/"+short)),
		chromedp.AttributeValue(`a[href^="/mailboxes/"]`, "href", &mailboxPath, nil, chromedp.ByQuery))

	r.shot("overview", "/", "desktop,laptop,tablet,mobile")
	r.shot("overview-menu", "/", "mobile", chromedp.Click(".menu-btn", chromedp.ByQuery))
	agentDown.Store(true)
	r.shot("overview-agentdown", "/", "desktop")
	r.shot("queue-agentdown", "/queue", "desktop")
	agentDown.Store(false)
	r.shot("domains", "/domains", "")
	r.shot("domain", "/domains/"+short, "desktop,laptop,tablet,mobile")
	r.shot("domain-long", "/domains/"+long, "")
	// A rejected new mailbox (the address exists): the form re-opens with
	// the error above it.
	r.submit("duplicate mailbox", "/domains/"+short, [][2]string{
		{"#mb_local", "ali"}, {"#mb_password", password},
	}, fmt.Sprintf(`form[action="/domains/%s/mailboxes"] button[type="submit"]`, short))
	r.shotHere("domain-error", "desktop")
	r.shot("mailbox", mailboxPath, "")
	r.shot("admins", "/admins", "")
	r.shot("queue", "/queue", "")
	r.shot("logs", "/logs", "")
	r.shot("resources", "/resources", "")
	r.shot("security", "/security", "")
	r.shot("settings", "/settings", "")
	r.shot("relay", "/settings/relay", "")
	r.submit("backup now", "/settings/backup", nil, `form[action="/settings/backup/run"] button[type="submit"]`)
	r.shot("backup", "/settings/backup", "")

	r.submit("cf token", "/cloudflare/tokens", [][2]string{{"#cf_label", "Ana hesap"}, {"#cf_token", cfToken}},
		`form[action="/cloudflare/tokens"] button[type="submit"]`)
	r.shot("cftokens", "/cloudflare/tokens", "")
	r.shot("dns", "/domains/"+cf+"/dns", "")
	r.must("dns preview", emulate(viewports[0]), chromedp.Navigate(r.url("/domains/"+cf+"/dns")),
		chromedp.WaitVisible("#token_id", chromedp.ByQuery),
		chromedp.Click(`form[action$="/dns/preview"] button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("table.plan", chromedp.ByQuery))
	r.shotHere("dns-preview", "desktop,tablet,mobile")
	r.must("dns apply", chromedp.Click(`.apply-bar button[type="submit"]`, chromedp.ByQuery),
		chromedp.WaitVisible("table.dns.data", chromedp.ByQuery))
	r.shotHere("dns-result", "")

	r.shot("account", "/account", "")
	r.shot("account-2fa-setup", "/account/2fa", "")
	var secret string
	r.must("2fa secret", emulate(viewports[0]), chromedp.Navigate(r.url("/account/2fa")),
		chromedp.Text("#totp-secret", &secret, chromedp.ByQuery))
	r.submit("2fa enable", "", [][2]string{{"#code", totpCode(secret, time.Now())}}, `form[action="/account/2fa/enable"] button[type="submit"]`)
	r.shotHere("account-2fa-codes", "")
	r.shot("account-2fa", "/account/2fa", "")
	r.logout()
	r.login("admin") // now stops at the second step
	r.shotHere("login-2fa", "")

	r.submit("mailbox login", "/me/login", [][2]string{{"#address", "ali@" + shortDomain}, {"#password", password}},
		`form[action="/me/login"] button[type="submit"]`)
	r.shot("me", "/me", "")

	r.login("bayi")
	r.shot("domainadmin-overview", "/", "desktop,tablet,mobile")
	r.shot("domainadmin-menu", "/", "mobile", chromedp.Click(".menu-btn", chromedp.ByQuery))
}
