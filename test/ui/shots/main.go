// Command shots seeds a fresh mailbaa panel through its own forms and saves
// PNG screenshots of the main pages at desktop and phone widths. It runs
// inside the screenshot container (test/ui/screenshots.sh), next to the
// panel and Chromium; it is not part of the mailbaa build.
package main

import (
	"context"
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
var ownPNG = regexp.MustCompile(`^\d{2}-(login|mailbox-login|overview|overview-menu|overview-agentdown|domains|domain|domain-long|mailbox|admins|settings|queue|account|domainadmin-overview|domainadmin-menu)-(desktop|tablet|mobile)\.png$`)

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
	{"tablet", 900, 1000, false},
	{"mobile", 390, 844, true},
}

// Seed data: one long name (60+ characters) to test wrapping, one IDN.
const (
	shortDomain = "ornek.com.tr"
	longDomain  = "posta-sunucusu-icin-uzun-bir-ad.kurumsal-ornek-sirketi.com.tr"
	idnDomain   = "şirket.com.tr"
	password    = "password123"
)

// agentDown makes the fake agent answer 503 (the "agent unreachable" shots).
var agentDown atomic.Bool

// fakeAgent stands in for both mailbaa-agents (the container maps the
// postfix and dovecot hostnames to 127.0.0.1): quota usage for the seeded
// mailboxes and two deferred messages. Screenshot seed data only.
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
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { reply(w, map[string]any{}) })
	go func() { log.Fatal(http.ListenAndServe(addr, mux)) }()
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
	ctx, cancel = context.WithTimeout(ctx, 5*time.Minute)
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

// submit fills fields (CSS selector -> value) and submits the form that
// holds the first one, then waits for the next page.
func (r *runner) submit(what, path string, fields [][2]string, button string) string {
	var loc string
	acts := []chromedp.Action{}
	if path != "" {
		acts = append(acts, chromedp.Navigate(r.url(path)))
	}
	for _, f := range fields {
		if f[1] == "" {
			continue
		}
		acts = append(acts, chromedp.WaitVisible(f[0], chromedp.ByQuery), chromedp.SetValue(f[0], f[1], chromedp.ByQuery))
	}
	acts = append(acts,
		chromedp.Click(button, chromedp.ByQuery),
		chromedp.Sleep(300*time.Millisecond),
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

// shot saves path at every viewport; prep runs after load (e.g. opening
// the menu) and only on the viewports it is given for.
func (r *runner) shot(name, path string, only string, prep ...chromedp.Action) {
	for _, v := range viewports {
		if only != "" && v.name != only {
			continue
		}
		opts := []chromedp.EmulateViewportOption{chromedp.EmulateScale(1)}
		if v.mobile {
			opts = append(opts, chromedp.EmulateMobile, chromedp.EmulateTouch)
		}
		var buf []byte
		acts := []chromedp.Action{
			chromedp.EmulateViewport(v.width, v.height, opts...),
			chromedp.Navigate(r.url(path)),
			chromedp.WaitReady("body", chromedp.ByQuery),
		}
		acts = append(acts, prep...)
		acts = append(acts, chromedp.Sleep(400*time.Millisecond))
		if strings.HasSuffix(name, "-menu") {
			// The open drawer is a viewport state: no full-page capture.
			acts = append(acts, chromedp.CaptureScreenshot(&buf))
		} else {
			acts = append(acts, chromedp.FullScreenshot(&buf, 100))
		}
		if err := chromedp.Run(r.ctx, acts...); err != nil {
			log.Printf("shot %s %s: %v", name, v.name, err)
			r.failed = true
			continue
		}
		r.n++
		file := filepath.Join(r.out, fmt.Sprintf("%02d-%s-%s.png", r.n, name, v.name))
		if err := os.WriteFile(file, buf, 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println(file)
	}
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
	r.shot("mailbox-login", "/me/login", "desktop")

	r.login("admin")
	short := r.createDomain(shortDomain)
	long := r.createDomain(longDomain)
	idn := r.createDomain(idnDomain)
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

	r.shot("overview", "/", "")
	r.shot("overview-menu", "/", "mobile", chromedp.Click(".menu-btn", chromedp.ByQuery))
	agentDown.Store(true)
	r.shot("overview-agentdown", "/", "desktop")
	agentDown.Store(false)
	r.shot("domains", "/domains", "")
	r.shot("domain", "/domains/"+short, "")
	r.shot("domain-long", "/domains/"+long, "")
	r.shot("mailbox", mailboxPath, "")
	r.shot("admins", "/admins", "")
	r.shot("settings", "/settings", "")
	r.shot("queue", "/queue", "desktop")
	r.shot("account", "/account", "desktop")
	r.logout()

	r.login("bayi")
	r.shot("domainadmin-overview", "/", "")
	r.shot("domainadmin-menu", "/", "mobile", chromedp.Click(".menu-btn", chromedp.ByQuery))
}
