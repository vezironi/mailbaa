package web

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"mailbaa/internal/store"
)

var ariaCurrentRe = regexp.MustCompile(`<a href="([^"]*)" aria-current="page">`)

// currentNav returns the hrefs of the menu items marked as the current page.
func currentNav(page string) []string {
	var out []string
	for _, m := range ariaCurrentRe.FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestLayoutNavActive(t *testing.T) {
	e := newEnv(t)
	d, err := e.st.CreateDomain(store.Domain{Name: "ornek.com", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	mb, err := e.st.CreateMailbox(d.ID, "ali", "password123", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := e.loginAs("admin")
	for _, c := range []struct{ path, want string }{
		{"/", "/"},
		{"/domains", "/domains"},
		{fmt.Sprintf("/domains/%d", d.ID), "/domains"},
		{fmt.Sprintf("/mailboxes/%d", mb.ID), "/domains"},
		{"/domains/new", "/domains"},
		{"/admins", "/admins"},
		{"/settings", "/settings"},
		{"/settings/relay", "/settings"},
		{"/settings/backup", "/settings/backup"},
		{"/cloudflare/tokens", "/cloudflare/tokens"},
		{"/account", "/account"},
		{"/security", "/security"},
	} {
		page := expectStatus(t, e.get(c.path, s.c), 200, c.path)
		if got := currentNav(page); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: aria-current on %v, want [%s]", c.path, got, c.want)
		}
	}
	// A domain admin's menu marks the same items.
	if _, err := e.st.CreateAdmin("dadmin", "password123", "domain", []int64{d.ID}); err != nil {
		t.Fatal(err)
	}
	ds := e.loginAs("dadmin")
	for _, c := range []struct{ path, want string }{
		{"/", "/"},
		{"/domains", "/domains"},
		{fmt.Sprintf("/domains/%d", d.ID), "/domains"},
		{fmt.Sprintf("/mailboxes/%d", mb.ID), "/domains"},
		{"/cloudflare/tokens", "/cloudflare/tokens"},
		{"/account", "/account"},
	} {
		page := expectStatus(t, e.get(c.path, ds.c), 200, "domain admin "+c.path)
		if got := currentNav(page); len(got) != 1 || got[0] != c.want {
			t.Errorf("domain admin %s: aria-current on %v, want [%s]", c.path, got, c.want)
		}
	}
	// The domain page marks "Domainler" by its label as well.
	page := expectStatus(t, e.get(fmt.Sprintf("/domains/%d", d.ID), s.c), 200, "domain")
	if !strings.Contains(page, `<a href="/domains" aria-current="page"><svg class="icon" aria-hidden="true" focusable="false"><use href="/static/icons.svg#i-domains"/></svg><span>Domainler</span></a>`) {
		t.Fatalf("domain page: Domainler not the current menu item:\n%s", page)
	}
}

func TestLayoutMenuPerRole(t *testing.T) {
	e := newScoped(t)
	super := expectStatus(t, e.get("/", e.loginAs("admin").c), 200, "super home")
	dom := expectStatus(t, e.get("/", e.loginAs("dadmin").c), 200, "domain admin home")
	superOnly := []string{`href="/queue"`, `href="/logs"`, `href="/resources"`, `href="/security"`, `href="/admins"`, `href="/settings"`, `href="/settings/backup"`}
	common := []string{`href="/"`, `href="/domains"`, `href="/cloudflare/tokens"`, `href="/account"`, `action="/logout"`}
	for _, h := range append(append([]string{}, superOnly...), common...) {
		if !strings.Contains(super, h) {
			t.Errorf("super admin menu lacks %s", h)
		}
	}
	for _, h := range common {
		if !strings.Contains(dom, h) {
			t.Errorf("domain admin menu lacks %s", h)
		}
	}
	for _, h := range superOnly {
		if strings.Contains(dom, h) {
			t.Errorf("domain admin menu shows %s", h)
		}
	}
}

func TestLayoutLoginHasNoMenu(t *testing.T) {
	e := newEnv(t)
	page := expectStatus(t, e.get("/login", nil), 200, "login")
	if strings.Contains(page, `class="sidebar"`) || strings.Contains(page, "aria-current") {
		t.Fatalf("login page renders the app menu:\n%s", page)
	}
}

var (
	styleAttrRe   = regexp.MustCompile(`(?i)\sstyle\s*=`)
	styleTagRe    = regexp.MustCompile(`(?i)<style[\s>]`)
	scriptTagRe   = regexp.MustCompile(`(?i)<script\b[^>]*>`)
	eventAttrRe   = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	jsURLRe       = regexp.MustCompile(`(?i)href\s*=\s*"\s*javascript:`)
	iconUseRe     = regexp.MustCompile(`template "icon" "([a-z-]+)"`)
	iconSymbolRe  = regexp.MustCompile(`<symbol id="i-([a-z-]+)"`)
	iconLiteralRe = regexp.MustCompile(`icons\.svg#i-([a-z-]+)"`)
)

// The CSP (default-src 'self') blocks inline styles and scripts; none may
// appear in a template.
func TestLayoutNoInlineStyleOrScript(t *testing.T) {
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatalf("templates: %v %v", files, err)
	}
	for _, f := range files {
		b, err := fs.ReadFile(templateFS, f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, re := range []*regexp.Regexp{styleAttrRe, styleTagRe, eventAttrRe, jsURLRe} {
			if m := re.FindString(s); m != "" {
				t.Errorf("%s: inline %q", f, m)
			}
		}
		for _, tag := range scriptTagRe.FindAllString(s, -1) {
			if !strings.Contains(tag, "src=") {
				t.Errorf("%s: inline script %q", f, tag)
			}
		}
	}
}

func TestCSSNoGradient(t *testing.T) {
	b, err := fs.ReadFile(staticFS, "static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "gradient") {
		t.Fatal("app.css uses a gradient")
	}
}

// Every icon the templates reference is drawn in the sprite.
func TestIconsInSprite(t *testing.T) {
	sprite, err := fs.ReadFile(staticFS, "static/icons.svg")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, m := range iconSymbolRe.FindAllStringSubmatch(string(sprite), -1) {
		have[m[1]] = true
	}
	files, _ := fs.Glob(templateFS, "templates/*.html")
	for _, f := range files {
		b, _ := fs.ReadFile(templateFS, f)
		for _, re := range []*regexp.Regexp{iconUseRe, iconLiteralRe} {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				if !have[m[1]] {
					t.Errorf("%s: icon %q not in icons.svg", f, m[1])
				}
			}
		}
	}
}
