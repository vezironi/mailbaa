package dnsplan

import (
	"reflect"
	"strings"
	"testing"

	"mailbaa/internal/cloudflare"
)

var testParams = DomainParams{
	Domain:        "ornek.com",
	Hostname:      "mail.host.com",
	DKIMSelector:  "mb1",
	DKIMPublicB64: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
}

func boolp(b bool) *bool    { return &b }
func u16p(v uint16) *uint16 { return &v }
func rec(id, typ, name, content string) cloudflare.Record {
	return cloudflare.Record{ID: id, Type: typ, Name: name, Content: content, TTL: 1, Proxied: boolp(false)}
}
func mxRec(id, name string, prio uint16, target string) cloudflare.Record {
	r := rec(id, "MX", name, target)
	r.Priority = u16p(prio)
	return r
}

// apply simulates the wizard applying all Create/Update actions.
func apply(actions []Action, existing []cloudflare.Record) []cloudflare.Record {
	out := append([]cloudflare.Record(nil), existing...)
	n := 0
	for _, a := range actions {
		switch a.Kind {
		case Create:
			n++
			r := a.Want.Record()
			r.ID = "new" + string(rune('a'+n))
			out = append(out, r)
		case Update:
			for i := range out {
				if out[i].ID == a.Existing.ID {
					r := a.Want.Record()
					r.ID = a.Existing.ID
					out[i] = r
				}
			}
		}
	}
	return out
}

func kinds(actions []Action) []ActionKind {
	var k []ActionKind
	for _, a := range actions {
		k = append(k, a.Kind)
	}
	return k
}

func TestDomainRecordsExact(t *testing.T) {
	got := DomainRecords(testParams)
	srv := func(port uint16, target string) *cloudflare.SRVData {
		return &cloudflare.SRVData{Priority: 0, Weight: 1, Port: port, Target: target}
	}
	want := []Want{
		{Type: "MX", Name: "ornek.com", Content: "mail.host.com", Priority: 10, Purpose: "dns.purpose.mx"},
		{Type: "TXT", Name: "ornek.com", Content: "v=spf1 mx -all", Purpose: "dns.purpose.spf"},
		{Type: "TXT", Name: "mb1._domainkey.ornek.com", Content: "v=DKIM1; k=rsa; p=" + testParams.DKIMPublicB64, Purpose: "dns.purpose.dkim"},
		{Type: "TXT", Name: "_dmarc.ornek.com", Content: "v=DMARC1; p=quarantine; rua=mailto:postmaster@ornek.com", Purpose: "dns.purpose.dmarc"},
		{Type: "CNAME", Name: "autoconfig.ornek.com", Content: "mail.host.com", Purpose: "dns.purpose.autoconfig"},
		{Type: "CNAME", Name: "autodiscover.ornek.com", Content: "mail.host.com", Purpose: "dns.purpose.autodiscover"},
		{Type: "SRV", Name: "_submissions._tcp.ornek.com", SRV: srv(465, "mail.host.com"), Purpose: "dns.purpose.srv_submissions"},
		{Type: "SRV", Name: "_imaps._tcp.ornek.com", SRV: srv(993, "mail.host.com"), Purpose: "dns.purpose.srv_imaps"},
		{Type: "SRV", Name: "_autodiscover._tcp.ornek.com", SRV: srv(443, "autodiscover.ornek.com"), Purpose: "dns.purpose.srv_autodiscover"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DomainRecords mismatch:\n got %+v\nwant %+v", got, want)
	}

	p := testParams
	p.SPFInclude = "relay.example.net"
	if c := DomainRecords(p)[1].Content; c != "v=spf1 mx include:relay.example.net -all" {
		t.Fatalf("SPF with include = %q", c)
	}
}

func TestServerRecords(t *testing.T) {
	got := ServerRecords("Mail.Host.com.", []string{"192.0.2.1"}, []string{"2001:db8::1"})
	want := []Want{
		{Type: "A", Name: "mail.host.com", Content: "192.0.2.1", Purpose: "dns.purpose.a"},
		{Type: "AAAA", Name: "mail.host.com", Content: "2001:db8::1", Purpose: "dns.purpose.aaaa"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestPlanAllCreate(t *testing.T) {
	want := DomainRecords(testParams)
	acts := Plan(want, nil)
	if len(acts) != len(want) {
		t.Fatalf("len %d", len(acts))
	}
	for i, a := range acts {
		if a.Kind != Create || a.Existing != nil || !reflect.DeepEqual(a.Want, want[i]) {
			t.Errorf("%d: %+v", i, a)
		}
	}
}

func TestPlanAllKeepIdempotent(t *testing.T) {
	want := append(DomainRecords(testParams), ServerRecords("mail.host.com", []string{"192.0.2.1"}, nil)...)
	// Start with some existing state needing update/unproxy.
	existing := []cloudflare.Record{
		rec("d1", "TXT", "mb1._domainkey.ornek.com", "v=DKIM1; k=rsa; p=OLDKEY"),
		func() cloudflare.Record {
			r := rec("c1", "CNAME", "autoconfig.ornek.com", "mail.host.com")
			r.Proxied = boolp(true)
			return r
		}(),
		rec("x1", "TXT", "ornek.com", "google-site-verification=abc"),
	}
	first := Plan(want, existing)
	second := Plan(want, apply(first, existing))
	for i, a := range second {
		if a.Kind != Keep {
			t.Errorf("%d %s %s: kind %v reason %s", i, a.Want.Type, a.Want.Name, a.Kind, a.Reason)
		}
	}
	if PlanHash(second) != PlanHash(Plan(want, apply(first, existing))) {
		t.Fatal("hash not stable on re-plan")
	}
}

func TestPlanUnproxy(t *testing.T) {
	want := DomainRecords(testParams)[4:5] // autoconfig CNAME
	tests := []struct {
		name   string
		ex     cloudflare.Record
		kind   ActionKind
		reason string
	}{
		{"proxied match", func() cloudflare.Record {
			r := rec("c", "CNAME", "autoconfig.ornek.com", "mail.host.com.")
			r.Proxied = boolp(true)
			return r
		}(), Update, "dns.reason.unproxy"},
		{"unproxied match", rec("c", "CNAME", "autoconfig.ornek.com", "MAIL.host.com"), Keep, "dns.reason.ok"},
		{"proxied other target", func() cloudflare.Record {
			r := rec("c", "CNAME", "autoconfig.ornek.com", "other.com")
			r.Proxied = boolp(true)
			return r
		}(), Conflict, "dns.reason.other_cname"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Plan(want, []cloudflare.Record{tc.ex})[0]
			if a.Kind != tc.kind || a.Reason != tc.reason || a.Existing == nil || a.Existing.ID != "c" {
				t.Fatalf("got %v %s %+v", a.Kind, a.Reason, a.Existing)
			}
		})
	}
	// A record proxied too.
	aw := ServerRecords("mail.host.com", []string{"192.0.2.1"}, nil)
	ar := rec("a", "A", "mail.host.com", "192.0.2.1")
	ar.Proxied = boolp(true)
	if a := Plan(aw, []cloudflare.Record{ar})[0]; a.Kind != Update || a.Reason != "dns.reason.unproxy" {
		t.Fatalf("A proxied: %v %s", a.Kind, a.Reason)
	}
}

func TestPlanDKIMUpdate(t *testing.T) {
	want := DomainRecords(testParams)[2:3]
	name := "mb1._domainkey.ornek.com"
	pub := testParams.DKIMPublicB64
	tests := []struct {
		name    string
		content string
		kind    ActionKind
	}{
		{"different key", "v=DKIM1; k=rsa; p=OTHERKEY", Update},
		{"same key chunked", `"v=DKIM1; k=rsa; p=` + pub[:20] + `" "` + pub[20:] + `"`, Keep},
		{"same key spaced", "v=DKIM1;k=rsa;   p=" + pub[:10] + " " + pub[10:], Keep},
		{"same key one pair quotes", `"v=DKIM1; k=rsa; p=` + pub + `"`, Keep},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Plan(want, []cloudflare.Record{rec("d", "TXT", name, tc.content)})[0]
			if a.Kind != tc.kind || a.Existing == nil || a.Existing.ID != "d" {
				t.Fatalf("got %v %+v", a.Kind, a.Existing)
			}
		})
	}
}

func spfWant(include string) []Want {
	p := testParams
	p.SPFInclude = include
	return DomainRecords(p)[1:2]
}

func TestSPFMergeKeepsQualifier(t *testing.T) {
	tests := []struct {
		existing, include, suggested string
	}{
		{"v=spf1 include:_spf.google.com ~all", "", "v=spf1 mx include:_spf.google.com ~all"},
		{"v=spf1 include:_spf.google.com -all", "", "v=spf1 mx include:_spf.google.com -all"},
		{"v=spf1 a ip4:192.0.2.0/24", "", "v=spf1 mx a ip4:192.0.2.0/24"},
		{`"v=spf1 include:_spf.google.com ?all"`, "", "v=spf1 mx include:_spf.google.com ?all"},
		{"v=spf1 include:a.com redirect=_spf.b.com", "", ""},
		{"v=spf1 include:_spf.google.com ~all", "relay.example.net", "v=spf1 mx include:relay.example.net include:_spf.google.com ~all"},
		{"v=spf1 mx ~all", "relay.example.net", "v=spf1 mx include:relay.example.net ~all"},
	}
	for _, tc := range tests {
		t.Run(tc.existing+"/"+tc.include, func(t *testing.T) {
			ex := []cloudflare.Record{rec("s", "TXT", "ornek.com", tc.existing), rec("o", "TXT", "ornek.com", "other=1")}
			acts := Plan(spfWant(tc.include), ex)
			if len(acts) != 1 {
				t.Fatalf("len %d", len(acts))
			}
			a := acts[0]
			if a.Kind != Conflict || a.Reason != "dns.reason.spf_merge" || a.Existing == nil || a.Existing.ID != "s" {
				t.Fatalf("got %v %s %+v", a.Kind, a.Reason, a.Existing)
			}
			if a.Suggested != tc.suggested {
				t.Fatalf("suggested %q, want %q", a.Suggested, tc.suggested)
			}
		})
	}
}

func TestSPFAlreadyHasMxKeep(t *testing.T) {
	tests := []struct {
		existing, include string
	}{
		{"v=spf1 mx a ~all", ""},
		{"v=spf1 +MX include:x.com ~all", ""},
		{"v=spf1 mx -all", ""},
		{"v=spf1 mx include:relay.example.net ~all", "relay.example.net"},
	}
	for _, tc := range tests {
		t.Run(tc.existing, func(t *testing.T) {
			a := Plan(spfWant(tc.include), []cloudflare.Record{rec("s", "TXT", "ornek.com", tc.existing)})[0]
			if a.Kind != Keep || a.Existing == nil || a.Existing.ID != "s" || a.Suggested != "" {
				t.Fatalf("got %v %s %+v", a.Kind, a.Reason, a.Existing)
			}
			if tc.existing != "v=spf1 mx -all" && a.Reason != "dns.reason.spf_ok" {
				t.Fatalf("reason %s", a.Reason)
			}
		})
	}
	// "-mx" does not authorize us.
	a := Plan(spfWant(""), []cloudflare.Record{rec("s", "TXT", "ornek.com", "v=spf1 -mx ~all")})[0]
	if a.Kind != Conflict || a.Suggested != "v=spf1 mx -mx ~all" {
		t.Fatalf("-mx: %v %q", a.Kind, a.Suggested)
	}
}

func TestTwoSPFRecords(t *testing.T) {
	ex := []cloudflare.Record{
		rec("s1", "TXT", "ornek.com", "v=spf1 include:a.com ~all"),
		rec("s2", "TXT", "ornek.com", "v=spf1 mx -all"),
	}
	a := Plan(spfWant(""), ex)[0]
	if a.Kind != Conflict || a.Suggested != "" || a.Reason != "dns.reason.multiple_spf" {
		t.Fatalf("got %v %q %s", a.Kind, a.Suggested, a.Reason)
	}
	if a.Existing == nil || a.Existing.ID != "s1" || len(a.Others) != 1 || a.Others[0].ID != "s2" {
		t.Fatalf("existing/others %+v %+v", a.Existing, a.Others)
	}
}

func TestOtherMXConflict(t *testing.T) {
	want := DomainRecords(testParams)[0:1]
	tests := []struct {
		name   string
		ex     []cloudflare.Record
		kind   ActionKind
		reason string
		others int
	}{
		{"exact", []cloudflare.Record{mxRec("m", "ornek.com", 10, "mail.host.com.")}, Keep, "dns.reason.ok", 0},
		{"priority only", []cloudflare.Record{mxRec("m", "ornek.com", 20, "mail.host.com")}, Update, "dns.reason.mx_priority", 0},
		{"only others", []cloudflare.Record{mxRec("m", "ornek.com", 1, "aspmx.l.google.com")}, Conflict, "dns.reason.other_mx", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Plan(want, tc.ex)[0]
			if a.Kind != tc.kind || a.Reason != tc.reason || a.Existing == nil || a.Existing.ID != "m" || len(a.Others) != tc.others {
				t.Fatalf("got %v %s %+v others=%d", a.Kind, a.Reason, a.Existing, len(a.Others))
			}
		})
	}
	// Ours plus others: Existing is the first foreign MX, ours goes last in Others.
	ex := []cloudflare.Record{mxRec("m", "ornek.com", 10, "mail.host.com"), mxRec("g", "ornek.com", 5, "aspmx.l.google.com"), mxRec("h", "ornek.com", 10, "alt1.google.com")}
	a := Plan(want, ex)[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.other_mx" || a.Existing == nil || a.Existing.ID != "g" {
		t.Fatalf("ours+others: %v %s %+v", a.Kind, a.Reason, a.Existing)
	}
	if len(a.Others) != 2 || a.Others[0].ID != "h" || a.Others[1].ID != "m" {
		t.Fatalf("others %+v", a.Others)
	}
}

func TestCNAMEvsAConflict(t *testing.T) {
	cname := DomainRecords(testParams)[4:5]
	a := Plan(cname, []cloudflare.Record{rec("a", "A", "autoconfig.ornek.com", "192.0.2.9")})[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.cname_conflict" || a.Existing.ID != "a" {
		t.Fatalf("cname vs A: %v %s", a.Kind, a.Reason)
	}
	a = Plan(cname, []cloudflare.Record{rec("t", "TXT", "autoconfig.ornek.com", "hello")})[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.cname_conflict" {
		t.Fatalf("cname vs TXT: %v %s", a.Kind, a.Reason)
	}
	// The other way around: TXT/A wanted where a CNAME exists.
	dmarc := DomainRecords(testParams)[3:4]
	a = Plan(dmarc, []cloudflare.Record{rec("c", "CNAME", "_dmarc.ornek.com", "dmarc.provider.com")})[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.cname_conflict" {
		t.Fatalf("TXT vs CNAME: %v %s", a.Kind, a.Reason)
	}
	srvA := ServerRecords("mail.host.com", []string{"192.0.2.1"}, nil)
	a = Plan(srvA, []cloudflare.Record{rec("c", "CNAME", "mail.host.com", "elsewhere.com")})[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.cname_conflict" {
		t.Fatalf("A vs CNAME: %v %s", a.Kind, a.Reason)
	}
}

func TestDMARC(t *testing.T) {
	want := DomainRecords(testParams)[3:4]
	tests := []struct {
		content string
		kind    ActionKind
	}{
		{"v=DMARC1; p=quarantine; rua=mailto:postmaster@ornek.com", Keep},
		{`"v=DMARC1;p=quarantine;  rua=mailto:postmaster@ornek.com"`, Keep},
		{"v=DMARC1; p=reject", Conflict},
	}
	for _, tc := range tests {
		a := Plan(want, []cloudflare.Record{rec("d", "TXT", "_dmarc.ornek.com", tc.content)})[0]
		if a.Kind != tc.kind || a.Existing == nil {
			t.Errorf("%q: got %v", tc.content, a.Kind)
		}
	}
	// Unrelated TXT at _dmarc is ignored.
	if a := Plan(want, []cloudflare.Record{rec("x", "TXT", "_dmarc.ornek.com", "foo")})[0]; a.Kind != Create {
		t.Errorf("unrelated TXT: %v", a.Kind)
	}
}

func TestSRV(t *testing.T) {
	want := DomainRecords(testParams)[6:7]
	withData := func(prio, weight, port uint16, target string) cloudflare.Record {
		r := rec("s", "SRV", "_submissions._tcp.ornek.com", "")
		r.Data = &cloudflare.SRVData{Priority: prio, Weight: weight, Port: port, Target: target}
		return r
	}
	tests := []struct {
		name string
		ex   cloudflare.Record
		kind ActionKind
	}{
		{"data match", withData(0, 1, 465, "Mail.Host.com."), Keep},
		{"content match", func() cloudflare.Record {
			r := rec("s", "SRV", "_submissions._tcp.ornek.com", "1 465 mail.host.com")
			r.Priority = u16p(0)
			return r
		}(), Keep},
		{"other port", withData(0, 1, 587, "mail.host.com"), Conflict},
	}
	for _, tc := range tests {
		a := Plan(want, []cloudflare.Record{tc.ex})[0]
		if a.Kind != tc.kind {
			t.Errorf("%s: got %v %s", tc.name, a.Kind, a.Reason)
		}
	}
}

func TestNameCaseAndDot(t *testing.T) {
	want := DomainRecords(testParams)
	ex := []cloudflare.Record{
		mxRec("m", "Ornek.COM.", 10, "MAIL.HOST.COM."),
		rec("s", "txt", "ORNEK.com.", "v=spf1 mx -all"),
		rec("c", "CNAME", "AutoConfig.Ornek.COM.", "mail.host.com."),
	}
	acts := Plan(want, ex)
	for i := 0; i < 2; i++ {
		if acts[i].Kind != Keep {
			t.Fatalf("%d: %v %s", i, acts[i].Kind, acts[i].Reason)
		}
	}
	if acts[4].Kind != Keep {
		t.Fatalf("cname: %v", acts[4].Kind)
	}
	// DomainParams themselves are normalized.
	p := testParams
	p.Domain, p.Hostname = "Ornek.COM.", "Mail.Host.Com."
	if !reflect.DeepEqual(DomainRecords(p), DomainRecords(testParams)) {
		t.Fatal("DomainRecords not normalized")
	}
}

func TestManualLines(t *testing.T) {
	want := DomainRecords(testParams)
	want = append(want, ServerRecords("mail.host.com", []string{"192.0.2.1"}, nil)...)
	got := ManualLines(want)
	exp := []string{
		"ornek.com. MX 10 mail.host.com.",
		`ornek.com. TXT "v=spf1 mx -all"`,
		`mb1._domainkey.ornek.com. TXT "v=DKIM1; k=rsa; p=` + testParams.DKIMPublicB64 + `"`,
		`_dmarc.ornek.com. TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@ornek.com"`,
		"autoconfig.ornek.com. CNAME mail.host.com.",
		"autodiscover.ornek.com. CNAME mail.host.com.",
		"_submissions._tcp.ornek.com. SRV 0 1 465 mail.host.com.",
		"_imaps._tcp.ornek.com. SRV 0 1 993 mail.host.com.",
		"_autodiscover._tcp.ornek.com. SRV 0 1 443 autodiscover.ornek.com.",
		"mail.host.com. A 192.0.2.1",
	}
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(exp, "\n"))
	}

	long := strings.Repeat("A", 400)
	p := testParams
	p.DKIMPublicB64 = long
	line := ManualLines(DomainRecords(p)[2:3])[0]
	content := "v=DKIM1; k=rsa; p=" + long
	wantLine := `mb1._domainkey.ornek.com. TXT "` + content[:255] + `" "` + content[255:] + `"`
	if line != wantLine {
		t.Fatalf("long TXT line:\n%s", line)
	}
	// Chunked form normalizes back to the same content.
	if normTXT(strings.TrimPrefix(line, "mb1._domainkey.ornek.com. TXT ")) != content {
		t.Fatal("chunked content does not round-trip")
	}
}

func TestPlanHashStable(t *testing.T) {
	want := DomainRecords(testParams)
	ex := []cloudflare.Record{mxRec("m", "ornek.com", 1, "aspmx.l.google.com"), rec("s", "TXT", "ornek.com", "v=spf1 include:x.com ~all")}
	h1 := PlanHash(Plan(want, ex))
	h2 := PlanHash(Plan(want, ex))
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("unstable: %s %s", h1, h2)
	}
	// Reason/Purpose do not affect the hash.
	acts := Plan(want, ex)
	acts[0].Reason, acts[0].Want.Purpose = "x", "y"
	if PlanHash(acts) != h1 {
		t.Fatal("hash depends on Reason/Purpose")
	}
	// Order does not affect the hash.
	acts = Plan(want, ex)
	acts[0], acts[1] = acts[1], acts[0]
	if PlanHash(acts) != h1 {
		t.Fatal("hash depends on order")
	}
	// A changed existing record ID changes it.
	ex2 := []cloudflare.Record{mxRec("m2", "ornek.com", 1, "aspmx.l.google.com"), ex[1]}
	if PlanHash(Plan(want, ex2)) == h1 {
		t.Fatal("hash ignores existing IDs")
	}
	// A different kind changes it.
	if PlanHash(Plan(want, nil)) == h1 {
		t.Fatal("hash ignores kinds")
	}
}

func TestActionKindNames(t *testing.T) {
	if kinds(nil) != nil || Create.String() != "create" || Conflict.String() != "conflict" {
		t.Fatal("kind names")
	}
}

func TestDKIMForeignTXT(t *testing.T) {
	want := DomainRecords(testParams)[2:3]
	name := "mb1._domainkey.ornek.com"
	pub := testParams.DKIMPublicB64
	tests := []struct {
		name   string
		ex     []cloudflare.Record
		kind   ActionKind
		reason string
		exID   string
	}{
		{"unrelated TXT only", []cloudflare.Record{rec("x", "TXT", name, "some-verification=abc")}, Conflict, "dns.reason.foreign_txt", "x"},
		{"dkim plus unrelated", []cloudflare.Record{rec("x", "TXT", name, "hello"), rec("d", "TXT", name, "v=DKIM1; k=rsa; p="+pub)}, Conflict, "dns.reason.multiple_txt", "d"},
		{"two dkim", []cloudflare.Record{rec("d1", "TXT", name, "v=DKIM1; p=A"), rec("d2", "TXT", name, "v=DKIM1; p=B")}, Conflict, "dns.reason.multiple_dkim", "d1"},
		{"one dkim other key", []cloudflare.Record{rec("d", "TXT", name, "v=DKIM1; k=rsa; p=OLD")}, Update, "dns.reason.dkim_changed", "d"},
		{"dkim without v tag", []cloudflare.Record{rec("d", "TXT", name, "k=rsa; p=OLD")}, Update, "dns.reason.dkim_changed", "d"},
		{"dmarc at selector", []cloudflare.Record{rec("x", "TXT", name, "v=DMARC1; p=none")}, Conflict, "dns.reason.foreign_txt", "x"},
		{"p tag not base64", []cloudflare.Record{rec("x", "TXT", name, "foo=bar; p=xyz!")}, Conflict, "dns.reason.foreign_txt", "x"},
		{"bare base64 p tag", []cloudflare.Record{rec("d", "TXT", name, "p=MIIB AAAA+/==")}, Update, "dns.reason.dkim_changed", "d"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := Plan(want, tc.ex)[0]
			if a.Kind != tc.kind || a.Reason != tc.reason || a.Existing == nil || a.Existing.ID != tc.exID {
				t.Fatalf("got %v %s %+v", a.Kind, a.Reason, a.Existing)
			}
		})
	}
}

func TestSPFEdgeCases(t *testing.T) {
	tests := []struct {
		name, existing, include string
		kind                    ActionKind
		suggested               string
	}{
		{"uppercase tag", "V=SPF1 include:x.com ~all", "", Conflict, "v=spf1 mx include:x.com ~all"},
		{"tab after tag", "v=spf1\tmx\t-all", "", Keep, ""},
		{"plus all", "v=spf1 include:x.com +all", "", Conflict, "v=spf1 mx include:x.com +all"},
		{"no all", "v=spf1 include:x.com", "", Conflict, "v=spf1 mx include:x.com"},
		{"mx after all", "v=spf1 include:x.com ~all mx", "", Conflict, "v=spf1 mx include:x.com ~all mx"},
		{"include after all", "v=spf1 mx ~all include:relay.example.net", "relay.example.net", Conflict, "v=spf1 mx include:relay.example.net ~all include:relay.example.net"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acts := Plan(spfWant(tc.include), []cloudflare.Record{rec("s", "TXT", "ornek.com", tc.existing)})
			a := acts[0]
			if a.Kind != tc.kind || a.Suggested != tc.suggested || a.Existing == nil || a.Existing.ID != "s" {
				t.Fatalf("got %v %q %s", a.Kind, a.Suggested, a.Reason)
			}
		})
	}
}

func TestTwoDMARCRecords(t *testing.T) {
	want := DomainRecords(testParams)[3:4]
	ex := []cloudflare.Record{
		rec("d1", "TXT", "_dmarc.ornek.com", "v=DMARC1; p=quarantine; rua=mailto:postmaster@ornek.com"),
		rec("d2", "TXT", "_dmarc.ornek.com", "v=DMARC1;p=none"),
	}
	a := Plan(want, ex)[0]
	if a.Kind != Conflict || a.Reason != "dns.reason.multiple_dmarc" || a.Existing.ID != "d1" || len(a.Others) != 1 {
		t.Fatalf("got %v %s %+v", a.Kind, a.Reason, a.Others)
	}
}

func TestApexCNAMEBlocksMXAndSPF(t *testing.T) {
	want := DomainRecords(testParams)[0:2]
	ex := []cloudflare.Record{rec("c", "CNAME", "ornek.com", "something.pages.dev")}
	for i, a := range Plan(want, ex) {
		if a.Kind != Conflict || a.Reason != "dns.reason.cname_conflict" || a.Existing.ID != "c" {
			t.Errorf("%d: %v %s", i, a.Kind, a.Reason)
		}
	}
}

func TestLowercaseWantType(t *testing.T) {
	want := []Want{{Type: "a", Name: "mail.host.com", Content: "192.0.2.1"}, {Type: "a", Name: "mail.host.com", Content: "192.0.2.2"}}
	ex := []cloudflare.Record{rec("a1", "A", "mail.host.com", "192.0.2.1")}
	acts := Plan(want, ex)
	if acts[0].Kind != Keep || acts[1].Kind != Create {
		t.Fatalf("got %v %v (%s)", acts[0].Kind, acts[1].Kind, acts[1].Reason)
	}
}
