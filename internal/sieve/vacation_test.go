package sieve

import (
	"reflect"
	"strings"
	"testing"
)

func TestVacationScriptEscaping(t *testing.T) {
	v := Vacation{
		Enabled:   true,
		Subject:   "Tatil \"izni\" \\ yolda\r\nBcc: x@evil.test",
		Body:      "Merhaba,\n.\n..iki nokta\r\nSon satır \"tırnak\" \\ ters\n.",
		From:      "ali@ornek.test",
		Addresses: []string{"ali@ornek.test", "info@ornek.test"},
		Start:     "2026-12-20",
		End:       "2026-12-31",
		Previous:  "own",
	}
	s, err := VacationScript(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"require [\"vacation\", \"date\", \"relational\"];\r\n",
		"if allof (currentdate :value \"ge\" \"date\" \"2026-12-20\", currentdate :value \"le\" \"date\" \"2026-12-31\") {\r\n",
		// Quotes and backslashes escaped; the line break cannot start a
		// new header (folded into a space).
		":subject \"Tatil \\\"izni\\\" \\\\ yolda  Bcc: x@evil.test\"",
		":from \"ali@ornek.test\"",
		":addresses [\"ali@ornek.test\", \"info@ornek.test\"]",
		":days 1",
		// Multi-line body: text: block, CRLF lines, dot-stuffed, quotes
		// left alone inside text:, terminated by a lone dot.
		"text:\r\nMerhaba,\r\n..\r\n...iki nokta\r\nSon satır \"tırnak\" \\ ters\r\n..\r\n.\r\n;\r\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("script lacks %q:\n%s", want, s)
		}
	}
	// No bare LF anywhere: every line ends in CRLF.
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") {
		t.Fatalf("bare LF in script:\n%q", s)
	}
	got, ok := ParseVacation(s)
	if !ok {
		t.Fatal("ParseVacation failed on our own script")
	}
	want := v
	want.Subject = "Tatil \"izni\" \\ yolda  Bcc: x@evil.test"
	want.Body = "Merhaba,\n.\n..iki nokta\nSon satır \"tırnak\" \\ ters\n."
	want.Addresses, want.From = nil, ""
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, want)
	}
}

func TestVacationScriptVariants(t *testing.T) {
	base := Vacation{Enabled: true, Subject: "S", Body: "B", From: "a@b.test", Addresses: []string{"a@b.test"}}
	s, err := VacationScript(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "currentdate") || !strings.Contains(s, "require [\"vacation\"];") {
		t.Fatalf("no dates: %s", s)
	}
	only := base
	only.Start = "2026-01-02"
	s, _ = VacationScript(only)
	if !strings.Contains(s, "if currentdate :value \"ge\" \"date\" \"2026-01-02\" {") {
		t.Fatalf("start only: %s", s)
	}
	off := base
	off.Enabled = false
	s, _ = VacationScript(off)
	if strings.Contains(s, "vacation :") || strings.Contains(s, "require") {
		t.Fatalf("disabled script still answers: %s", s)
	}
	if got, ok := ParseVacation(s); !ok || got.Enabled || got.Body != "B" {
		t.Fatalf("disabled round trip %+v %v", got, ok)
	}
	for _, bad := range []Vacation{
		{Enabled: true, Subject: "S", Body: "B", From: "a@b.test", Start: "2026-13-01"},
		{Enabled: true, Subject: "S", Body: "B", From: "a@b.test", Start: "2026-02-01", End: "2026-01-01"},
		{Enabled: true, Subject: "S", Body: "", From: "a@b.test"},
		{Enabled: true, Subject: "S", Body: "B", From: "a\"@b.test"},
		{Enabled: true, Subject: strings.Repeat("x", 300), Body: "B", From: "a@b.test"},
	} {
		if _, err := VacationScript(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if _, ok := ParseVacation("require \"fileinto\";\r\nkeep;\r\n"); ok {
		t.Fatal("foreign script parsed as ours")
	}
}
