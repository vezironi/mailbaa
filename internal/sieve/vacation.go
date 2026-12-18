package sieve

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ScriptName is the one script the panel writes for a mailbox user. Other
// scripts of the user are never changed.
const ScriptName = "mailbaa"

// Limits on user input.
const (
	MaxSubject = 200
	MaxBody    = 10000
)

// header starts the first line of every script the panel writes; the rest
// of the line is the form state as JSON, so the page can show it again.
const header = "# mailbaa-vacation v1 "

// Vacation is the auto-reply set on /me.
type Vacation struct {
	Enabled   bool     `json:"enabled"`
	Subject   string   `json:"subject"`
	Body      string   `json:"body"`
	Start     string   `json:"start,omitempty"` // YYYY-MM-DD, inclusive; "" = now
	End       string   `json:"end,omitempty"`   // YYYY-MM-DD, inclusive; "" = open
	Previous  string   `json:"previous,omitempty"`
	From      string   `json:"-"` // the mailbox address (:from)
	Addresses []string `json:"-"` // addresses mail must have been sent to (:addresses)
}

// Errors from VacationScript (form validation).
var (
	ErrDate      = errors.New("sieve: invalid date")
	ErrDateOrder = errors.New("sieve: end date before start date")
	ErrBody      = errors.New("sieve: empty or too long message")
	ErrSubject   = errors.New("sieve: subject too long")
	ErrAddress   = errors.New("sieve: invalid address")
)

// CleanSubject folds line breaks and other control characters into spaces:
// the subject becomes a header of the reply.
func CleanSubject(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s))
}

// CleanBody normalizes line ends to LF and drops control characters other
// than tab and LF (Sieve strings cannot hold NUL).
func CleanBody(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
	return strings.TrimRight(s, "\n")
}

// quoted is a Sieve quoted-string: only " and \ need escaping.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// textBlock is a Sieve multi-line string: "text:" CRLF, the lines with a
// leading dot doubled (dot-stuffing), and a lone dot.
func textBlock(body string) string {
	var b strings.Builder
	b.WriteString("text:\r\n")
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, ".") {
			b.WriteByte('.')
		}
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	b.WriteString(".\r\n")
	return b.String()
}

func validDate(s string) bool {
	if s == "" {
		return true
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// validAddr accepts what can go into a quoted string as an address.
func validAddr(a string) bool {
	return a != "" && strings.Count(a, "@") == 1 && !strings.ContainsAny(a, "\"\\\x00\r\n \t,<>")
}

// VacationScript builds the "mailbaa" script: the JSON header line and,
// when enabled, a vacation action (:days 1) limited to the date range.
// The subject is cleaned (CleanSubject) and the body normalized
// (CleanBody) first.
func VacationScript(v Vacation) (string, error) {
	v.Subject = CleanSubject(v.Subject)
	v.Body = CleanBody(v.Body)
	if utf8.RuneCountInString(v.Subject) > MaxSubject {
		return "", ErrSubject
	}
	if utf8.RuneCountInString(v.Body) > MaxBody || (v.Enabled && strings.TrimSpace(v.Body) == "") {
		return "", ErrBody
	}
	if !validDate(v.Start) || !validDate(v.End) {
		return "", ErrDate
	}
	if v.Start != "" && v.End != "" && v.End < v.Start {
		return "", ErrDateOrder
	}
	if v.Enabled && !validAddr(v.From) {
		return "", ErrAddress
	}
	for _, a := range v.Addresses {
		if !validAddr(a) {
			return "", ErrAddress
		}
	}
	meta, err := json.Marshal(v) // From/Addresses are not part of it
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(header)
	b.Write(meta) // json escapes control characters: one line
	b.WriteString("\r\n# Written by the mailbaa panel (/me). Changes made here are overwritten.\r\n")
	if !v.Enabled {
		b.WriteString("# Auto-reply is off.\r\n")
		return b.String(), nil
	}
	var conds []string
	if v.Start != "" {
		conds = append(conds, `currentdate :value "ge" "date" `+quoted(v.Start))
	}
	if v.End != "" {
		conds = append(conds, `currentdate :value "le" "date" `+quoted(v.End))
	}
	if len(conds) > 0 {
		b.WriteString(`require ["vacation", "date", "relational"];` + "\r\n")
	} else {
		b.WriteString(`require ["vacation"];` + "\r\n")
	}
	indent := ""
	switch len(conds) {
	case 1:
		b.WriteString("if " + conds[0] + " {\r\n")
		indent = "  "
	case 2:
		b.WriteString("if allof (" + conds[0] + ", " + conds[1] + ") {\r\n")
		indent = "  "
	}
	addrs := make([]string, 0, len(v.Addresses))
	for _, a := range v.Addresses {
		addrs = append(addrs, quoted(a))
	}
	b.WriteString(indent + "vacation :days 1")
	if v.Subject != "" {
		b.WriteString(" :subject " + quoted(v.Subject))
	}
	b.WriteString(" :from " + quoted(v.From))
	if len(addrs) > 0 {
		b.WriteString(" :addresses [" + strings.Join(addrs, ", ") + "]")
	}
	b.WriteString(" " + textBlock(v.Body) + ";\r\n")
	if len(conds) > 0 {
		b.WriteString("}\r\n")
	}
	return b.String(), nil
}

// ParseVacation reads back the form state from a script VacationScript
// wrote; ok is false for any other script.
func ParseVacation(script string) (Vacation, bool) {
	first, _, _ := strings.Cut(script, "\n")
	first = strings.TrimRight(first, "\r")
	js, ok := strings.CutPrefix(first, header)
	if !ok {
		return Vacation{}, false
	}
	var v Vacation
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		return Vacation{}, false
	}
	return v, true
}
