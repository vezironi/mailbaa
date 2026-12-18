package store

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests run the exact SQL from the Postfix and Dovecot config files.

const repoRoot = "../.."

func sqlQuote(v string) string { return strings.ReplaceAll(v, "'", "''") }

// postfixQuery returns the "query =" line of docker/postfix/sql/<name>.cf.
func postfixQuery(t *testing.T, name string) string {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot, "docker", "postfix", "sql", name+".cf"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var q, dbpath string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "query":
			q = strings.TrimSpace(v)
		case "dbpath":
			dbpath = strings.TrimSpace(v)
		}
	}
	if dbpath != "/data/db/mailbaa.db" {
		t.Fatalf("%s: dbpath %q", name, dbpath)
	}
	if q == "" {
		t.Fatalf("%s: no query", name)
	}
	if !strings.Contains(q, "lower('%s')") {
		t.Fatalf("%s: query must compare against lower('%%s'): %s", name, q)
	}
	return q
}

var dovecotBlockRe = regexp.MustCompile(`^\s*(passdb|userdb)\s+sql\s*\{`)

// dovecotQuery returns the "query =" setting inside the passdb/userdb sql block.
func dovecotQuery(t *testing.T, block string) string {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot, "docker", "dovecot", "sql_queries.conf"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cur := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if m := dovecotBlockRe.FindStringSubmatch(line); m != nil {
			cur = m[1]
			continue
		}
		if strings.TrimSpace(line) == "}" {
			cur = ""
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && cur == block && strings.TrimSpace(k) == "query" {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no %s query", block)
	return ""
}

func runQuery(t *testing.T, s *Store, query string) [][]string {
	t.Helper()
	rows, err := s.DB.Query(query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out [][]string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			switch x := v.(type) {
			case []byte:
				row[i] = string(x)
			case string:
				row[i] = x
			case int64:
				row[i] = strconv.FormatInt(x, 10)
			}
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// postfixLookup emulates Postfix: one result string, multiple rows joined by ",".
func postfixLookup(t *testing.T, s *Store, table, key string) (string, int) {
	t.Helper()
	q := strings.ReplaceAll(postfixQuery(t, table), "%s", sqlQuote(key))
	rows := runQuery(t, s, q)
	var vals []string
	for _, r := range rows {
		if len(r) != 1 {
			t.Fatalf("%s: postfix query must return one column, got %d", table, len(r))
		}
		vals = append(vals, r[0])
	}
	return strings.Join(vals, ","), len(rows)
}

func mailFixture(t *testing.T) *Store {
	t.Helper()
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	mkMailbox(t, s, d.ID, "ali")
	eski := mkMailbox(t, s, d.ID, "eski")
	// A deactivated mailbox with forwarding must not receive or forward mail.
	if err := s.SetForwarding(eski.ID, []string{"x@gmail.com"}, false); err != nil {
		t.Fatal(err)
	}
	eski.Active = false
	if err := s.UpdateMailbox(eski); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAlias(d.ID, "info@ornek.com", []string{"ali@ornek.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAlias(d.ID, "@ornek.com", []string{"ali@ornek.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDomainAlias("ornek.net", d.ID); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPostfixVirtualDomains(t *testing.T) {
	s := mailFixture(t)
	for key, want := range map[string]int{"ORNEK.com": 1, "ornek.net": 1, "yok.com": 0, "x' OR '1'='1": 0} {
		if _, n := postfixLookup(t, s, "virtual_domains", key); n != want {
			t.Errorf("%q: %d rows, want %d", key, n, want)
		}
	}
}

func TestPostfixVirtualAliases(t *testing.T) {
	s := mailFixture(t)
	for key, want := range map[string]string{
		"info@ornek.com":   "ali@ornek.com",
		"INFO@Ornek.com":   "ali@ornek.com",
		"ali@ornek.net":    "ali@ornek.com",
		"info@ornek.net":   "info@ornek.com",
		"ali@ornek.com":    "ali@ornek.com",
		"@ornek.com":       "ali@ornek.com",
		"@ornek.net":       "ali@ornek.com",
		"random@ornek.com": "",
		"eski@ornek.com":   "",
		"eski@ornek.net":   "",
	} {
		got, n := postfixLookup(t, s, "virtual_aliases", key)
		if got != want || (want == "" && n != 0) || (want != "" && n != 1) {
			t.Errorf("%q: got %q (%d rows), want %q", key, got, n, want)
		}
	}
}

func TestPostfixVirtualMailboxes(t *testing.T) {
	s := mailFixture(t)
	if got, n := postfixLookup(t, s, "virtual_mailboxes", "Ali@Ornek.com"); got != "ornek.com/ali/" || n != 1 {
		t.Errorf("ali: %q %d", got, n)
	}
	if _, n := postfixLookup(t, s, "virtual_mailboxes", "eski@ornek.com"); n != 0 {
		t.Errorf("eski: %d rows", n)
	}
}

func TestPostfixSenderLogin(t *testing.T) {
	s := mailFixture(t)
	for key, want := range map[string]string{
		"info@ornek.com": "ali@ornek.com",
		"ALI@ornek.com":  "ali@ornek.com",
		"eski@ornek.com": "",
		"@ornek.com":     "",
	} {
		if got, _ := postfixLookup(t, s, "sender_login", key); got != want {
			t.Errorf("%q: got %q want %q", key, got, want)
		}
	}
}

func TestSenderLoginForwardingDoesNotGrantTargets(t *testing.T) {
	s := newTestStore(t)
	d := mkDomain(t, s, Domain{})
	ali := mkMailbox(t, s, d.ID, "ali")
	mkMailbox(t, s, d.ID, "veli")
	if err := s.SetForwarding(ali.ID, []string{"veli@ornek.com"}, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := postfixLookup(t, s, "sender_login", "ali@ornek.com"); got != "ali@ornek.com" {
		t.Fatalf("got %q", got)
	}
	// A forwarded mailbox is still a valid recipient and keeps receiving via its alias row.
	if got, _ := postfixLookup(t, s, "virtual_aliases", "ali@ornek.com"); got != "ali@ornek.com,veli@ornek.com" {
		t.Fatalf("alias: %q", got)
	}
}

func TestDovecotQueries(t *testing.T) {
	s := mailFixture(t)
	pq := dovecotQuery(t, "passdb")
	if !strings.Contains(pq, "%{user}") {
		t.Fatalf("passdb query must use %%{user}: %s", pq)
	}
	sub := func(q, user string) string { return strings.ReplaceAll(q, "%{user}", sqlQuote(user)) }

	rows, err := s.DB.Query(sub(pq, "Ali@Ornek.com"))
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := rows.Columns()
	rows.Close()
	if !slices.Equal(cols, []string{"user", "password"}) {
		t.Fatalf("passdb columns %v", cols)
	}
	r := runQuery(t, s, sub(pq, "Ali@Ornek.com"))
	if len(r) != 1 || r[0][0] != "ali@ornek.com" || !strings.HasPrefix(r[0][1], "{BLF-CRYPT}$2y$") {
		t.Fatalf("passdb ali: %v", r)
	}
	if r := runQuery(t, s, sub(pq, "eski@ornek.com")); len(r) != 0 {
		t.Fatalf("passdb eski: %v", r)
	}

	uq := dovecotQuery(t, "userdb")
	rows, err = s.DB.Query(sub(uq, "ali@ornek.com"))
	if err != nil {
		t.Fatal(err)
	}
	cols, _ = rows.Columns()
	rows.Close()
	if !slices.Equal(cols, []string{"user", "home", "quota_storage_size"}) {
		t.Fatalf("userdb columns %v", cols)
	}
	r = runQuery(t, s, sub(uq, "ALI@ornek.com"))
	if len(r) != 1 || r[0][1] != "/var/vmail/ornek.com/ali" || r[0][2] != "1073741824" {
		t.Fatalf("userdb ali: %v", r)
	}
	if r := runQuery(t, s, sub(uq, "eski@ornek.com")); len(r) != 0 {
		t.Fatalf("userdb eski: %v", r)
	}
}

func TestPostfixSenderLoginReject(t *testing.T) {
	s := mailFixture(t)
	const reject = "REJECT 5.7.1 Sender address belongs to a local user; use authenticated submission"
	for key, want := range map[string]string{
		"ali@ornek.com":    reject,
		"ALI@Ornek.com":    reject,
		"info@ornek.com":   reject, // owned alias
		"ali@ornek.net":    reject, // domain-alias form
		"eski@ornek.com":   "",     // inactive mailbox
		"random@ornek.com": "",
		"ornek.com":        "", // Postfix also looks up the bare domain
		"ali@":             "", // and the localpart@ form
		"x@gmail.com":      "",
	} {
		got, n := postfixLookup(t, s, "sender_login_reject", key)
		if got != want || (want != "" && n != 1) {
			t.Errorf("%q: got %q (%d rows), want %q", key, got, n, want)
		}
	}
}
