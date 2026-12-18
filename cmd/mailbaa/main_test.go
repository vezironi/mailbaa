package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMigrate(t *testing.T) {
	var out bytes.Buffer
	p := filepath.Join(t.TempDir(), "m.db")
	if code := run([]string{"migrate", "-db", p}, strings.NewReader(""), &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if code := run([]string{"bogus"}, strings.NewReader(""), &out); code != 2 {
		t.Fatalf("code %d", code)
	}
}
