package spam

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRspamdSettingsJunkDomains(t *testing.T) {
	b := RspamdSettings([]string{"junk.com", "örnek.com", `bad"name`})
	var got map[string]map[string]map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("not JSON (UCL accepts JSON): %v\n%s", err, b)
	}
	rule, ok := got["settings"]["mailbaa_junk_domains"]
	if !ok {
		t.Fatalf("no rule:\n%s", b)
	}
	// Names are matched as "@domain" (rspamd compares the lowercased
	// recipient domain); any one matching recipient applies the rule.
	wantRcpt := []any{"@junk.com", "@örnek.com", `@bad"name`}
	if !reflect.DeepEqual(rule["rcpt"], wantRcpt) {
		t.Fatalf("rcpt = %#v", rule["rcpt"])
	}
	// reject is disabled with an explicit null; nothing else changes.
	apply, _ := rule["apply"].(map[string]any)
	actions, _ := apply["actions"].(map[string]any)
	if v, ok := actions["reject"]; !ok || v != nil || len(actions) != 1 || len(apply) != 1 {
		t.Fatalf("apply = %#v", apply)
	}
	if rule["priority"] != "high" {
		t.Fatalf("priority = %v", rule["priority"])
	}
}

func TestRspamdSettingsEmpty(t *testing.T) {
	b := RspamdSettings(nil)
	var got map[string]map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if s, ok := got["settings"]; !ok || len(s) != 0 {
		t.Fatalf("empty list: %s", b)
	}
}
