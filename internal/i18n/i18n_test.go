package i18n

import (
	"strings"
	"testing"
)

// DKIM activation refusals tell the admin that DNS caches can hide a new
// record for a while.
func TestDKIMActivateTextsMentionCacheDelay(t *testing.T) {
	for _, msg := range []string{T("tr", "dkim.error.not_published", "x"), T("tr", "dkim.error.lookup_failed")} {
		if !strings.Contains(msg, "30 dakika") || strings.Contains(msg, "%!") {
			t.Errorf("does not mention the cache delay: %q", msg)
		}
	}
}
