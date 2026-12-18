// Package i18n provides translated UI strings keyed by message id.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
)

// Default is the language used when the requested one is unknown.
const Default = "tr"

//go:embed *.json
var files embed.FS

var catalogs = map[string]map[string]string{}

func init() {
	entries, err := files.ReadDir(".")
	if err != nil {
		panic(err)
	}
	for _, e := range entries {
		lang, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		b, err := files.ReadFile(e.Name())
		if err != nil {
			panic(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(fmt.Sprintf("i18n: %s: %v", e.Name(), err))
		}
		catalogs[lang] = m
	}
	if catalogs[Default] == nil {
		panic("i18n: default catalog missing")
	}
}

// T returns the message for key in lang, formatted with args via
// fmt.Sprintf when any are given. Unknown languages fall back to Default,
// keys missing there too return the key itself.
func T(lang, key string, args ...any) string {
	msg, ok := catalogs[lang][key]
	if !ok {
		msg, ok = catalogs[Default][key]
	}
	if !ok {
		return key
	}
	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}
