// Package spam builds the rspamd settings that implement the per-domain spam
// action (domains.spam_action).
//
// The reject score stays 15 for the whole system (docker/rspamd/local.d/
// actions.conf). For recipients in "junk" domains an rspamd settings rule
// disables the reject action, so such a message gets add_header instead:
// the rspamd milter adds "X-Spam: Yes" and Dovecot's global sieve_before
// script files it into Junk. Rspamd loads the rules as an HTTP map from the
// panel's internal listener (GET /rspamd/settings) and polls it.
//
// rspamd applies settings per message, not per recipient: if ANY recipient
// is in a junk domain the message is not rejected and every recipient gets
// it in Junk (controller ruling R34). GTUBE is not covered: rspamd checks the
// GTUBE pattern while parsing the message, before any settings rule runs,
// and always rejects it (verified with rspamd 4.3).
package spam

import "encoding/json"

// RuleName is the settings rule's name in rspamd's logs (settings_id).
const RuleName = "mailbaa_junk_domains"

// RspamdSettings returns the settings map (JSON, which rspamd's UCL parser
// reads) for the given junk domain names. With no names the map holds no
// rule. Names are matched as "@name": rspamd lowercases the recipient
// domain and compares it exactly.
func RspamdSettings(junkDomains []string) []byte {
	type actions struct {
		Reject *float64 `json:"reject"` // always nil: null disables the action
	}
	type apply struct {
		Actions actions `json:"actions"`
	}
	type rule struct {
		Priority string   `json:"priority"`
		Rcpt     []string `json:"rcpt"`
		Apply    apply    `json:"apply"`
	}
	rules := map[string]rule{}
	if len(junkDomains) > 0 {
		r := rule{Priority: "high"}
		for _, d := range junkDomains {
			r.Rcpt = append(r.Rcpt, "@"+d)
		}
		rules[RuleName] = r
	}
	b, err := json.MarshalIndent(map[string]any{"settings": rules}, "", "  ")
	if err != nil {
		panic(err) // only strings and maps: cannot fail
	}
	return append(b, '\n')
}
