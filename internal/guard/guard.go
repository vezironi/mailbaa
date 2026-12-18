// Package guard is mailbaa's brute-force protection: it counts failed
// logins per client and blocks clients that fail too often, with blocks
// that double on repeat (up to a day).
//
// Failures are counted in separate buckets: Mail (IMAP, ManageSieve and
// Postfix SASL, all reported by Dovecot's auth policy client), Login (panel
// password and second-factor checks) and API (unknown API keys). A block in
// one bucket does not lock the others, with one exception (ruling R27): a
// Mail block also refuses panel Login from that client, so an attacker
// guessing mail passwords does not get to try the panel.
//
// Some addresses are never blocked: the compose network gateway (Docker's
// userland proxy makes every proxied client look like it), the internal
// service addresses and the allowlist. For those a client over the
// threshold only gets a delay of MaxExemptDelay.
//
// Clients are keyed by IPv4 address or IPv6 /64. State lives in memory; a
// Store (the panel DB) keeps blocks and recent counts across restarts:
// blocks and unblocks are written at once, failure counts at most once a
// minute per client.
package guard

import (
	"database/sql"
	"fmt"
	"log"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Buckets.
const (
	Mail  = "mail"
	Login = "login"
	API   = "api"
)

// Policy is a bucket's threshold and block lengths.
type Policy struct {
	Threshold int           // failures within Window that start a block
	Window    time.Duration // how long a failure counts
	Block     time.Duration // first block; each block in a row doubles it
	MaxBlock  time.Duration // cap of the doubling; a client without a block for this long starts over
	// AlsoBlockedBy lists buckets whose blocks refuse this bucket too.
	AlsoBlockedBy []string
}

// Policies are the bucket settings. Mail follows the plan (10 failures in
// 10 minutes: 30 minutes, doubling up to 24 hours); Login and API keep the
// panel's earlier limiter (10 failures in 15 minutes refuse for 15
// minutes), now also doubling on repeat.
var Policies = map[string]Policy{
	Mail:  {Threshold: 10, Window: 10 * time.Minute, Block: 30 * time.Minute, MaxBlock: 24 * time.Hour},
	Login: {Threshold: 10, Window: 15 * time.Minute, Block: 15 * time.Minute, MaxBlock: 24 * time.Hour, AlsoBlockedBy: []string{Mail}},
	API:   {Threshold: 10, Window: 15 * time.Minute, Block: 15 * time.Minute, MaxBlock: 24 * time.Hour},
}

// MaxExemptDelay is the delay an exempt client over the threshold gets
// instead of a block.
const MaxExemptDelay = 2 * time.Second

// countWriteEvery throttles writes of failure counts per client.
const countWriteEvery = time.Minute

// Record is the persisted state of one client in one bucket.
type Record struct {
	Bucket, IP   string // IP is the client key (IPv4 address or IPv6 /64)
	Failures     []time.Time
	BlockedUntil time.Time // end of the current or last block; zero = none
	Level        int       // blocks in a row
	BlockFails   int       // failures that started the block
}

// Store persists records.
type Store interface {
	Load() ([]Record, error)
	Save(Record) error
	Delete(bucket, ip string) error
}

// Options configures a Guard.
type Options struct {
	Store  Store          // nil: memory only
	Exempt []netip.Prefix // never blocked (gateway, service addresses)
	Logf   func(format string, args ...any)
}

// Decision is the answer for one client.
type Decision struct {
	Blocked bool
	Until   time.Time     // when Blocked: end of the block
	Delay   time.Duration // exempt client over the threshold: slow it down
}

type key struct{ bucket, ip string }

type entry struct {
	Record
	pending []time.Time // reserved, not yet decided attempts
	savedAt time.Time   // last count write
	saved   bool        // a row exists in the store
}

// Guard is safe for concurrent use.
type Guard struct {
	mu      sync.Mutex
	store   Store
	exempt  []netip.Prefix
	allow   []netip.Prefix
	entries map[key]*entry
	logf    func(string, ...any)
	ops     int
}

// New builds a Guard and loads the stored records.
func New(o Options) (*Guard, error) {
	g := &Guard{store: o.Store, exempt: o.Exempt, entries: map[key]*entry{}, logf: o.Logf}
	if g.logf == nil {
		g.logf = log.Printf
	}
	if g.store == nil {
		return g, nil
	}
	recs, err := g.store.Load()
	if err != nil {
		return g, fmt.Errorf("guard: load: %w", err)
	}
	for _, r := range recs {
		if _, ok := Policies[r.Bucket]; !ok {
			continue
		}
		g.entries[key{r.Bucket, r.IP}] = &entry{Record: r, saved: true}
	}
	return g, nil
}

// ServiceExempt returns the addresses that are never blocked on the compose
// network with the given first three octets (MAILBAA_IP_PREFIX): the
// gateway .1 and the fixed service addresses (dovecot .10, panel .20,
// postfix .30, rspamd .40).
func ServiceExempt(ipPrefix string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, last := range []int{1, 10, 20, 30, 40} {
		a, err := netip.ParseAddr(ipPrefix + "." + strconv.Itoa(last))
		if err != nil || !a.Is4() || strings.Count(ipPrefix, ".") != 2 {
			return nil, fmt.Errorf("guard: bad IP prefix %q (want three octets, e.g. 172.31.250)", ipPrefix)
		}
		out = append(out, netip.PrefixFrom(a, 32))
	}
	return out, nil
}

// ParseAllowlist parses CIDRs or single addresses separated by newlines,
// commas or spaces. A prefix shorter than /8 (IPv4) or /16 (IPv6) is
// refused: it would switch the protection off.
func ParseAllowlist(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' }) {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			var err error
			if p, err = netip.ParsePrefix(f); err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", f)
			}
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("invalid address %q", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-unmapBits(p.Addr())).Masked()
		if !p.IsValid() || (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return nil, fmt.Errorf("prefix %q is too wide", f)
		}
		out = append(out, p)
	}
	return out, nil
}

func unmapBits(a netip.Addr) int {
	if a.Is4In6() {
		return 96
	}
	return 0
}

// FormatAllowlist is the inverse of ParseAllowlist (one prefix per line).
func FormatAllowlist(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, "\n")
}

// SetAllowlist replaces the allowlist; allowlisted clients are treated as
// exempt from then on (any block they have is no longer applied).
func (g *Guard) SetAllowlist(ps []netip.Prefix) {
	g.mu.Lock()
	g.allow = append([]netip.Prefix(nil), ps...)
	g.mu.Unlock()
}

// clientKey returns the key of a client address (IPv4 or IPv6 /64) and
// the parsed address; ok is false for anything unparsable.
func clientKey(ip string) (string, netip.Addr, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", netip.Addr{}, false
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String(), a, true
	}
	p, _ := a.Prefix(64)
	return p.String(), a, true
}

// exemptLocked reports whether a is never blocked; caller holds mu.
func (g *Guard) exemptLocked(a netip.Addr) bool {
	for _, p := range g.exempt {
		if p.Contains(a) {
			return true
		}
	}
	for _, p := range g.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// pruneLocked drops failures outside the window.
func pruneLocked(e *entry, pol Policy, now time.Time) {
	cut := now.Add(-pol.Window)
	drop := func(ts []time.Time) []time.Time {
		i := 0
		for i < len(ts) && !ts[i].After(cut) {
			i++
		}
		return ts[i:]
	}
	e.Failures = drop(e.Failures)
	e.pending = drop(e.pending)
}

func (g *Guard) get(bucket, k string, create bool) *entry {
	e := g.entries[key{bucket, k}]
	if e == nil && create {
		e = &entry{Record: Record{Bucket: bucket, IP: k}}
		g.entries[key{bucket, k}] = e
	}
	return e
}

// blockedLocked returns the latest active block end for k in bucket and
// the buckets it inherits blocks from.
func (g *Guard) blockedLocked(bucket, k string, now time.Time) (time.Time, bool) {
	var until time.Time
	for _, b := range append([]string{bucket}, Policies[bucket].AlsoBlockedBy...) {
		if e := g.get(b, k, false); e != nil && e.BlockedUntil.After(now) && e.BlockedUntil.After(until) {
			until = e.BlockedUntil
		}
	}
	return until, !until.IsZero()
}

// Check reports whether a client may try to authenticate now. Unknown
// buckets and unparsable addresses are allowed.
func (g *Guard) Check(bucket, ip string, now time.Time) Decision {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid {
		return Decision{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exemptLocked(a) {
		return g.exemptDecisionLocked(bucket, k, pol, now)
	}
	if until, blocked := g.blockedLocked(bucket, k, now); blocked {
		return Decision{Blocked: true, Until: until}
	}
	return Decision{}
}

func (g *Guard) exemptDecisionLocked(bucket, k string, pol Policy, now time.Time) Decision {
	if e := g.get(bucket, k, false); e != nil {
		pruneLocked(e, pol, now)
		if len(e.Failures) >= pol.Threshold {
			return Decision{Delay: MaxExemptDelay}
		}
	}
	return Decision{}
}

// Fail records a failed authentication. A client that is already blocked
// is not counted further (the block runs from its start).
func (g *Guard) Fail(bucket, ip string, now time.Time) {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failLocked(bucket, k, g.exemptLocked(a), pol, now)
	g.sweepLocked(now)
}

func (g *Guard) failLocked(bucket, k string, exempt bool, pol Policy, now time.Time) {
	e := g.get(bucket, k, true)
	if !exempt && e.BlockedUntil.After(now) {
		return
	}
	pruneLocked(e, pol, now)
	e.Failures = append(e.Failures, now)
	if exempt {
		// Only the delay needs the count; keep it bounded.
		if n := len(e.Failures); n > pol.Threshold {
			e.Failures = append(e.Failures[:0], e.Failures[n-pol.Threshold:]...)
		}
		return
	}
	if len(e.Failures) < pol.Threshold {
		if !e.saved || now.Sub(e.savedAt) >= countWriteEvery {
			g.saveLocked(e, now)
		}
		return
	}
	// Start a block. A client whose last block ended more than MaxBlock
	// ago starts over at the first length.
	if !e.BlockedUntil.IsZero() && now.Sub(e.BlockedUntil) > pol.MaxBlock {
		e.Level = 0
	}
	d := pol.Block
	for i := 0; i < e.Level && d < pol.MaxBlock; i++ {
		d *= 2
	}
	if d > pol.MaxBlock {
		d = pol.MaxBlock
	}
	e.Level++
	e.BlockFails = len(e.Failures)
	e.BlockedUntil = now.Add(d)
	e.Failures = nil
	g.logf("guard: blocked bucket=%s ip=%s for %s (failures=%d level=%d)", bucket, k, d, e.BlockFails, e.Level)
	g.saveLocked(e, now)
}

func (g *Guard) saveLocked(e *entry, now time.Time) {
	e.savedAt = now
	if g.store == nil {
		return
	}
	if err := g.store.Save(e.Record); err != nil {
		g.logf("guard: save %s %s: %v", e.Bucket, e.IP, err)
		return
	}
	e.saved = true
}

// sweepLocked bounds memory: every 256 operations, clients with nothing
// left to remember are dropped (from the store too).
func (g *Guard) sweepLocked(now time.Time) {
	g.ops++
	if g.ops%256 != 0 {
		return
	}
	for k, e := range g.entries {
		pol := Policies[k.bucket]
		pruneLocked(e, pol, now)
		if len(e.Failures) > 0 || len(e.pending) > 0 {
			continue
		}
		if !e.BlockedUntil.IsZero() && now.Sub(e.BlockedUntil) <= pol.MaxBlock {
			continue // the level still matters
		}
		delete(g.entries, k)
		if e.saved && g.store != nil {
			if err := g.store.Delete(k.bucket, k.ip); err != nil {
				g.logf("guard: delete %s %s: %v", k.bucket, k.ip, err)
			}
		}
	}
}

// Ticket is an attempt reserved by Reserve: call Fail if it failed,
// otherwise Release. Only the first call counts.
type Ticket struct {
	// Delay is set for exempt clients over the threshold: wait this long
	// before answering.
	Delay  time.Duration
	g      *Guard
	bucket string
	k      string
	at     time.Time
	exempt bool
	done   bool
}

// Reserve atomically claims an attempt for a client: it is refused while
// the client is blocked or while its failures plus attempts in flight have
// reached the threshold, so parallel requests cannot overshoot it. Exempt
// clients are never refused (see Ticket.Delay).
func (g *Guard) Reserve(bucket, ip string, now time.Time) (*Ticket, bool) {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid {
		return &Ticket{done: true}, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t := &Ticket{g: g, bucket: bucket, k: k, at: now}
	if g.exemptLocked(a) {
		t.exempt = true
		t.Delay = g.exemptDecisionLocked(bucket, k, pol, now).Delay
		return t, true
	}
	if _, blocked := g.blockedLocked(bucket, k, now); blocked {
		return nil, false
	}
	e := g.get(bucket, k, true)
	pruneLocked(e, pol, now)
	if len(e.Failures)+len(e.pending) >= pol.Threshold {
		return nil, false
	}
	e.pending = append(e.pending, now)
	g.sweepLocked(now)
	return t, true
}

// Fail turns the reserved attempt into a failure (and may start a block).
func (t *Ticket) Fail() {
	if t == nil || t.done {
		return
	}
	t.done = true
	g := t.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if !t.exempt {
		t.dropPendingLocked()
	}
	g.failLocked(t.bucket, t.k, t.exempt, Policies[t.bucket], t.at)
}

// Done is Fail when failed, otherwise Release.
func (t *Ticket) Done(failed bool) {
	if failed {
		t.Fail()
	} else {
		t.Release()
	}
}

// Release gives the reserved attempt back: it did not fail.
func (t *Ticket) Release() {
	if t == nil || t.done {
		return
	}
	t.done = true
	if t.exempt {
		return
	}
	t.g.mu.Lock()
	defer t.g.mu.Unlock()
	t.dropPendingLocked()
}

func (t *Ticket) dropPendingLocked() {
	e := t.g.get(t.bucket, t.k, false)
	if e == nil {
		return
	}
	for i := len(e.pending) - 1; i >= 0; i-- {
		if e.pending[i].Equal(t.at) {
			e.pending = append(e.pending[:i], e.pending[i+1:]...)
			return
		}
	}
}

// BlockInfo is one active block, for the security page.
type BlockInfo struct {
	Bucket, IP string
	Until      time.Time
	Failures   int
	Level      int
}

// Blocked lists the active blocks (allowlisted clients excluded), the
// longest first.
func (g *Guard) Blocked(now time.Time) []BlockInfo {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []BlockInfo
	for k, e := range g.entries {
		if !e.BlockedUntil.After(now) {
			continue
		}
		if p, err := netip.ParsePrefix(k.ip); err == nil && g.exemptLocked(p.Addr()) {
			continue
		} else if a, err := netip.ParseAddr(k.ip); err == nil && g.exemptLocked(a) {
			continue
		}
		out = append(out, BlockInfo{Bucket: k.bucket, IP: k.ip, Until: e.BlockedUntil, Failures: e.BlockFails, Level: e.Level})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.After(out[j].Until)
		}
		return out[i].Bucket+out[i].IP < out[j].Bucket+out[j].IP
	})
	return out
}

// Unblock lifts a block and forgets the client's failures and level in
// that bucket. It reports whether there was anything to remove.
func (g *Guard) Unblock(bucket, ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := key{bucket, ip}
	e, ok := g.entries[k]
	if !ok {
		return false
	}
	delete(g.entries, k)
	g.logf("guard: unblocked bucket=%s ip=%s", bucket, ip)
	if g.store != nil {
		if err := g.store.Delete(bucket, ip); err != nil {
			g.logf("guard: delete %s %s: %v", bucket, ip, err)
		}
	}
	return len(e.Failures) > 0 || len(e.pending) > 0 || !e.BlockedUntil.IsZero()
}

// SQLStore keeps records in the panel DB's guard_ips table.
type SQLStore struct{ db *sql.DB }

// NewSQLStore returns a Store on the panel DB.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

// Load implements Store.
func (s *SQLStore) Load() ([]Record, error) {
	rows, err := s.db.Query(`SELECT bucket, ip, failures, blocked_until, level, block_fails FROM guard_ips`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var fails string
		var until int64
		if err := rows.Scan(&r.Bucket, &r.IP, &fails, &until, &r.Level, &r.BlockFails); err != nil {
			return nil, err
		}
		for _, f := range strings.Fields(fails) {
			if n, err := strconv.ParseInt(f, 10, 64); err == nil {
				r.Failures = append(r.Failures, time.Unix(n, 0).UTC())
			}
		}
		if until > 0 {
			r.BlockedUntil = time.Unix(until, 0).UTC()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Save implements Store.
func (s *SQLStore) Save(r Record) error {
	f := make([]string, len(r.Failures))
	for i, t := range r.Failures {
		f[i] = strconv.FormatInt(t.Unix(), 10)
	}
	var until int64
	if !r.BlockedUntil.IsZero() {
		until = r.BlockedUntil.Unix()
	}
	_, err := s.db.Exec(`INSERT INTO guard_ips(bucket, ip, failures, blocked_until, level, block_fails) VALUES(?,?,?,?,?,?)
		ON CONFLICT(bucket, ip) DO UPDATE SET failures=excluded.failures, blocked_until=excluded.blocked_until,
		level=excluded.level, block_fails=excluded.block_fails`,
		r.Bucket, r.IP, strings.Join(f, " "), until, r.Level, r.BlockFails)
	return err
}

// Delete implements Store.
func (s *SQLStore) Delete(bucket, ip string) error {
	_, err := s.db.Exec(`DELETE FROM guard_ips WHERE bucket=? AND ip=?`, bucket, ip)
	return err
}
