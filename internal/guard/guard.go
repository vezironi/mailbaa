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
// Some addresses are never blocked: the compose network gateway, the
// internal service addresses and the allowlist. For those a client over
// the threshold only gets a delay of MaxExemptDelay. Docker's userland
// proxy (IPv6 clients on published ports, hairpin NAT, rootless Docker)
// makes every proxied client look like the gateway, so mail failures from
// the gateway are also counted per account (bucket Gateway, keyed on the
// lowercased login; ruling R29): an account that sees 10 distinct wrong
// passwords through the gateway in 10 minutes is refused through the
// gateway, with the same escalation. Panel password logins through the
// gateway are counted per account the same way (ReserveAccount): /me
// logins in the Gateway bucket itself (so a mail-side block of a mailbox
// also closes /me through the gateway, and the other way round), admin
// logins in bucket PanelUser, keyed on the lowercased username.
//
// Mail failures are counted once per distinct (login, password hash): a
// phone retrying a stale password does not lock out its whole office.
//
// Clients are keyed by IPv4 address or IPv6 /64. State lives in memory,
// bounded by MaxEntries (unblocked entries are evicted first). A Store (the
// panel DB) keeps blocks and recent counts across restarts: blocks and
// unblocks are written at once, counts by Flush (Run calls it every
// minute). Store writes never happen under the guard's lock.
package guard

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"hash/fnv"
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
	Mail    = "mail"
	Login   = "login"
	API     = "api"
	Gateway = "gateway" // mail failures through the gateway, keyed on the login
	// PanelUser: admin password failures through the gateway, keyed on the
	// lowercased username.
	PanelUser = "panel_user"
)

// loginBucket reports whether bucket is keyed on a login, not an address.
func loginBucket(bucket string) bool { return bucket == Gateway || bucket == PanelUser }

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
// 10 minutes: 30 minutes, doubling up to 24 hours), Gateway the same per
// account; Login and API keep the panel's earlier limiter (10 failures in
// 15 minutes refuse for 15 minutes), now also doubling on repeat (R28).
var Policies = map[string]Policy{
	Mail:    {Threshold: 10, Window: 10 * time.Minute, Block: 30 * time.Minute, MaxBlock: 24 * time.Hour},
	Gateway: {Threshold: 10, Window: 10 * time.Minute, Block: 30 * time.Minute, MaxBlock: 24 * time.Hour},
	Login:   {Threshold: 10, Window: 15 * time.Minute, Block: 15 * time.Minute, MaxBlock: 24 * time.Hour, AlsoBlockedBy: []string{Mail}},
	API:     {Threshold: 10, Window: 15 * time.Minute, Block: 15 * time.Minute, MaxBlock: 24 * time.Hour},
	// PanelUser follows Login, per account.
	PanelUser: {Threshold: 10, Window: 15 * time.Minute, Block: 15 * time.Minute, MaxBlock: 24 * time.Hour},
}

// MaxExemptDelay is the delay an exempt client over the threshold gets
// instead of a block.
const MaxExemptDelay = 2 * time.Second

// Default memory bounds.
const (
	DefaultMaxEntries       = 100_000
	DefaultMaxGatewayLogins = 50_000
	maxLoginLen             = 320
)

// FlushEvery is how often Run writes failure counts.
const FlushEvery = time.Minute

// Record is the persisted state of one client in one bucket.
type Record struct {
	Bucket, IP string // IP is the client key (IPv4 address, IPv6 /64, or a login for Gateway)
	Failures   []time.Time
	// Tags[i] identifies the credentials of Failures[i] (a short hash of
	// login and password hash); empty = untagged. Same length as Failures.
	Tags         []string
	BlockedUntil time.Time // end of the current or last block; zero = none
	Level        int       // blocks in a row
	BlockFails   int       // failures that started the block
}

func (r Record) clone() Record {
	r.Failures = append([]time.Time(nil), r.Failures...)
	r.Tags = append([]string(nil), r.Tags...)
	return r
}

// Key names one record.
type Key struct{ Bucket, IP string }

// Store persists records.
type Store interface {
	Load() ([]Record, error)
	// Write saves and deletes records in one transaction.
	Write(saves []Record, deletes []Key) error
}

// Options configures a Guard.
type Options struct {
	Store  Store          // nil: memory only
	Exempt []netip.Prefix // never blocked (gateway, service addresses)
	// Gateway is the compose network gateway; mail failures from it are
	// counted per account (bucket Gateway). It should be in Exempt too.
	Gateway          netip.Addr
	Logf             func(format string, args ...any)
	MaxEntries       int // default DefaultMaxEntries
	MaxGatewayLogins int // default DefaultMaxGatewayLogins
}

// Decision is the answer for one client.
type Decision struct {
	Blocked bool
	Until   time.Time     // when Blocked: end of the block
	Delay   time.Duration // exempt client over the threshold: slow it down
}

type entry struct {
	Record
	pending  []time.Time // reserved, not yet decided attempts
	lastSeen time.Time
	version  uint64
	saved    bool // a row may exist in the store
}

// write is a snapshot to persist (or a delete when del).
type write struct {
	key     Key
	rec     Record
	del     bool
	version uint64
}

// Guard is safe for concurrent use.
type Guard struct {
	mu         sync.Mutex
	store      Store
	exempt     []netip.Prefix
	gateway    netip.Addr
	allow      []netip.Prefix
	entries    map[Key]*entry
	dirty      map[Key]bool
	deletes    map[Key]uint64 // pending deletes, by version
	gwCount    int
	maxEntries int
	maxGW      int
	logf       func(string, ...any)
	ops        int
	version    uint64
	gwSeen     time.Time // last mail failure through the gateway
	policySeen time.Time // last authorized auth policy request
	tagKey     []byte    // per-process key of SecretTag

	wmu     sync.Mutex     // serializes store writes
	written map[Key]uint64 // newest version written per key
}

// New builds a Guard and loads the stored records.
func New(o Options) (*Guard, error) {
	g := &Guard{store: o.Store, exempt: o.Exempt, gateway: o.Gateway, entries: map[Key]*entry{},
		dirty: map[Key]bool{}, deletes: map[Key]uint64{}, written: map[Key]uint64{}, logf: o.Logf,
		maxEntries: o.MaxEntries, maxGW: o.MaxGatewayLogins}
	if g.logf == nil {
		g.logf = log.Printf
	}
	g.tagKey = make([]byte, 32)
	if _, err := rand.Read(g.tagKey); err != nil {
		return nil, fmt.Errorf("guard: key: %w", err)
	}
	if g.maxEntries <= 0 {
		g.maxEntries = DefaultMaxEntries
	}
	if g.maxGW <= 0 {
		g.maxGW = DefaultMaxGatewayLogins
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
		if len(r.Tags) != len(r.Failures) {
			r.Tags = make([]string, len(r.Failures))
		}
		g.entries[Key{r.Bucket, r.IP}] = &entry{Record: r, saved: true}
		if loginBucket(r.Bucket) {
			g.gwCount++
		}
	}
	return g, nil
}

// ServiceExempt returns the addresses that are never blocked on the compose
// network with the given first three octets (MAILBAA_IP_PREFIX): the
// gateway .1 and the fixed service addresses (dovecot .10, panel .20,
// postfix .30, rspamd .40). The gateway is the first element.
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
// commas or spaces. A prefix shorter than /8 (IPv4) or /48 (IPv6) is
// refused: it would switch the protection off for far too many clients.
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
		if !p.IsValid() || (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 48) {
			return nil, fmt.Errorf("prefix %q is too wide (minimum /8 for IPv4, /48 for IPv6)", f)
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

// loginKey normalizes a login for the Gateway bucket.
func loginKey(login string) string {
	login = strings.ToLower(strings.TrimSpace(login))
	if len(login) > maxLoginLen {
		login = login[:maxLoginLen]
	}
	return login
}

// tag is a short, non-reversible identifier of one set of credentials.
func tag(parts ...string) string {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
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

// isGatewayLocked: a is the gateway and not allowlisted (an allowlisted
// gateway is the admin's explicit choice).
func (g *Guard) isGatewayLocked(a netip.Addr) bool {
	if !g.gateway.IsValid() || a != g.gateway.Unmap() {
		return false
	}
	for _, p := range g.allow {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// pruneLocked drops failures outside the window.
func pruneLocked(e *entry, pol Policy, now time.Time) {
	cut := now.Add(-pol.Window)
	i := 0
	for i < len(e.Failures) && !e.Failures[i].After(cut) {
		i++
	}
	if i > 0 {
		e.Failures = e.Failures[i:]
		e.Tags = e.Tags[i:]
	}
	j := 0
	for j < len(e.pending) && !e.pending[j].After(cut) {
		j++
	}
	e.pending = e.pending[j:]
}

func (g *Guard) get(bucket, k string, create bool, now time.Time) *entry {
	e := g.entries[Key{bucket, k}]
	if e == nil && create {
		e = &entry{Record: Record{Bucket: bucket, IP: k}}
		g.entries[Key{bucket, k}] = e
		if loginBucket(bucket) {
			g.gwCount++
		}
		if _, ok := g.deletes[Key{bucket, k}]; ok {
			// The old row is still in the store: the next save
			// overwrites it, a later drop must delete it.
			delete(g.deletes, Key{bucket, k})
			e.saved = true
		}
	}
	if e != nil && create {
		e.lastSeen = now
	}
	return e
}

func (g *Guard) bump(e *entry) {
	g.version++
	e.version = g.version
}

// blockedLocked returns the latest active block end for k in bucket and
// the buckets it inherits blocks from.
func (g *Guard) blockedLocked(bucket, k string, now time.Time) (time.Time, bool) {
	var until time.Time
	for _, b := range append([]string{bucket}, Policies[bucket].AlsoBlockedBy...) {
		if e := g.get(b, k, false, now); e != nil && e.BlockedUntil.After(now) && e.BlockedUntil.After(until) {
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
	if !ok || !valid || loginBucket(bucket) {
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
	if e := g.get(bucket, k, false, now); e != nil {
		pruneLocked(e, pol, now)
		if len(e.Failures) >= pol.Threshold {
			return Decision{Delay: MaxExemptDelay}
		}
	}
	return Decision{}
}

// CheckMail is Check for a mail login of login from remote. Through the
// gateway the account (bucket Gateway) can be blocked even though the
// address cannot.
func (g *Guard) CheckMail(remote, login string, now time.Time) Decision {
	k, a, valid := clientKey(remote)
	if !valid {
		return Decision{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.isGatewayLocked(a) {
		if lk := loginKey(login); lk != "" {
			if until, blocked := g.blockedLocked(Gateway, lk, now); blocked {
				return Decision{Blocked: true, Until: until}
			}
		}
		return g.exemptDecisionLocked(Mail, k, Policies[Mail], now)
	}
	if g.exemptLocked(a) {
		return g.exemptDecisionLocked(Mail, k, Policies[Mail], now)
	}
	if until, blocked := g.blockedLocked(Mail, k, now); blocked {
		return Decision{Blocked: true, Until: until}
	}
	return Decision{}
}

// Fail records a failed authentication (untagged: every call counts). A
// client that is already blocked is not counted further.
func (g *Guard) Fail(bucket, ip string, now time.Time) {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid || loginBucket(bucket) {
		return
	}
	g.mu.Lock()
	w := g.failLocked(bucket, k, "", g.exemptLocked(a), pol, now)
	g.maintainLocked(now)
	g.mu.Unlock()
	g.writeNow(w)
}

// FailMail records a failed mail login. Repeats of the same login and
// password hash within the window count once. Through the gateway the
// failure also counts for the account (bucket Gateway).
func (g *Guard) FailMail(remote, login, pwhash string, now time.Time) {
	k, a, valid := clientKey(remote)
	if !valid {
		return
	}
	lk := loginKey(login)
	g.mu.Lock()
	var ws []*write
	exempt := g.exemptLocked(a)
	ws = append(ws, g.failLocked(Mail, k, tag(lk, pwhash), exempt, Policies[Mail], now))
	if g.isGatewayLocked(a) {
		g.gwSeen = now
		if lk != "" {
			ws = append(ws, g.failLocked(Gateway, lk, tag(pwhash), false, Policies[Gateway], now))
		}
	}
	g.maintainLocked(now)
	g.mu.Unlock()
	g.writeNow(ws...)
}

// failLocked counts one failure; it returns the write to do at once (a new
// block) or nil.
func (g *Guard) failLocked(bucket, k, tg string, exempt bool, pol Policy, now time.Time) *write {
	e := g.get(bucket, k, true, now)
	if !exempt && e.BlockedUntil.After(now) {
		return nil
	}
	pruneLocked(e, pol, now)
	if tg != "" {
		for _, t := range e.Tags {
			if t == tg {
				return nil // the same credentials again: counted once
			}
		}
	}
	e.Failures = append(e.Failures, now)
	e.Tags = append(e.Tags, tg)
	if exempt {
		// Only the delay needs the count; keep it bounded, never persist.
		if n := len(e.Failures); n > pol.Threshold {
			e.Failures = append(e.Failures[:0], e.Failures[n-pol.Threshold:]...)
			e.Tags = append(e.Tags[:0], e.Tags[n-pol.Threshold:]...)
		}
		return nil
	}
	g.bump(e)
	key := Key{bucket, k}
	if len(e.Failures) < pol.Threshold {
		g.dirty[key] = true
		return nil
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
	e.Failures, e.Tags = nil, nil
	g.logf("guard: blocked bucket=%s ip=%s for %s (failures=%d level=%d)", bucket, k, d, e.BlockFails, e.Level)
	delete(g.dirty, key)
	e.saved = true
	return &write{key: key, rec: e.Record.clone(), version: e.version}
}

// maintainLocked bounds memory: every 256 operations clients with nothing
// left to remember are dropped; past the caps, the least recently seen
// unblocked entries are evicted (then blocked ones, if still needed).
func (g *Guard) maintainLocked(now time.Time) {
	g.ops++
	if g.ops%256 == 0 {
		for k, e := range g.entries {
			pol := Policies[k.Bucket]
			pruneLocked(e, pol, now)
			if len(e.Failures) > 0 || len(e.pending) > 0 {
				continue
			}
			if !e.BlockedUntil.IsZero() && now.Sub(e.BlockedUntil) <= pol.MaxBlock {
				continue // the level still matters
			}
			g.dropLocked(k, e)
		}
	}
	if g.gwCount > g.maxGW {
		g.evictLocked(now, func(k Key) bool { return loginBucket(k.Bucket) }, g.gwCount-g.maxGW*9/10)
	}
	if len(g.entries) > g.maxEntries {
		g.evictLocked(now, func(Key) bool { return true }, len(g.entries)-g.maxEntries*9/10)
	}
}

func (g *Guard) dropLocked(k Key, e *entry) {
	delete(g.entries, k)
	delete(g.dirty, k)
	if loginBucket(k.Bucket) {
		g.gwCount--
	}
	if e.saved {
		g.version++
		g.deletes[k] = g.version
	}
}

// evictLocked drops n entries matching sel: unblocked ones first, oldest
// lastSeen first, entries with requests in flight last.
func (g *Guard) evictLocked(now time.Time, sel func(Key) bool, n int) {
	type cand struct {
		k       Key
		e       *entry
		blocked bool
	}
	var cs []cand
	for k, e := range g.entries {
		if sel(k) {
			cs = append(cs, cand{k, e, e.BlockedUntil.After(now) || len(e.pending) > 0})
		}
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].blocked != cs[j].blocked {
			return !cs[i].blocked
		}
		return cs[i].e.lastSeen.Before(cs[j].e.lastSeen)
	})
	for i := 0; i < n && i < len(cs); i++ {
		g.dropLocked(cs[i].k, cs[i].e)
	}
}

// writeNow persists the given writes outside the guard lock, skipping
// snapshots older than one already written for the same key.
func (g *Guard) writeNow(ws ...*write) {
	if g.store == nil {
		return
	}
	any := false
	for _, w := range ws {
		any = any || w != nil
	}
	if !any {
		return // never wait for another caller's write
	}
	g.wmu.Lock()
	defer g.wmu.Unlock()
	var saves []Record
	var dels []Key
	var keep []*write
	for _, w := range ws {
		if w == nil || w.version <= g.written[w.key] {
			continue
		}
		keep = append(keep, w)
		if w.del {
			dels = append(dels, w.key)
		} else {
			saves = append(saves, w.rec)
		}
	}
	if len(keep) == 0 {
		return
	}
	if err := g.store.Write(saves, dels); err != nil {
		g.logf("guard: store write (%d saves, %d deletes): %v", len(saves), len(dels), err)
		return
	}
	if len(g.written) > 2*g.maxEntries {
		g.written = map[Key]uint64{} // bound it; versions only guard against reordering in flight
	}
	for _, w := range keep {
		g.written[w.key] = w.version
	}
}

// Flush writes the changed failure counts and pending deletes, in one
// transaction, outside the guard lock.
func (g *Guard) Flush() {
	g.mu.Lock()
	var ws []*write
	for k := range g.dirty {
		if e := g.entries[k]; e != nil {
			e.saved = true
			ws = append(ws, &write{key: k, rec: e.Record.clone(), version: e.version})
		}
	}
	for k, v := range g.deletes {
		ws = append(ws, &write{key: k, del: true, version: v})
	}
	g.dirty = map[Key]bool{}
	g.deletes = map[Key]uint64{}
	g.mu.Unlock()
	g.writeNow(ws...)
}

// Run flushes every FlushEvery until ctx ends, then once more.
func (g *Guard) Run(ctx context.Context) {
	t := time.NewTicker(FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			g.Flush()
			return
		case <-t.C:
			g.Flush()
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
	tag    string // credentials tag (account tickets)
	at     time.Time
	exempt bool
	done   bool
	acct   *Ticket // per-account attempt reserved with this one, or nil
}

// Reserve atomically claims an attempt for a client: it is refused while
// the client is blocked or while its failures plus attempts in flight have
// reached the threshold, so parallel requests cannot overshoot it. Exempt
// clients are never refused (see Ticket.Delay).
func (g *Guard) Reserve(bucket, ip string, now time.Time) (*Ticket, bool) {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid || loginBucket(bucket) {
		return &Ticket{done: true}, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reserveLocked(bucket, k, a, pol, now)
}

func (g *Guard) reserveLocked(bucket, k string, a netip.Addr, pol Policy, now time.Time) (*Ticket, bool) {
	t := &Ticket{g: g, bucket: bucket, k: k, at: now}
	if g.exemptLocked(a) {
		t.exempt = true
		t.Delay = g.exemptDecisionLocked(bucket, k, pol, now).Delay
		return t, true
	}
	if _, blocked := g.blockedLocked(bucket, k, now); blocked {
		return nil, false
	}
	e := g.get(bucket, k, true, now)
	pruneLocked(e, pol, now)
	if len(e.Failures)+len(e.pending) >= pol.Threshold {
		return nil, false
	}
	e.pending = append(e.pending, now)
	g.maintainLocked(now)
	return t, true
}

// SecretTag is a short keyed hash of a submitted secret, for the tag of
// ReserveAccount: repeats of the same wrong password count once. The key
// lives only in this process, so stored tags reveal nothing offline.
func (g *Guard) SecretTag(secret string) string {
	m := hmac.New(sha256.New, g.tagKey)
	m.Write([]byte(secret))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// ReserveAccount is Reserve for a panel password login of login. When the
// client is the gateway (and not allowlisted), it also reserves an attempt
// for the account in acctBucket (Gateway for mailboxes, PanelUser for
// admins), atomically with the client's: the account can be blocked
// through the gateway even though the gateway address cannot. secretTag
// (from SecretTag) makes repeats of the same password count once.
func (g *Guard) ReserveAccount(bucket, ip, acctBucket, login, secretTag string, now time.Time) (*Ticket, bool) {
	pol, ok := Policies[bucket]
	k, a, valid := clientKey(ip)
	if !ok || !valid || loginBucket(bucket) {
		return &Ticket{done: true}, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.reserveLocked(bucket, k, a, pol, now)
	if !ok {
		return nil, false
	}
	lk := loginKey(login)
	apol, aok := Policies[acctBucket]
	if !aok || !loginBucket(acctBucket) || lk == "" || !g.isGatewayLocked(a) {
		return t, true
	}
	refuse := func() (*Ticket, bool) {
		if !t.exempt {
			t.dropPendingLocked()
		}
		return nil, false
	}
	if _, blocked := g.blockedLocked(acctBucket, lk, now); blocked {
		return refuse()
	}
	e := g.get(acctBucket, lk, true, now)
	pruneLocked(e, apol, now)
	tg := tag(secretTag)
	known := false
	for _, x := range e.Tags {
		known = known || x == tg
	}
	// A password already counted does not count again: no slot needed.
	if !known && len(e.Failures)+len(e.pending) >= apol.Threshold {
		return refuse()
	}
	at := &Ticket{g: g, bucket: acctBucket, k: lk, tag: tg, at: now}
	if !known {
		e.pending = append(e.pending, now)
	} else {
		at.exempt = true // nothing reserved; Fail only re-checks the tag
	}
	t.acct = at
	g.maintainLocked(now)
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
	if !t.exempt {
		t.dropPendingLocked()
	}
	ws := []*write{g.failLocked(t.bucket, t.k, "", t.exempt, Policies[t.bucket], t.at)}
	if a := t.acct; a != nil {
		a.done = true
		if !a.exempt {
			a.dropPendingLocked()
		}
		// The account bucket is never exempt; a.exempt only means no slot
		// was reserved (a repeat of a counted password).
		ws = append(ws, g.failLocked(a.bucket, a.k, a.tag, false, Policies[a.bucket], a.at))
	}
	g.mu.Unlock()
	g.writeNow(ws...)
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
	if t.g == nil {
		return
	}
	t.g.mu.Lock()
	defer t.g.mu.Unlock()
	for x := t; x != nil; x = x.acct {
		x.done = true
		if !x.exempt {
			x.dropPendingLocked()
		}
	}
}

func (t *Ticket) dropPendingLocked() {
	e := t.g.entries[Key{t.bucket, t.k}]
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
	Bucket, IP string // IP is the login for Gateway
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
		if !loginBucket(k.Bucket) {
			if p, err := netip.ParsePrefix(k.IP); err == nil && g.exemptLocked(p.Addr()) {
				continue
			} else if a, err := netip.ParseAddr(k.IP); err == nil && g.exemptLocked(a) {
				continue
			}
		}
		out = append(out, BlockInfo{Bucket: k.Bucket, IP: k.IP, Until: e.BlockedUntil, Failures: e.BlockFails, Level: e.Level})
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
	return g.unblock(func(k Key) bool { return k.Bucket == bucket && k.IP == ip }) > 0
}

// UnblockClient lifts every block of target: an address (all its IP
// buckets, IPv6 by /64) or a login (buckets Gateway and PanelUser). It returns the
// number of records removed.
func (g *Guard) UnblockClient(target string) int {
	if k, _, ok := clientKey(target); ok {
		return g.unblock(func(key Key) bool { return !loginBucket(key.Bucket) && key.IP == k })
	}
	if p, err := netip.ParsePrefix(target); err == nil {
		s := p.String()
		return g.unblock(func(key Key) bool { return !loginBucket(key.Bucket) && key.IP == s })
	}
	lk := loginKey(target)
	return g.unblock(func(key Key) bool { return loginBucket(key.Bucket) && key.IP == lk })
}

// UnblockAll forgets every record.
func (g *Guard) UnblockAll() int { return g.unblock(func(Key) bool { return true }) }

func (g *Guard) unblock(sel func(Key) bool) int {
	g.mu.Lock()
	var ws []*write
	n := 0
	for k := range g.entries {
		if !sel(k) {
			continue
		}
		n++
		delete(g.entries, k)
		delete(g.dirty, k)
		if loginBucket(k.Bucket) {
			g.gwCount--
		}
		g.logf("guard: unblocked bucket=%s ip=%s", k.Bucket, k.IP)
		g.version++
		delete(g.deletes, k)
		ws = append(ws, &write{key: k, del: true, version: g.version})
	}
	g.mu.Unlock()
	g.writeNow(ws...)
	return n
}

// GatewayFailureSeen is the time of the last mail failure through the
// gateway (zero: none since start).
func (g *Guard) GatewayFailureSeen() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gwSeen
}

// NotePolicyRequest records an authorized auth policy request.
func (g *Guard) NotePolicyRequest(now time.Time) {
	g.mu.Lock()
	g.policySeen = now
	g.mu.Unlock()
}

// LastPolicyRequest is the time of the last authorized auth policy request
// (zero: none since start).
func (g *Guard) LastPolicyRequest() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.policySeen
}

// Len is the number of entries in memory (tests, diagnostics).
func (g *Guard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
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
			ts, tg, _ := strings.Cut(f, ":")
			if n, err := strconv.ParseInt(ts, 10, 64); err == nil {
				r.Failures = append(r.Failures, time.Unix(n, 0).UTC())
				r.Tags = append(r.Tags, tg)
			}
		}
		if until > 0 {
			r.BlockedUntil = time.Unix(until, 0).UTC()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Write implements Store.
func (s *SQLStore) Write(saves []Record, deletes []Key) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range saves {
		f := make([]string, len(r.Failures))
		for i, t := range r.Failures {
			f[i] = strconv.FormatInt(t.Unix(), 10)
			if i < len(r.Tags) && r.Tags[i] != "" {
				f[i] += ":" + r.Tags[i]
			}
		}
		var until int64
		if !r.BlockedUntil.IsZero() {
			until = r.BlockedUntil.Unix()
		}
		if _, err := tx.Exec(`INSERT INTO guard_ips(bucket, ip, failures, blocked_until, level, block_fails) VALUES(?,?,?,?,?,?)
			ON CONFLICT(bucket, ip) DO UPDATE SET failures=excluded.failures, blocked_until=excluded.blocked_until,
			level=excluded.level, block_fails=excluded.block_fails`,
			r.Bucket, r.IP, strings.Join(f, " "), until, r.Level, r.BlockFails); err != nil {
			return err
		}
	}
	for _, k := range deletes {
		if _, err := tx.Exec(`DELETE FROM guard_ips WHERE bucket=? AND ip=?`, k.Bucket, k.IP); err != nil {
			return err
		}
	}
	return tx.Commit()
}
