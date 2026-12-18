// Package policy enforces the hourly send limit of a domain's mailboxes
// through Postfix policy delegation (SMTPD_POLICY_README): the panel listens
// on an internal TCP port (10031, never published) and Postfix asks it at
// END-OF-DATA (smtpd_end_of_data_restrictions; protocol_state
// END-OF-MESSAGE) on the submission and smtps services only.
//
// The protocol is a set of name=value lines ended by an empty line; the
// answer is "action=<...>" followed by an empty line. Postfix keeps the
// connection open and sends many requests on it.
//
// The limit is the send_limit_per_hour of the SASL login's domain (0 =
// unlimited). Recipients (recipient_count) are counted per lowercased
// sasl_username in a sliding one-hour window of minute buckets; a message
// that would go over the limit gets DEFER_IF_PERMIT 4.7.1 and is not
// counted; one with more recipients than the whole limit gets REJECT 5.7.1
// (it could never be sent). Counters live in memory and are written to the
// panel DB once a minute (outside the lock), and loaded from it at start.
// When the panel is down Postfix's default_action (DUNNO) lets mail through.
package policy

import (
	"bufio"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Window is the sliding window of the limit.
	Window = time.Hour
	// MaxLine is the longest request line accepted (bytes, without "\n").
	MaxLine = 1024
	// MaxAttrs is the most attributes one request may have.
	MaxAttrs = 100
	// DefaultMaxUsers caps the logins tracked in memory.
	DefaultMaxUsers = 100000
	// FlushEvery is how often Run writes the counters to the store.
	FlushEvery = time.Minute
	// DefaultIdleTimeout closes a connection with no request for this long
	// (Postfix closes idle policy connections after 300s itself).
	DefaultIdleTimeout = 330 * time.Second
	// DefaultMaxConns caps concurrent connections.
	DefaultMaxConns = 256

	ActionDunno = "action=DUNNO"
	ActionDefer = "action=DEFER_IF_PERMIT 4.7.1 Saatlik gönderim limiti aşıldı"
	// ActionReject answers a message with more recipients than the whole
	// hourly limit: it could never be sent, so the error is permanent.
	ActionReject = "action=REJECT 5.7.1 Bu mesajın alıcı sayısı saatlik gönderim limitini aşıyor"
)

// buckets is the number of minute buckets of the window.
const buckets = int(Window / time.Minute)

// LimitFunc returns the hourly recipient limit of a (lowercased) login; 0
// means unlimited.
type LimitFunc func(login string) (int, error)

// Count is one persisted minute bucket.
type Count struct {
	Login  string
	Minute int64 // unix seconds / 60
	N      int
}

// Store persists minute buckets.
type Store interface {
	// Load returns the buckets with Minute >= since.
	Load(since int64) ([]Count, error)
	// Write upserts counts and deletes buckets with Minute < before.
	Write(counts []Count, before int64) error
}

// Options configures a Limiter.
type Options struct {
	Limit    LimitFunc
	Store    Store // nil: memory only
	Now      func() time.Time
	MaxUsers int // 0 = DefaultMaxUsers
	Logf     func(format string, args ...any)
}

type bucket struct {
	minute int64
	n      int
}

// user is one login's ring of minute buckets, indexed by minute % buckets.
type user struct {
	ring     [buckets]bucket
	lastSeen time.Time
}

// sum returns the recipients counted in the window ending at minute now.
func (u *user) sum(now int64) int {
	t := 0
	for _, b := range u.ring {
		if b.n > 0 && b.minute > now-int64(buckets) && b.minute <= now {
			t += b.n
		}
	}
	return t
}

func (u *user) add(minute int64, n int) {
	b := &u.ring[int(minute%int64(buckets))]
	if b.minute != minute {
		*b = bucket{minute: minute}
	}
	b.n += n
}

type key struct {
	login  string
	minute int64
}

// Limiter holds the counters.
type Limiter struct {
	o Options

	mu    sync.Mutex
	users map[string]*user
	dirty map[key]bool

	wmu sync.Mutex // serializes store writes (outside mu)
}

// NewLimiter builds a Limiter and loads the last hour from the store. A
// load error is returned along with a working (empty) Limiter.
func NewLimiter(o Options) (*Limiter, error) {
	if o.Limit == nil {
		o.Limit = func(string) (int, error) { return 0, nil }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxUsers <= 0 {
		o.MaxUsers = DefaultMaxUsers
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	l := &Limiter{o: o, users: map[string]*user{}, dirty: map[key]bool{}}
	if o.Store == nil {
		return l, nil
	}
	now := minuteOf(o.Now())
	rows, err := o.Store.Load(now - int64(buckets) + 1)
	if err != nil {
		return l, fmt.Errorf("policy: loading send counters: %w", err)
	}
	for _, c := range rows {
		if c.N <= 0 || c.Minute > now {
			continue
		}
		u := l.users[c.Login]
		if u == nil {
			if len(l.users) >= o.MaxUsers {
				continue
			}
			u = &user{lastSeen: o.Now()}
			l.users[c.Login] = u
		}
		u.add(c.Minute, c.N)
	}
	return l, nil
}

func minuteOf(t time.Time) int64 { return t.Unix() / 60 }

// Len returns the number of logins tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.users)
}

// Decide answers one policy request (its attributes) with the action line
// (without the terminating empty line).
func (l *Limiter) Decide(attrs map[string]string) string {
	// smtpd_end_of_data_restrictions run in Postfix's END-OF-MESSAGE state.
	if attrs["request"] != "smtpd_access_policy" || !strings.EqualFold(attrs["protocol_state"], "END-OF-MESSAGE") {
		return ActionDunno
	}
	login := strings.ToLower(strings.TrimSpace(attrs["sasl_username"]))
	if login == "" {
		return ActionDunno
	}
	n, err := strconv.Atoi(attrs["recipient_count"])
	if err != nil || n < 1 {
		n = 1
	}
	limit, err := l.o.Limit(login)
	if err != nil {
		l.o.Logf("policy: limit lookup for %s: %v (allowing)", login, err)
		return ActionDunno
	}
	if limit <= 0 {
		return ActionDunno
	}
	if n > limit {
		l.o.Logf("policy: message over the whole limit login=%s recipients=%d limit=%d/h (rejected)", login, n, limit)
		return ActionReject
	}
	now := l.o.Now()
	m := minuteOf(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	u := l.users[login]
	if u == nil {
		l.makeRoomLocked(m)
		u = &user{}
		l.users[login] = u
	}
	u.lastSeen = now
	used := u.sum(m)
	if used+n > limit {
		l.o.Logf("policy: send limit reached login=%s used=%d recipients=%d limit=%d/h", login, used, n, limit)
		return ActionDefer
	}
	u.add(m, n)
	l.dirty[key{login, m}] = true
	return ActionDunno
}

// makeRoomLocked keeps len(users) below MaxUsers: first logins with nothing
// left in the window, then the least recently seen one.
func (l *Limiter) makeRoomLocked(now int64) {
	if len(l.users) < l.o.MaxUsers {
		return
	}
	for k, u := range l.users {
		if u.sum(now) == 0 {
			delete(l.users, k)
		}
	}
	for len(l.users) >= l.o.MaxUsers {
		var oldest string
		var at time.Time
		for k, u := range l.users {
			if oldest == "" || u.lastSeen.Before(at) {
				oldest, at = k, u.lastSeen
			}
		}
		delete(l.users, oldest)
	}
}

// Flush writes the changed buckets and deletes expired ones, outside the
// counter lock. A failed write is retried at the next flush.
func (l *Limiter) Flush() {
	if l.o.Store == nil {
		return
	}
	now := minuteOf(l.o.Now())
	l.mu.Lock()
	var counts []Count
	for k := range l.dirty {
		if u := l.users[k.login]; u != nil {
			if b := u.ring[int(k.minute%int64(buckets))]; b.minute == k.minute {
				counts = append(counts, Count{Login: k.login, Minute: k.minute, N: b.n})
			}
		}
	}
	dirty := l.dirty
	l.dirty = map[key]bool{}
	l.mu.Unlock()

	l.wmu.Lock()
	err := l.o.Store.Write(counts, now-int64(buckets)+1)
	l.wmu.Unlock()
	if err != nil {
		l.o.Logf("policy: writing %d send counters: %v", len(counts), err)
		l.mu.Lock()
		for k := range dirty {
			l.dirty[k] = true
		}
		l.mu.Unlock()
	}
}

// Run flushes every FlushEvery until done is closed, then once more.
func (l *Limiter) Run(done <-chan struct{}) {
	t := time.NewTicker(FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			l.Flush()
			return
		case <-t.C:
			l.Flush()
		}
	}
}

// Server is the policy delegation TCP server.
type Server struct {
	Limiter *Limiter
	// Allowed reports whether a client address may ask (Postfix's fixed
	// address); others are closed without an answer.
	Allowed     func(netip.Addr) bool
	IdleTimeout time.Duration // 0 = DefaultIdleTimeout
	MaxConns    int           // 0 = DefaultMaxConns
	Logf        func(format string, args ...any)

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]bool
	closed bool
	wg     sync.WaitGroup

	logMu   sync.Mutex
	lastLog time.Time
}

var errClosed = errors.New("policy: server closed")

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Serve accepts connections on ln until Close.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		ln.Close()
		return errClosed
	}
	s.ln = ln
	if s.conns == nil {
		s.conns = map[net.Conn]bool{}
	}
	s.mu.Unlock()
	maxConns := s.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConns
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return errClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		if !s.allowed(c.RemoteAddr()) {
			s.refused(c.RemoteAddr())
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed || len(s.conns) >= maxConns {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = true
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.handle(c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
			c.Close()
		}()
	}
}

func (s *Server) allowed(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	return err == nil && s.Allowed != nil && s.Allowed(ap.Addr().Unmap())
}

// refused logs a refused source at most once a minute.
func (s *Server) refused(a net.Addr) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if now := time.Now(); now.Sub(s.lastLog) >= time.Minute {
		s.lastLog = now
		s.logf("policy: refused connection from %s (only Postfix may ask)", a)
	}
}

// Close stops accepting, closes open connections and waits for them.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

// errMalformed ends a connection after answering DUNNO.
var errMalformed = errors.New("malformed policy request")

// readRequest reads one request. io.EOF means the client closed cleanly
// between requests.
func readRequest(br *bufio.Reader) (map[string]string, error) {
	attrs := map[string]string{}
	n := 0
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, errMalformed
		}
		if err != nil {
			if err == io.EOF && len(line) == 0 && n == 0 {
				return nil, io.EOF
			}
			return nil, err
		}
		line = line[:len(line)-1]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) > MaxLine {
			return nil, errMalformed
		}
		if len(line) == 0 {
			return attrs, nil
		}
		n++
		if n > MaxAttrs {
			return nil, errMalformed
		}
		name, value, ok := strings.Cut(string(line), "=")
		if !ok || name == "" {
			return nil, errMalformed
		}
		attrs[name] = value
	}
}

func (s *Server) handle(c net.Conn) {
	idle := s.IdleTimeout
	if idle <= 0 {
		idle = DefaultIdleTimeout
	}
	// Room for MaxLine plus "\r\n".
	br := bufio.NewReaderSize(c, MaxLine+2)
	for {
		c.SetReadDeadline(time.Now().Add(idle))
		attrs, err := readRequest(br)
		if errors.Is(err, errMalformed) {
			s.logf("policy: malformed request from %s; answering DUNNO and closing", c.RemoteAddr())
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			io.WriteString(c, ActionDunno+"\n\n")
			return
		}
		if err != nil {
			return
		}
		action := s.Limiter.Decide(attrs)
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, action+"\n\n"); err != nil {
			return
		}
	}
}

// SQLStore keeps minute buckets in the panel DB's send_counts table.
type SQLStore struct{ db *sql.DB }

// NewSQLStore returns a Store on the panel DB.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{db: db} }

// Load implements Store.
func (s *SQLStore) Load(since int64) ([]Count, error) {
	rows, err := s.db.Query(`SELECT login, minute, count FROM send_counts WHERE minute >= ?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Count
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Login, &c.Minute, &c.N); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Write implements Store.
func (s *SQLStore) Write(counts []Count, before int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range counts {
		if _, err := tx.Exec(`INSERT INTO send_counts(login, minute, count) VALUES(?,?,?)
			ON CONFLICT(login, minute) DO UPDATE SET count=excluded.count`, c.Login, c.Minute, c.N); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM send_counts WHERE minute < ?`, before); err != nil {
		return err
	}
	return tx.Commit()
}

// DomainLimit returns a LimitFunc reading send_limit_per_hour of the
// login's domain from the mail DB (unknown domain: unlimited).
func DomainLimit(mailDB *sql.DB) LimitFunc {
	return func(login string) (int, error) {
		i := strings.LastIndexByte(login, '@')
		if i < 0 {
			return 0, nil
		}
		var n int
		err := mailDB.QueryRow(`SELECT send_limit_per_hour FROM domains WHERE name=?`, login[i+1:]).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return n, err
	}
}
