package web

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// loginLimiter counts failed login attempts per client IP in memory over a
// sliding window. Persistent blocking is out of scope (Plan 3).
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	fails  map[string][]time.Time
	ops    int
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, fails: map[string][]time.Time{}}
}

// prune drops attempts outside the window; caller holds mu.
func (l *loginLimiter) prune(ip string, now time.Time) []time.Time {
	ts := l.fails[ip]
	cut := now.Add(-l.window)
	i := 0
	for i < len(ts) && !ts[i].After(cut) {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = ts
	return ts
}

// reserve atomically claims an attempt slot for ip: it returns false when
// the failure budget is used up, otherwise records a pending failure at now.
// Callers must release the slot unless the attempt actually failed, so only
// failed logins count while parallel requests cannot overshoot the cap.
func (l *loginLimiter) reserve(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.prune(ip, now)
	if len(ts) >= l.max {
		return false
	}
	l.fails[ip] = append(ts, now)
	l.ops++
	if l.ops%256 == 0 { // bound memory: sweep idle entries
		for k := range l.fails {
			l.prune(k, now)
		}
	}
	return true
}

// blocked reports whether ip has used up its failure budget, without
// taking a slot.
func (l *loginLimiter) blocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(ip, now)) >= l.max
}

// release gives back a slot taken by reserve at the given time.
func (l *loginLimiter) release(ip string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.fails[ip]
	for i := len(ts) - 1; i >= 0; i-- {
		if ts[i].Equal(at) {
			ts = append(ts[:i], ts[i+1:]...)
			break
		}
	}
	if len(ts) == 0 {
		delete(l.fails, ip)
		return
	}
	l.fails[ip] = ts
}

// clientIP is the TCP peer address; proxy headers are not trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
