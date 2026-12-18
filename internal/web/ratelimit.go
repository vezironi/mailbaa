package web

import (
	"net"
	"net/http"

	"mailbaa/internal/guard"
)

// reserveLogin claims a panel login attempt (password or second factor)
// for the client in the guard's "login" bucket, which a "mail" block also
// closes (ruling R27). On false a 429 has been written. An exempt client
// over the threshold (gateway, allowlist) is delayed here instead. The
// caller must call Done/Fail/Release on the ticket.
func (s *Server) reserveLogin(w http.ResponseWriter, r *http.Request) (*guard.Ticket, bool) {
	tk, ok := s.guard.Reserve(guard.Login, clientIP(r), s.now())
	if !ok {
		s.httpError(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return nil, false
	}
	if tk.Delay > 0 {
		s.sleep(tk.Delay)
	}
	return tk, true
}

// clientIP is the TCP peer address; proxy headers are not trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
