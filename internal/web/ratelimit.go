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
	return s.reserveAccountLogin(w, r, "", "", "")
}

// reserveAccountLogin is reserveLogin for a password login of login.
// Through the Docker gateway, where every proxied client shares one exempt
// address, the attempt is also counted for the account in acctBucket
// (guard.Gateway for mailboxes, shared with mail logins; guard.PanelUser
// for admins), so guessing one account's password through the gateway is
// blocked, not only delayed. The reservation is atomic and made before
// the password is checked.
func (s *Server) reserveAccountLogin(w http.ResponseWriter, r *http.Request, acctBucket, login, password string) (*guard.Ticket, bool) {
	var tg string
	if acctBucket != "" {
		tg = s.guard.SecretTag(password)
	}
	tk, ok := s.guard.ReserveAccount(guard.Login, clientIP(r), acctBucket, login, tg, s.now())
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
