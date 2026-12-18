package web

import "net/http"

// requireCSRF rejects state-changing requests (POST, PUT, PATCH, DELETE)
// whose "csrf" form field or X-CSRF-Token header does not match the
// session's token. It must run inside withSession.
func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
			tok := r.Header.Get("X-CSRF-Token")
			if tok == "" {
				tok = r.PostFormValue("csrf")
			}
			if !tokensEqual(csrfToken(r), tok) {
				s.httpError(w, r, http.StatusForbidden, "error.forbidden")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
