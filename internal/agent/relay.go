package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// RelayConfig is the outbound smarthost the panel configures. The panel
// writes it as JSON to /data/agent/relay/relay.json (0600, panel user);
// the Postfix agent (root) reads it, re-validates every value and turns it
// into Postfix settings. Nothing in it reaches a shell.
type RelayConfig struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"` // 25, 465 (TLS wrapper) or 587 (STARTTLS)
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// RelayPorts are the accepted smarthost ports.
var RelayPorts = []int{25, 465, 587}

const (
	maxRelayUser = 256
	maxRelayPass = 256
)

// ValidRelayHost reports whether h is a DNS hostname (letters, digits and
// hyphens in dot-separated labels of 1-63 characters, 253 at most). No
// brackets, ports, spaces or other characters that would change the
// meaning of a Postfix setting.
func ValidRelayHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidRelayUser reports whether u is a SASL user name Postfix can store:
// printable ASCII without spaces or ':' (sasl_passwd splits user:password
// at the first ':').
func ValidRelayUser(u string) bool {
	if u == "" || len(u) > maxRelayUser {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] <= ' ' || u[i] > '~' || u[i] == ':' {
			return false
		}
	}
	return true
}

// ValidRelayPassword reports whether p fits one sasl_passwd line: valid
// UTF-8 without control characters and without leading or trailing space.
func ValidRelayPassword(p string) bool {
	if p == "" || len(p) > maxRelayPass || !utf8.ValidString(p) || strings.TrimSpace(p) != p {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Validate checks an enabled config (a disabled one is always valid).
func (c RelayConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if !ValidRelayHost(c.Host) {
		return errors.New("relay: invalid host")
	}
	okPort := false
	for _, p := range RelayPorts {
		okPort = okPort || c.Port == p
	}
	if !okPort {
		return errors.New("relay: port must be 25, 465 or 587")
	}
	if c.Username == "" && c.Password == "" {
		return nil
	}
	if !ValidRelayUser(c.Username) {
		return errors.New("relay: invalid user name")
	}
	if !ValidRelayPassword(c.Password) {
		return errors.New("relay: invalid password")
	}
	return nil
}

// Relayhost is the Postfix relayhost value: [host]:port (no MX lookup).
func (c RelayConfig) Relayhost() string {
	return "[" + c.Host + "]:" + strconv.Itoa(c.Port)
}

// WriteRelayConfig validates c and writes it atomically to path (0600); the
// directory is created 0700 when missing.
func WriteRelayConfig(path string, c RelayConfig) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if !c.Enabled {
		c = RelayConfig{} // keep no credentials on disk for a disabled relay
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}

// writeFileAtomic writes data to path through a 0600 temporary file in the
// same directory (created 0700 when missing).
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadRelayConfig reads and validates path; a missing file is a disabled
// relay.
func ReadRelayConfig(path string) (RelayConfig, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return RelayConfig{}, nil
	}
	if err != nil {
		return RelayConfig{}, err
	}
	var c RelayConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return RelayConfig{}, fmt.Errorf("relay: %s: %w", path, err)
	}
	return c, c.Validate()
}

// errInvalidRelay marks a relay.json that failed validation.
var errInvalidRelay = errors.New("invalid relay configuration")

// ApplyRelay reads the relay file and configures Postfix: relay/sasl_passwd
// under PostfixDir (root-only directory, 0600 file, lmdb map), relayhost
// and the smtp_sasl_*/smtp_tls_* settings via postconf -e. TLS with a
// verified certificate is always required towards the relay (465: wrapper
// mode, otherwise STARTTLS). A disabled or missing relay clears relayhost,
// removes the smtp_sasl_* settings (postconf -X) and the password files. With reload, Postfix is reloaded afterwards.
func (s *Server) ApplyRelay(ctx context.Context, reload bool) error {
	c, err := ReadRelayConfig(s.cfg.RelayFile)
	if err != nil {
		return fmt.Errorf("%w: %v", errInvalidRelay, err)
	}
	dir := filepath.Join(s.cfg.PostfixDir, "relay")
	pw := filepath.Join(dir, "sasl_passwd")
	run := func(name string, args ...string) error {
		ctx, cancel := context.WithTimeout(ctx, commandTimeout)
		defer cancel()
		_, err := s.cfg.Runner.Run(ctx, name, args...)
		return err
	}
	removePw := func() error {
		for _, f := range []string{pw, pw + ".lmdb"} {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	// The SASL settings are removed (back to Postfix defaults) whenever no
	// credentials are in use.
	sasl := []string{"smtp_sasl_auth_enable", "smtp_sasl_password_maps", "smtp_sasl_security_options", "smtp_sasl_tls_security_options"}
	var settings []string
	unsetSASL := true
	switch {
	case !c.Enabled:
		if err := removePw(); err != nil {
			return err
		}
		settings = []string{"relayhost=", "smtp_tls_security_level=may", "smtp_tls_wrappermode=no"}
	default:
		wrapper := "no"
		if c.Port == 465 {
			wrapper = "yes"
		}
		settings = []string{"relayhost=" + c.Relayhost()}
		if c.Username != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				return err
			}
			if err := writeFileAtomic(pw, []byte(c.Relayhost()+" "+c.Username+":"+c.Password+"\n")); err != nil {
				return err
			}
			if err := run("postmap", "lmdb:"+pw); err != nil {
				return err
			}
			if err := os.Chmod(pw+".lmdb", 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			settings = append(settings, "smtp_sasl_auth_enable=yes", "smtp_sasl_password_maps=lmdb:"+pw,
				"smtp_sasl_security_options=noanonymous", "smtp_sasl_tls_security_options=noanonymous")
			unsetSASL = false
		} else if err := removePw(); err != nil {
			return err
		}
		// secure: TLS with the relay's certificate verified against
		// smtp_tls_CAfile and matched to the next hop (the [host] of
		// relayhost; smtp_tls_secure_cert_match default nexthop,
		// dot-nexthop), so a spoofed DNS answer or a MITM never sees the
		// SASL password.
		settings = append(settings, "smtp_tls_security_level=secure", "smtp_tls_wrappermode="+wrapper)
	}
	if err := run("postconf", append([]string{"-e"}, settings...)...); err != nil {
		return err
	}
	if unsetSASL {
		if err := run("postconf", append([]string{"-X"}, sasl...)...); err != nil {
			return err
		}
	}
	if c.Enabled {
		s.cfg.Logf("agent: relay set to %s (user %q)", c.Relayhost(), c.Username)
	} else {
		s.cfg.Logf("agent: relay off")
	}
	if reload {
		return run("postfix", "reload")
	}
	return nil
}

// handleRelayApply answers POST /relay/apply (postfix role).
func (s *Server) handleRelayApply(w http.ResponseWriter, r *http.Request) {
	if err := s.ApplyRelay(r.Context(), true); err != nil {
		s.cfg.Logf("agent: relay apply: %v", err)
		if errors.Is(err, errInvalidRelay) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ApplyRelay asks the Postfix agent to apply relay.json (postfix role).
func (c *Client) ApplyRelay(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/relay/apply", nil, nil)
}
