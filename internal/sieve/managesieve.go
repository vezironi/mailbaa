// Package sieve is the panel's minimal ManageSieve (RFC 5804) client and the
// generator of the "mailbaa" vacation script that mailbox users manage from
// the self-service page (/me).
//
// The panel logs in to Dovecot's ManageSieve service (dovecot:4190, never
// published) as "<user>*mailbaa-panel" with the Dovecot master password:
// the master passdb exists only for the sieve protocol and only accepts
// the panel's fixed address (docker/dovecot/dovecot.conf).
package sieve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrNonexistent is returned when the server answers NO (NONEXISTENT).
var ErrNonexistent = errors.New("managesieve: script does not exist")

// ServerError is a NO or BYE answer.
type ServerError struct {
	Status string // "NO" or "BYE"
	Code   string // response code without parentheses, e.g. "NONEXISTENT"
	Msg    string
}

func (e *ServerError) Error() string {
	s := "managesieve: " + e.Status
	if e.Code != "" {
		s += " (" + e.Code + ")"
	}
	if e.Msg != "" {
		s += ": " + strings.TrimSpace(e.Msg)
	}
	return s
}

func (e *ServerError) Is(target error) bool {
	return target == ErrNonexistent && strings.HasPrefix(strings.ToUpper(e.Code), "NONEXISTENT")
}

// Script is one LISTSCRIPTS entry.
type Script struct {
	Name   string
	Active bool
}

// maxLiteral bounds literals read from the server (scripts, messages).
const maxLiteral = 1 << 20

// Client is a ManageSieve connection. It is not safe for concurrent use.
type Client struct {
	conn net.Conn
	r    *bufio.Reader
	caps map[string]string
}

// NewClient reads the server greeting (capabilities) from conn.
func NewClient(conn net.Conn) (*Client, error) {
	c := &Client{conn: conn, r: bufio.NewReader(conn)}
	if err := c.readCaps(); err != nil {
		return nil, err
	}
	return c, nil
}

// item is one token of a response line.
type item struct {
	atom   bool // atom (OK, NO, ACTIVE, a response code) vs string
	val    string
	parens bool // a parenthesized response code
}

// readLine reads one response line, including any literals it contains.
func (c *Client) readLine() ([]item, error) {
	var out []item
	for {
		raw, err := c.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line := strings.TrimRight(raw, "\r\n")
		litLen := -1
		for i := 0; i < len(line); {
			switch ch := line[i]; {
			case ch == ' ':
				i++
			case ch == '"':
				var b strings.Builder
				i++
				for i < len(line) && line[i] != '"' {
					if line[i] == '\\' && i+1 < len(line) {
						i++
					}
					b.WriteByte(line[i])
					i++
				}
				if i >= len(line) {
					return nil, errors.New("managesieve: unterminated string")
				}
				i++
				out = append(out, item{val: b.String()})
			case ch == '(':
				j := i + 1
				inQ := false
				for ; j < len(line); j++ {
					if line[j] == '"' && line[j-1] != '\\' {
						inQ = !inQ
					}
					if line[j] == ')' && !inQ {
						break
					}
				}
				if j >= len(line) {
					return nil, errors.New("managesieve: unterminated response code")
				}
				out = append(out, item{atom: true, parens: true, val: line[i+1 : j]})
				i = j + 1
			case ch == '{' && strings.HasSuffix(line, "}"):
				n, err := strconv.Atoi(strings.TrimSuffix(line[i+1:len(line)-1], "+"))
				if err != nil || n < 0 || n > maxLiteral {
					return nil, fmt.Errorf("managesieve: bad literal %q", line[i:])
				}
				litLen = n
				i = len(line)
			default:
				j := strings.IndexByte(line[i:], ' ')
				if j < 0 {
					j = len(line) - i
				}
				out = append(out, item{atom: true, val: line[i : i+j]})
				i += j
			}
		}
		if litLen < 0 {
			return out, nil
		}
		buf := make([]byte, litLen)
		if _, err := io.ReadFull(c.r, buf); err != nil {
			return nil, err
		}
		out = append(out, item{val: string(buf)})
		// The line goes on after the literal (usually just CRLF).
	}
}

// final reports whether a line is a final OK/NO/BYE response and, for
// NO/BYE, returns it as an error.
func final(l []item) (bool, error) {
	if len(l) == 0 || !l[0].atom {
		return false, nil
	}
	st := strings.ToUpper(l[0].val)
	switch st {
	case "OK":
		return true, nil
	case "NO", "BYE":
		e := &ServerError{Status: st}
		for _, it := range l[1:] {
			if it.parens {
				e.Code = it.val
			} else if !it.atom {
				e.Msg = it.val
			}
		}
		return true, e
	}
	return false, nil
}

// response reads lines until the final one; the data lines are returned.
func (c *Client) response() ([][]item, error) {
	var data [][]item
	for {
		l, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if done, err := final(l); done {
			return data, err
		}
		data = append(data, l)
	}
}

func (c *Client) readCaps() error {
	lines, err := c.response()
	if err != nil {
		return err
	}
	c.caps = map[string]string{}
	for _, l := range lines {
		if len(l) == 0 {
			continue
		}
		v := ""
		if len(l) > 1 {
			v = l[1].val
		}
		c.caps[strings.ToUpper(l[0].val)] = v
	}
	return nil
}

// quote returns s as a ManageSieve quoted string.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// validName refuses what cannot go into a quoted string safely.
func validName(s string) bool {
	return !strings.ContainsAny(s, "\x00\r\n")
}

func (c *Client) cmd(line string) ([][]item, error) {
	if _, err := io.WriteString(c.conn, line+"\r\n"); err != nil {
		return nil, err
	}
	return c.response()
}

// StartTLS upgrades the connection and re-reads the capabilities.
func (c *Client) StartTLS(cfg *tls.Config) error {
	if _, ok := c.caps["STARTTLS"]; !ok {
		return errors.New("managesieve: server does not offer STARTTLS")
	}
	if _, err := c.cmd("STARTTLS"); err != nil {
		return err
	}
	tc := tls.Client(c.conn, cfg)
	if err := tc.Handshake(); err != nil {
		return err
	}
	c.conn, c.r = tc, bufio.NewReader(tc)
	return c.readCaps()
}

// AuthenticatePlain logs in with SASL PLAIN (initial response).
func (c *Client) AuthenticatePlain(authzid, authcid, password string) error {
	for _, s := range []string{authzid, authcid, password} {
		if strings.ContainsRune(s, 0) {
			return errors.New("managesieve: NUL in credentials")
		}
	}
	ir := base64.StdEncoding.EncodeToString([]byte(authzid + "\x00" + authcid + "\x00" + password))
	_, err := c.cmd(`AUTHENTICATE "PLAIN" ` + quote(ir))
	return err
}

// ListScripts returns the user's scripts.
func (c *Client) ListScripts() ([]Script, error) {
	lines, err := c.cmd("LISTSCRIPTS")
	if err != nil {
		return nil, err
	}
	var out []Script
	for _, l := range lines {
		if len(l) == 0 || l[0].atom {
			continue
		}
		s := Script{Name: l[0].val}
		s.Active = len(l) > 1 && l[1].atom && strings.EqualFold(l[1].val, "ACTIVE")
		out = append(out, s)
	}
	return out, nil
}

// GetScript returns a script's content (ErrNonexistent if missing).
func (c *Client) GetScript(name string) (string, error) {
	if !validName(name) {
		return "", errors.New("managesieve: bad script name")
	}
	lines, err := c.cmd("GETSCRIPT " + quote(name))
	if err != nil {
		return "", err
	}
	for _, l := range lines {
		if len(l) > 0 && !l[0].atom {
			return l[0].val, nil
		}
	}
	return "", errors.New("managesieve: GETSCRIPT returned no script")
}

// PutScript uploads (creates or replaces) a script. The server compiles it
// and answers NO with the error message when it does not compile.
func (c *Client) PutScript(name, content string) error {
	if !validName(name) {
		return errors.New("managesieve: bad script name")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "PUTSCRIPT %s {%d+}\r\n%s", quote(name), len(content), content)
	_, err := c.cmd(b.String())
	return err
}

// SetActive activates the named script; "" deactivates every script.
func (c *Client) SetActive(name string) error {
	if !validName(name) {
		return errors.New("managesieve: bad script name")
	}
	_, err := c.cmd("SETACTIVE " + quote(name))
	return err
}

// DeleteScript removes a (non-active) script.
func (c *Client) DeleteScript(name string) error {
	if !validName(name) {
		return errors.New("managesieve: bad script name")
	}
	_, err := c.cmd("DELETESCRIPT " + quote(name))
	return err
}

// Close logs out (best effort) and closes the connection.
func (c *Client) Close() error {
	_, lerr := c.cmd("LOGOUT")
	cerr := c.conn.Close()
	if lerr != nil && !errors.Is(lerr, io.EOF) {
		return lerr
	}
	return cerr
}

// Dialer opens authenticated ManageSieve sessions for mailbox users with
// the Dovecot master user.
type Dialer struct {
	Addr string // host:port, e.g. dovecot:4190
	// CertFile is the panel's own certificate (fullchain.pem), the one
	// Dovecot serves. The server's leaf certificate must be byte-for-byte
	// the first certificate in this file (pinning); the name and chain are
	// not checked, because the internal name (dovecot) is not on the
	// certificate and a self-signed certificate has no chain.
	CertFile       string
	MasterUser     string
	MasterPassword string
	// Separator joins user and master user (auth_master_user_separator).
	Separator string
	Timeout   time.Duration
}

// PinnedTLSConfig returns a TLS client config that accepts only the
// server certificate equal to the first certificate in certFile. The file
// is read now, so a renewed certificate is picked up by the next dial.
func PinnedTLSConfig(certFile string) (*tls.Config, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	var pinned []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			pinned = blk.Bytes
			break
		}
	}
	if pinned == nil {
		return nil, fmt.Errorf("%s: no certificate", certFile)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is VerifyPeerCertificate's pin below, not the
		// name/chain check.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || !bytes.Equal(raw[0], pinned) {
				return errors.New("managesieve: server certificate is not the panel's certificate")
			}
			return nil
		},
	}, nil
}

// Open dials, upgrades to TLS (pinned) and logs in as user via the master
// user. The caller must Close the client.
func (d *Dialer) Open(ctx context.Context, user string) (*Client, error) {
	sep := d.Separator
	if sep == "" {
		sep = "*"
	}
	if user == "" || !validName(user) || strings.ContainsAny(user, sep+`"\ `) {
		return nil, fmt.Errorf("managesieve: invalid user %q", user)
	}
	cfg, err := PinnedTLSConfig(d.CertFile)
	if err != nil {
		return nil, err
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.Addr)
	if err != nil {
		return nil, err
	}
	// The whole session (one form submission) must finish in time.
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl.Add(timeout))
	c, err := NewClient(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.StartTLS(cfg); err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.AuthenticatePlain("", user+sep+d.MasterUser, d.MasterPassword); err != nil {
		c.conn.Close()
		return nil, err
	}
	return c, nil
}
