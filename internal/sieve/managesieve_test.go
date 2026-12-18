package sieve

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// selfSigned returns a TLS certificate and its PEM encoding.
func selfSigned(t *testing.T, cn string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeServer is a scripted ManageSieve server: it records every command
// line it receives and answers from a small in-memory script store.
type fakeServer struct {
	t       *testing.T
	cert    tls.Certificate
	ln      net.Listener
	mu      sync.Mutex
	lines   []string // commands as received (literals inline as <n bytes>)
	scripts map[string]string
	active  string
	authOK  string // the only accepted AUTHENTICATE PLAIN payload (decoded)
}

func newFakeServer(t *testing.T, cert tls.Certificate) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, cert: cert, ln: ln, scripts: map[string]string{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *fakeServer) record(l string) {
	s.mu.Lock()
	s.lines = append(s.lines, l)
	s.mu.Unlock()
}

func (s *fakeServer) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func caps(w io.Writer, tlsDone bool) {
	fmt.Fprint(w, "\"IMPLEMENTATION\" \"Fake Pigeonhole\"\r\n\"SIEVE\" \"fileinto vacation date relational\"\r\n")
	if !tlsDone {
		fmt.Fprint(w, "\"STARTTLS\"\r\n")
	} else {
		fmt.Fprint(w, "\"SASL\" \"PLAIN\"\r\n")
	}
	fmt.Fprint(w, "OK \"ready\"\r\n")
}

// args splits a command line into words, unquoting quoted strings.
func args(line string) []string {
	var out []string
	for i := 0; i < len(line); {
		switch line[i] {
		case ' ':
			i++
		case '"':
			var b strings.Builder
			i++
			for i < len(line) && line[i] != '"' {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				b.WriteByte(line[i])
				i++
			}
			i++
			out = append(out, b.String())
		default:
			j := strings.IndexByte(line[i:], ' ')
			if j < 0 {
				j = len(line) - i
			}
			out = append(out, line[i:i+j])
			i += j
		}
	}
	return out
}

func (s *fakeServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	var w io.Writer = c
	caps(w, false)
	authed := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		// A trailing literal {n+} or {n}: read it.
		var lit string
		if i := strings.LastIndexByte(line, '{'); i >= 0 && strings.HasSuffix(line, "}") {
			n, err := strconv.Atoi(strings.TrimSuffix(line[i+1:len(line)-1], "+"))
			if err == nil {
				buf := make([]byte, n)
				if _, err := io.ReadFull(r, buf); err != nil {
					return
				}
				lit = string(buf)
				r.ReadString('\n') // CRLF after the literal
				line = line[:i] + fmt.Sprintf("<%d bytes>", n)
			}
		}
		a := args(line)
		if len(a) > 0 && a[0] == "AUTHENTICATE" {
			s.record("AUTHENTICATE " + strconv.Quote(a[1]) + " <payload>")
		} else {
			s.record(line)
		}
		if len(a) == 0 {
			fmt.Fprint(w, "NO \"empty\"\r\n")
			continue
		}
		s.mu.Lock()
		switch strings.ToUpper(a[0]) {
		case "STARTTLS":
			fmt.Fprint(w, "OK \"Begin TLS negotiation now.\"\r\n")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if err := tc.Handshake(); err != nil {
				s.mu.Unlock()
				return
			}
			c, w, r = tc, tc, bufio.NewReader(tc)
			caps(w, true)
		case "AUTHENTICATE":
			dec, _ := base64.StdEncoding.DecodeString(a[2])
			if string(dec) == s.authOK {
				authed = true
				fmt.Fprint(w, "OK \"Logged in.\"\r\n")
			} else {
				fmt.Fprint(w, "NO (AUTH) \"Authentication failed.\"\r\n")
			}
		case "LISTSCRIPTS", "GETSCRIPT", "PUTSCRIPT", "SETACTIVE", "DELETESCRIPT":
			if !authed {
				fmt.Fprint(w, "NO \"Not authenticated\"\r\n")
				break
			}
			s.cmd(w, a, lit)
		case "LOGOUT":
			fmt.Fprint(w, "OK \"Logout completed.\"\r\n")
			s.mu.Unlock()
			return
		default:
			fmt.Fprint(w, "NO \"Unknown command\"\r\n")
		}
		s.mu.Unlock()
	}
}

func (s *fakeServer) cmd(w io.Writer, a []string, lit string) {
	switch strings.ToUpper(a[0]) {
	case "LISTSCRIPTS":
		for name := range s.scripts {
			if name == s.active {
				fmt.Fprintf(w, "%q ACTIVE\r\n", name)
			} else {
				// Exercise literal names too.
				fmt.Fprintf(w, "{%d}\r\n%s\r\n", len(name), name)
			}
		}
		fmt.Fprint(w, "OK \"Listscripts completed.\"\r\n")
	case "GETSCRIPT":
		body, ok := s.scripts[a[1]]
		if !ok {
			fmt.Fprint(w, "NO (NONEXISTENT) \"Script does not exist.\"\r\n")
			return
		}
		fmt.Fprintf(w, "{%d}\r\n%s\r\nOK \"Getscript completed.\"\r\n", len(body), body)
	case "PUTSCRIPT":
		if strings.Contains(lit, "syntax-error") {
			msg := "line 1: error: unknown command 'syntax-error'.\r\n"
			fmt.Fprintf(w, "NO {%d}\r\n%s\r\n", len(msg), msg)
			return
		}
		s.scripts[a[1]] = lit
		fmt.Fprint(w, "OK \"Putscript completed.\"\r\n")
	case "SETACTIVE":
		if a[1] != "" {
			if _, ok := s.scripts[a[1]]; !ok {
				fmt.Fprint(w, "NO (NONEXISTENT) \"Script does not exist.\"\r\n")
				return
			}
		}
		s.active = a[1]
		fmt.Fprint(w, "OK \"Setactive completed.\"\r\n")
	case "DELETESCRIPT":
		if a[1] == s.active {
			fmt.Fprint(w, "NO (ACTIVE) \"Cannot delete active script.\"\r\n")
			return
		}
		delete(s.scripts, a[1])
		fmt.Fprint(w, "OK \"Deletescript completed.\"\r\n")
	}
}

func writeCert(t *testing.T, pemBytes []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fullchain.pem")
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManageSieveProtocol(t *testing.T) {
	cert, pemBytes := selfSigned(t, "mail.ornek.test")
	srv := newFakeServer(t, cert)
	srv.authOK = "\x00ali@ornek.test*mailbaa-panel\x00master-secret"
	srv.scripts["own"] = "keep;"
	srv.active = "own"
	d := &Dialer{Addr: srv.ln.Addr().String(), CertFile: writeCert(t, pemBytes),
		MasterUser: "mailbaa-panel", MasterPassword: "master-secret", Timeout: 5 * time.Second}

	c, err := d.Open(context.Background(), "ali@ornek.test")
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.ListScripts()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "own" || !list[0].Active {
		t.Fatalf("list %+v", list)
	}
	body := "require \"vacation\";\r\nvacation \"x\";\r\n"
	if err := c.PutScript("mailbaa", body); err != nil {
		t.Fatal(err)
	}
	if err := c.SetActive("mailbaa"); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetScript("mailbaa")
	if err != nil || got != body {
		t.Fatalf("getscript %q %v", got, err)
	}
	if _, err := c.GetScript("missing"); !errors.Is(err, ErrNonexistent) {
		t.Fatalf("missing script: %v", err)
	}
	err = c.PutScript("bad", "syntax-error;")
	var se *ServerError
	if !errors.As(err, &se) || !strings.Contains(se.Msg, "unknown command") {
		t.Fatalf("NO with literal message: %v", err)
	}
	if err := c.DeleteScript("own"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetActive(""); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"STARTTLS",
		`AUTHENTICATE "PLAIN" <payload>`,
		"LISTSCRIPTS",
		`PUTSCRIPT "mailbaa" <` + strconv.Itoa(len(body)) + ` bytes>`,
		`SETACTIVE "mailbaa"`,
		`GETSCRIPT "mailbaa"`,
		`GETSCRIPT "missing"`,
		`PUTSCRIPT "bad" <13 bytes>`,
		`DELETESCRIPT "own"`,
		`SETACTIVE ""`,
		"LOGOUT",
	}
	if got := srv.recorded(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("protocol lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestManageSieveAuthFailure(t *testing.T) {
	cert, pemBytes := selfSigned(t, "mail.ornek.test")
	srv := newFakeServer(t, cert)
	srv.authOK = "\x00ali@ornek.test*mailbaa-panel\x00right"
	d := &Dialer{Addr: srv.ln.Addr().String(), CertFile: writeCert(t, pemBytes),
		MasterUser: "mailbaa-panel", MasterPassword: "wrong", Timeout: 5 * time.Second}
	if _, err := d.Open(context.Background(), "ali@ornek.test"); err == nil {
		t.Fatal("wrong master password accepted")
	}
}

// The server's certificate must be the panel's own certificate file:
// anything else (another self-signed cert) is refused before AUTHENTICATE.
func TestManageSieveCertificatePinning(t *testing.T) {
	cert, _ := selfSigned(t, "mail.ornek.test")
	_, otherPEM := selfSigned(t, "mail.ornek.test")
	srv := newFakeServer(t, cert)
	srv.authOK = "\x00ali@ornek.test*mailbaa-panel\x00s"
	d := &Dialer{Addr: srv.ln.Addr().String(), CertFile: writeCert(t, otherPEM),
		MasterUser: "mailbaa-panel", MasterPassword: "s", Timeout: 5 * time.Second}
	_, err := d.Open(context.Background(), "ali@ornek.test")
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("pinning: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	for _, l := range srv.recorded() {
		if strings.HasPrefix(l, "AUTHENTICATE") {
			t.Fatal("credentials sent to an unpinned server")
		}
	}
}

func TestManageSieveRejectsBadNames(t *testing.T) {
	for _, u := range []string{"", "a\r\nb@x.test", "a*b@x.test", "a\"b@x.test"} {
		d := &Dialer{Addr: "127.0.0.1:1", MasterUser: "m", MasterPassword: "p"}
		if _, err := d.Open(context.Background(), u); err == nil {
			t.Fatalf("user %q accepted", u)
		}
	}
}
