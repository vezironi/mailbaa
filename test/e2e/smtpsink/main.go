// Command smtpsink is a tiny SMTP server that stands in for a smarthost
// relay in the e2e test. It listens on :587, offers STARTTLS (self-signed
// certificate made at start) and, after TLS, AUTH PLAIN for one user
// (SINK_USER / SINK_PASS). Messages are kept in memory; GET /messages on
// :8025 returns them as JSON for assertions:
//
//	[{"auth_user":"...","tls":true,"from":"...","rcpt":["..."],"data":"..."}]
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type message struct {
	AuthUser string   `json:"auth_user"`
	TLS      bool     `json:"tls"`
	From     string   `json:"from"`
	Rcpt     []string `json:"rcpt"`
	Data     string   `json:"data"`
}

var (
	mu       sync.Mutex
	messages = []message{}
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtpsink"},
		DNSNames: []string{"smtpsink"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	user, pass := os.Getenv("SINK_USER"), os.Getenv("SINK_PASS")
	tcfg := &tls.Config{Certificates: []tls.Certificate{selfSigned()}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", ":587")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("GET /messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(messages)
	})
	go func() { log.Fatal(http.ListenAndServe(":8025", nil)) }()
	log.Printf("smtpsink on :587 (STARTTLS, AUTH PLAIN), messages on :8025")
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go session(c, tcfg, user, pass)
	}
}

func session(c net.Conn, tcfg *tls.Config, user, pass string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	var conn net.Conn = c
	rd := bufio.NewReader(conn)
	say := func(s string) { conn.Write([]byte(s + "\r\n")) }
	var m message
	isTLS, authed := false, ""
	say("220 smtpsink ESMTP")
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		arg := strings.TrimSpace(strings.TrimPrefix(line, strings.SplitN(line, " ", 2)[0]))
		switch verb {
		case "EHLO", "HELO":
			if isTLS {
				say("250-smtpsink")
				say("250 AUTH PLAIN")
			} else {
				say("250-smtpsink")
				say("250 STARTTLS")
			}
		case "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, tcfg)
			if err := tc.Handshake(); err != nil {
				log.Printf("tls: %v", err)
				return
			}
			conn, rd, isTLS = tc, bufio.NewReader(tc), true
			say = func(s string) { conn.Write([]byte(s + "\r\n")) }
		case "AUTH":
			f := strings.Fields(arg)
			if !isTLS || len(f) == 0 || !strings.EqualFold(f[0], "PLAIN") {
				say("504 PLAIN over TLS only")
				continue
			}
			resp := ""
			if len(f) > 1 {
				resp = f[1]
			} else {
				say("334 ")
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				resp = strings.TrimSpace(l)
			}
			raw, _ := base64.StdEncoding.DecodeString(resp)
			parts := strings.Split(string(raw), "\x00")
			if len(parts) == 3 && parts[1] == user && parts[2] == pass {
				authed = user
				say("235 ok")
			} else {
				log.Printf("auth failed for %q", parts)
				say("535 bad credentials")
			}
		case "MAIL":
			if authed == "" {
				say("530 authentication required")
				continue
			}
			m = message{AuthUser: authed, TLS: isTLS, From: addrOf(arg)}
			say("250 ok")
		case "RCPT":
			m.Rcpt = append(m.Rcpt, addrOf(arg))
			say("250 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" || l == ".\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			m.Data = b.String()
			mu.Lock()
			messages = append(messages, m)
			mu.Unlock()
			log.Printf("message from %s to %v (auth %s, tls %v)", m.From, m.Rcpt, m.AuthUser, m.TLS)
			say("250 queued")
		case "RSET":
			m = message{}
			say("250 ok")
		case "NOOP":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

// addrOf returns the address between "<" and ">" of a MAIL/RCPT argument.
func addrOf(arg string) string {
	i, j := strings.IndexByte(arg, '<'), strings.IndexByte(arg, '>')
	if i < 0 || j < i {
		return ""
	}
	return arg[i+1 : j]
}
