// Command mailbaa-agent runs inside the Postfix or Dovecot container and
// serves the agent API (internal/agent) to the panel on the compose network.
//
//	mailbaa-agent -role postfix|dovecot -listen :8700 -token-file /data/agent/token
//	mailbaa-agent -role postfix -apply-relay   (apply relay.json once, no reload; entrypoint)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mailbaa/internal/agent"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("mailbaa-agent", flag.ContinueOnError)
	role := fs.String("role", "", "postfix or dovecot")
	listen := fs.String("listen", ":8700", "listen address (compose network only; never publish it)")
	tokenFile := fs.String("token-file", "/data/agent/token", "shared bearer token written by the panel")
	logFile := fs.String("log-file", "", "daemon log file (default per role)")
	vmail := fs.String("vmail", "/var/vmail", "mail root (dovecot role)")
	applyRelay := fs.Bool("apply-relay", false, "postfix role: apply the panel's relay.json to the Postfix config (no reload) and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	logger := log.New(os.Stdout, "", 0)
	logf := func(format string, a ...any) { logger.Printf(format, a...) }
	srv, err := agent.New(agent.Config{Role: *role, TokenFile: *tokenFile, LogPath: *logFile, VmailRoot: *vmail, Logf: logf})
	if err != nil {
		fmt.Fprintln(os.Stderr, "mailbaa-agent:", err)
		return 2
	}
	if *applyRelay {
		if *role != "postfix" {
			fmt.Fprintln(os.Stderr, "mailbaa-agent: -apply-relay needs -role postfix")
			return 2
		}
		if err := srv.ApplyRelay(context.Background(), false); err != nil {
			fmt.Fprintln(os.Stderr, "mailbaa-agent: relay:", err)
			return 1
		}
		return 0
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mailbaa-agent:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go every(ctx, time.Minute, func() {
		if rotated, err := srv.RotateLogs(ctx); err != nil {
			logf("agent: log rotation: %v", err)
		} else if rotated {
			logf("agent: log rotated")
		}
	})
	if *role == "dovecot" {
		go every(ctx, time.Hour, func() {
			if _, err := srv.PurgeTrash(); err != nil {
				logf("agent: trash purge: %v", err)
			}
		})
	}

	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	logf("mailbaa-agent (%s) listening on %s", *role, ln.Addr())
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "mailbaa-agent:", err)
			return 1
		}
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(shutCtx)
	return 0
}

// every runs f now and then every d until ctx ends.
func every(ctx context.Context, d time.Duration, f func()) {
	f()
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}
