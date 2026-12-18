package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mailbaa/internal/db"
	"mailbaa/internal/dkim"
	"mailbaa/internal/store"
	"mailbaa/internal/web"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

const usage = "usage: mailbaa <serve|migrate|admin create> [flags]"

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return 2
	}
	switch args[0] {
	case "migrate":
		return runMigrate(args[1:], stdout)
	case "admin":
		if len(args) < 2 || args[1] != "create" {
			fmt.Fprintln(stdout, "usage: mailbaa admin create -db <path> -username <u> -password-stdin -role super|domain [-domains 1,3]")
			return 2
		}
		return runAdminCreate(args[2:], stdin, stdout)
	case "serve":
		return runServe(args[1:], stdout)
	default:
		fmt.Fprintf(stdout, "unknown command %q\n", args[0])
		return 2
	}
}

func runMigrate(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", "/data/db/mailbaa.db", "database path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	d, err := db.Open(*path)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	fmt.Fprintln(stdout, "migrations applied")
	return 0
}

func runAdminCreate(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("admin create", flag.ContinueOnError)
	fs.SetOutput(stdout)
	path := fs.String("db", "/data/db/mailbaa.db", "database path")
	username := fs.String("username", "", "admin username")
	pwStdin := fs.Bool("password-stdin", false, "read the password from the first line of stdin")
	role := fs.String("role", "super", "super or domain")
	domains := fs.String("domains", "", "comma-separated domain ids (role domain)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *username == "" || !*pwStdin {
		fmt.Fprintln(stdout, "error: -username and -password-stdin are required")
		return 2
	}
	var ids []int64
	for _, f := range strings.Split(*domains, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		id, err := strconv.ParseInt(f, 10, 64)
		if err != nil || id <= 0 {
			fmt.Fprintf(stdout, "error: invalid domain id %q\n", f)
			return 2
		}
		ids = append(ids, id)
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stdout, "error: reading password:", err)
		return 1
	}
	password := strings.TrimRight(line, "\r\n")
	d, err := db.Open(*path)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	a, err := store.New(d).CreateAdmin(*username, password, *role, ids)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "admin created: id=%d username=%s role=%s\n", a.ID, a.Username, a.Role)
	return 0
}

type serveConfig struct {
	DBPath, DKIMDir, CertsDir string
	HTTPAddr, HTTPSAddr       string
	Hostname                  string
}

// prepare runs migrations, records the hostname, writes the DKIM files and
// builds the panel handler. The returned func releases the database.
func prepare(cfg serveConfig) (http.Handler, func(), error) {
	if strings.TrimSpace(cfg.Hostname) == "" {
		return nil, nil, errors.New("-hostname is required")
	}
	if err := os.MkdirAll(cfg.DKIMDir, 0o750); err != nil {
		return nil, nil, err
	}
	d, err := db.Open(cfg.DBPath)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (http.Handler, func(), error) {
		d.Close()
		return nil, nil, err
	}
	if err := db.Migrate(d); err != nil {
		return fail(err)
	}
	st := store.New(d)
	if err := st.SetSetting("hostname", strings.TrimSpace(cfg.Hostname)); err != nil {
		return fail(err)
	}
	if err := dkim.WriteFiles(cfg.DKIMDir, st); err != nil {
		return fail(err)
	}
	h := web.New(web.Config{DB: d, DKIMDir: cfg.DKIMDir})
	return h, func() { d.Close() }, nil
}

func runServe(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stdout)
	var cfg serveConfig
	fs.StringVar(&cfg.DBPath, "db", "/data/db/mailbaa.db", "database path")
	fs.StringVar(&cfg.DKIMDir, "dkim-dir", "/data/dkim", "DKIM key directory")
	fs.StringVar(&cfg.CertsDir, "certs-dir", "/data/certs", "certificate directory (TLS wiring comes later)")
	fs.StringVar(&cfg.HTTPAddr, "http", ":80", "HTTP listen address")
	fs.StringVar(&cfg.HTTPSAddr, "https", ":443", "HTTPS listen address (TLS wiring comes later)")
	fs.StringVar(&cfg.Hostname, "hostname", "", "mail server hostname (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	h, closeDB, err := prepare(cfg)
	if err != nil {
		fmt.Fprintln(stdout, "error:", err)
		return 1
	}
	defer closeDB()
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(stdout, "panel listening on %s\n", cfg.HTTPAddr)
	select {
	case err := <-errc:
		fmt.Fprintln(stdout, "error:", err)
		return 1
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		fmt.Fprintln(stdout, "error: shutdown:", err)
		return 1
	}
	return 0
}
