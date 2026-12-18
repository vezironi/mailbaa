package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"mailbaa/internal/db"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, "usage: mailbaa <migrate> [flags]")
		return 2
	}
	switch args[0] {
	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
		fs.SetOutput(stdout)
		path := fs.String("db", "/data/db/mailbaa.db", "database path")
		if err := fs.Parse(args[1:]); err != nil {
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
	default:
		fmt.Fprintf(stdout, "unknown command %q\n", args[0])
		return 2
	}
}
