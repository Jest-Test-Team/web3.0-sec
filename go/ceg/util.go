package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// subcommands dispatches `ceg <module> <cmd>`; help lists them.
type sub struct {
	usage string
	run   func(args []string, out, errOut io.Writer) int
}

func dispatch(module string, subs map[string]sub, order []string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		w := out
		if len(args) == 0 {
			w = errOut
		}
		fmt.Fprintf(w, "usage: ceg %s <command> [flags]\n\ncommands:\n", module)
		for _, n := range order {
			fmt.Fprintf(w, "  %-12s %s\n", n, subs[n].usage)
		}
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	s, ok := subs[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "ceg %s: unknown command %q\n", module, args[0])
		return 2
	}
	return s.run(args[1:], out, errOut)
}

func newFlags(name string, errOut io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	return fs
}

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return 1
}

// writeFile writes data with owner-only permissions when it may hold secrets.
func writeFile(path string, data []byte, secret bool) error {
	if secret {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	return os.WriteFile(path, data, 0o644)
}
