// Package cli implements the temporal-intel command line, shared by the standalone binary and
// `ceg temporal`.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	ct "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
	"github.com/Jest-Test-Team/web3.0-sec/services/temporal-intel/temporal"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

type runFn func(ctx context.Context, prog string, args []string, out, errOut io.Writer) int

var order = []string{"ingest", "query", "history", "snapshot", "serve"}

var usages = map[string]string{
	"ingest":   "[-store F | -postgres DSN] [-backfill] records.jsonl|-   append label records",
	"query":    "[-store F | -postgres DSN] -as-of T [-known-at T] <chain> <address>   labels known as of T",
	"history":  "[-store F | -postgres DSN] <chain> <address>   every record, in recorded order",
	"snapshot": "[-store F | -postgres DSN] -chain C addresses.txt   record current E1 labels (CEG_INTEL_* providers)",
	"serve":    "[-addr 127.0.0.1:8095] [-store F | -postgres DSN] [-read-key K] [-write-key K]   HTTP API",
}

// Run executes the CLI.
func Run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		w := out
		if len(args) == 0 {
			w = errOut
		}
		fmt.Fprintf(w, "usage: %s <command> [flags]\n\nTemporal Intelligence Engine (N4): bitemporal address labels without look-ahead bias.\n\ncommands:\n", prog)
		for _, n := range order {
			fmt.Fprintf(w, "  %-9s %s\n", n, usages[n])
		}
		if len(args) == 0 {
			return ExitUsage
		}
		return ExitOK
	}
	s, ok := map[string]runFn{
		"ingest":   ingest,
		"query":    query,
		"history":  history,
		"snapshot": snapshot,
		"serve":    serve,
	}[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
		return ExitUsage
	}
	return s(ctx, prog+" "+args[0], args[1:], out, errOut)
}

type storeFlags struct{ file, dsn *string }

func addStore(fs *flag.FlagSet) storeFlags {
	return storeFlags{
		file: fs.String("store", env("CEG_TEMPORAL_STORE", "temporal-labels.jsonl"), "JSONL store file (env CEG_TEMPORAL_STORE)"),
		dsn:  fs.String("postgres", os.Getenv("CEG_TEMPORAL_DATABASE_URL"), "Postgres DSN instead of a file (env CEG_TEMPORAL_DATABASE_URL)"),
	}
}

func (s storeFlags) open(ctx context.Context) (temporal.Store, error) {
	if *s.dsn != "" {
		return temporal.OpenPostgres(ctx, *s.dsn)
	}
	return temporal.OpenFile(*s.file)
}

func flags(prog string, errOut io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	return fs
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}

func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func openInput(path string) (io.ReadCloser, error) {
	if path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(path)
}

func ingest(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flags(prog, errOut)
	sf := addStore(fs)
	backfill := fs.Bool("backfill", false, "keep each record's recorded_at (historical import; marked backfilled)")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, "usage: %s %s\n", prog, usages["ingest"])
		return ExitUsage
	}
	in, err := openInput(fs.Arg(0))
	if err != nil {
		return fail(errOut, err)
	}
	defer in.Close()
	var rs []temporal.Record
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for line := 1; sc.Scan(); line++ {
		b := strings.TrimSpace(sc.Text())
		if b == "" || strings.HasPrefix(b, "#") {
			continue
		}
		var r temporal.Record
		if err := json.Unmarshal([]byte(b), &r); err != nil {
			return fail(errOut, fmt.Errorf("line %d: %w", line, err))
		}
		rs = append(rs, r)
	}
	if err := sc.Err(); err != nil {
		return fail(errOut, err)
	}
	rs, err = temporal.Prepare(rs, temporal.IngestOptions{AllowBackfill: *backfill})
	if err != nil {
		return fail(errOut, err)
	}
	st, err := sf.open(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer st.Close()
	if err := st.Append(ctx, rs); err != nil {
		return fail(errOut, err)
	}
	printJSON(out, map[string]any{"ingested": len(rs)})
	return ExitOK
}

func query(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flags(prog, errOut)
	sf := addStore(fs)
	asOf := fs.String("as-of", "", "valid time (RFC 3339 or unix seconds); default now")
	knownAt := fs.String("known-at", "", "knowledge cut-off; default = as-of (no look-ahead)")
	if fs.Parse(args) != nil || fs.NArg() != 2 {
		fmt.Fprintf(errOut, "usage: %s %s\n", prog, usages["query"])
		return ExitUsage
	}
	at := time.Now().UTC()
	var err error
	if *asOf != "" {
		if at, err = temporal.ParseTime(*asOf); err != nil {
			return fail(errOut, err)
		}
	}
	var ka time.Time
	if *knownAt != "" {
		if ka, err = temporal.ParseTime(*knownAt); err != nil {
			return fail(errOut, err)
		}
	}
	st, err := sf.open(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer st.Close()
	res, err := (&temporal.Engine{Store: st}).LabelsAsOf(ctx, fs.Arg(0), fs.Arg(1), at, ka)
	if err != nil {
		return fail(errOut, err)
	}
	printJSON(out, res)
	return ExitOK
}

func history(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flags(prog, errOut)
	sf := addStore(fs)
	if fs.Parse(args) != nil || fs.NArg() != 2 {
		fmt.Fprintf(errOut, "usage: %s %s\n", prog, usages["history"])
		return ExitUsage
	}
	st, err := sf.open(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer st.Close()
	c, a := temporal.Normalize(fs.Arg(0), fs.Arg(1))
	h, err := st.History(ctx, c, a)
	if err != nil {
		return fail(errOut, err)
	}
	if h == nil {
		h = []temporal.Record{}
	}
	printJSON(out, h)
	return ExitOK
}

// snapshot records the labels the configured E1 providers report right now. Labels seen for the
// first time become valid now; this is how a deployment builds history going forward.
func snapshot(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flags(prog, errOut)
	sf := addStore(fs)
	chain := fs.String("chain", "ethereum", "chain of the listed addresses")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, "usage: %s %s\n", prog, usages["snapshot"])
		return ExitUsage
	}
	in, err := openInput(fs.Arg(0))
	if err != nil {
		return fail(errOut, err)
	}
	defer in.Close()
	client, err := setup.Build(ctx, setup.FromEnv())
	if err != nil {
		return fail(errOut, err)
	}
	st, err := sf.open(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer st.Close()
	now := time.Now().UTC()
	var rs []temporal.Record
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		addr := strings.TrimSpace(sc.Text())
		if addr == "" || strings.HasPrefix(addr, "#") {
			continue
		}
		l, err := client.Labels(ctx, ct.Address{Chain: ct.Chain(*chain), Address: addr})
		if err != nil {
			fmt.Fprintf(errOut, "skip %s: %v\n", addr, err)
			continue
		}
		c, a := temporal.Normalize(*chain, addr)
		h, err := st.History(ctx, c, a)
		if err != nil {
			return fail(errOut, err)
		}
		current := map[string]bool{}
		for _, x := range temporal.Resolve(h, now, now) {
			current[x.Source+"\x00"+x.Name] = true
		}
		src := l.Provenance.Provider
		for _, lb := range l.Labels {
			if current[src+"\x00"+lb.Name] {
				continue
			}
			rs = append(rs, temporal.Record{Chain: c, Address: a, Name: lb.Name, Category: lb.Category,
				Entity: lb.Entity, Version: lb.Version, Source: src, ValidFrom: now})
		}
	}
	if err := sc.Err(); err != nil {
		return fail(errOut, err)
	}
	rs, err = temporal.Prepare(rs, temporal.IngestOptions{})
	if err != nil {
		return fail(errOut, err)
	}
	if err := st.Append(ctx, rs); err != nil {
		return fail(errOut, err)
	}
	printJSON(out, map[string]any{"new_labels": len(rs)})
	return ExitOK
}

func serve(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flags(prog, errOut)
	sf := addStore(fs)
	addr := fs.String("addr", env("CEG_TEMPORAL_ADDR", "127.0.0.1:8095"), "listen address (env CEG_TEMPORAL_ADDR)")
	var readKeys, writeKeys []string
	fs.Func("read-key", "API key allowed to query (repeatable; env CEG_TEMPORAL_READ_KEYS, comma-separated)", func(v string) error { readKeys = append(readKeys, v); return nil })
	fs.Func("write-key", "API key allowed to ingest (repeatable; env CEG_TEMPORAL_WRITE_KEYS)", func(v string) error { writeKeys = append(writeKeys, v); return nil })
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintf(errOut, "usage: %s %s\n", prog, usages["serve"])
		return ExitUsage
	}
	readKeys = append(readKeys, splitEnv("CEG_TEMPORAL_READ_KEYS")...)
	writeKeys = append(writeKeys, splitEnv("CEG_TEMPORAL_WRITE_KEYS")...)
	if len(readKeys)+len(writeKeys) == 0 && !loopback(*addr) {
		return fail(errOut, temporal.ErrNoKeys)
	}
	st, err := sf.open(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer st.Close()
	srv := &http.Server{Addr: *addr, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		Handler: temporal.Handler(temporal.ServerConfig{Engine: &temporal.Engine{Store: st}, ReadKeys: readKeys, WriteKeys: writeKeys})}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintf(errOut, "temporal-intel listening on %s\n", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(errOut, err)
	}
	return ExitOK
}

func splitEnv(k string) []string {
	var out []string
	for _, v := range strings.Split(os.Getenv(k), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
