// Package cli implements the stablecoin-risk command line, shared by the standalone binary and
// `ceg stablecoin`.
package cli

import (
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

	"github.com/Jest-Test-Team/web3.0-sec/services/stablecoin-risk/risk"
)

// Exit codes: assess exits 3 when the level reaches -fail-on.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
	ExitRisk  = 3
)

const usageText = `usage: %[1]s <command> [flags]

Stablecoin Risk Engine (H4): depeg, oracle, reserve, attestation, supply and issuer-control risk.

commands:
  assess [-events E4.jsonl [-token T]] [-format json|text] [-fail-on LEVEL] snapshot.json|-
         score a snapshot; exit 3 when the level is at least -fail-on (default high; none disables)
  serve  [-addr 127.0.0.1:8096] [-api-key K]
         HTTP API: POST /v1/assess, GET /healthz (env CEG_STABLECOIN_ADDR, CEG_STABLECOIN_API_KEYS)
`

// Run executes the CLI.
func Run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		w := out
		if len(args) == 0 {
			w = errOut
		}
		fmt.Fprintf(w, usageText, prog)
		if len(args) == 0 {
			return ExitUsage
		}
		return ExitOK
	}
	switch args[0] {
	case "assess":
		return assess(prog+" assess", args[1:], out, errOut)
	case "serve":
		return serve(ctx, prog+" serve", args[1:], errOut)
	}
	fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
	return ExitUsage
}

func assess(prog string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	events := fs.String("events", "", "merge crypto-intel-collector stablecoin.* events (JSONL)")
	token := fs.String("token", "", "token address or symbol to take from -events (default: the snapshot asset)")
	format := fs.String("format", "json", "json or text")
	failOn := fs.String("fail-on", risk.High, "exit 3 at or above this level (none disables)")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, usageText, strings.TrimSuffix(prog, " assess"))
		return ExitUsage
	}
	if *failOn != "none" && risk.LevelRank(*failOn) < 0 {
		fmt.Fprintf(errOut, "-fail-on: unknown level %q\n", *failOn)
		return ExitUsage
	}
	var data []byte
	var err error
	if fs.Arg(0) == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
	} else {
		data, err = os.ReadFile(fs.Arg(0))
	}
	if err != nil {
		return fail(errOut, err)
	}
	var s risk.Snapshot
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return fail(errOut, fmt.Errorf("%s: %w", fs.Arg(0), err))
	}
	if *events != "" {
		b, err := os.ReadFile(*events)
		if err != nil {
			return fail(errOut, err)
		}
		tok := *token
		if tok == "" {
			tok = s.Asset
		}
		if _, err := risk.MergeEvents(&s, b, tok); err != nil {
			return fail(errOut, err)
		}
	}
	a, err := risk.Assess(s, risk.Thresholds{})
	if err != nil {
		return fail(errOut, err)
	}
	if *format == "text" {
		fmt.Fprintf(out, "%s  score %d/100  level %s\n", a.Asset, a.Score, a.Level)
		for _, f := range a.Findings {
			fmt.Fprintf(out, "  %-8s +%-3d %-26s %s\n", f.Severity, f.Points, f.Code, f.Detail)
		}
	} else {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(a)
	}
	if *failOn != "none" && risk.LevelRank(a.Level) >= risk.LevelRank(*failOn) {
		return ExitRisk
	}
	return ExitOK
}

func serve(ctx context.Context, prog string, args []string, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	addr := fs.String("addr", envOr("CEG_STABLECOIN_ADDR", "127.0.0.1:8096"), "listen address")
	var keys []string
	fs.Func("api-key", "required API key (repeatable)", func(v string) error { keys = append(keys, v); return nil })
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return ExitUsage
	}
	for _, k := range strings.Split(os.Getenv("CEG_STABLECOIN_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 && !loopback(*addr) {
		return fail(errOut, errors.New("refusing to listen on a non-loopback address without -api-key or CEG_STABLECOIN_API_KEYS"))
	}
	srv := &http.Server{Addr: *addr, Handler: risk.Handler(risk.Thresholds{}, keys), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintf(errOut, "stablecoin-risk listening on %s\n", *addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(errOut, err)
	}
	return ExitOK
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}
