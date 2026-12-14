// Package cli implements `ceg supplychain` (H7).
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Jest-Test-Team/web3.0-sec/go/supplychain"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitFindings = 3
)

const usageText = `usage: %[1]s scan [flags] [DIR]

Smart Contract Supply Chain Scanner (H7). Checks .gitmodules, foundry.toml, remappings.txt,
soldeer.lock, package.json and package-lock.json, plus Solidity pragmas, for insecure transport,
floating refs and versions, typosquats, remapping conflicts, install scripts, missing integrity
hashes and (with -advisories) known vulnerabilities from OSV records.

flags:
  -advisories FILE   OSV JSON (a record, an array, or an osv.dev querybatch response)
  -format F          json (default), sarif or text
  -o FILE            write the report to FILE
  -fail-on SEV       exit 3 at or above: info, low, medium, high (default), critical, none
`

// Run executes the CLI.
func Run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] != "scan" {
		if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
			fmt.Fprintf(out, usageText, prog)
			return ExitOK
		}
		fmt.Fprintf(errOut, usageText, prog)
		return ExitUsage
	}
	fs := flag.NewFlagSet(prog+" scan", flag.ContinueOnError)
	fs.SetOutput(errOut)
	adv := fs.String("advisories", "", "OSV JSON file")
	format := fs.String("format", "json", "json, sarif or text")
	outFile := fs.String("o", "", "output file")
	failOn := fs.String("fail-on", "high", "severity threshold")
	if fs.Parse(args[1:]) != nil || fs.NArg() > 1 {
		return ExitUsage
	}
	if *failOn != "none" && supplychain.Rank(*failOn) == 0 {
		fmt.Fprintf(errOut, "bad -fail-on %q\n", *failOn)
		return ExitUsage
	}
	if *format != "json" && *format != "sarif" && *format != "text" {
		fmt.Fprintf(errOut, "bad -format %q\n", *format)
		return ExitUsage
	}
	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	files, err := supplychain.ReadProject(dir)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	var advisories json.RawMessage
	if *adv != "" {
		b, err := os.ReadFile(*adv)
		if err != nil || !json.Valid(b) {
			fmt.Fprintf(errOut, "error: %s: not readable JSON (%v)\n", *adv, err)
			return ExitError
		}
		advisories = b
	}
	s, err := supplychain.New(ctx)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	defer s.Close(ctx)
	rep, err := s.ScanFiles(ctx, files, advisories)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return ExitError
	}
	w := out
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return ExitError
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	case "sarif":
		sarif, err := s.SARIF(ctx, files, advisories)
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return ExitError
		}
		var v any
		_ = json.Unmarshal(sarif, &v)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	case "text":
		fmt.Fprintf(w, "%d files, %d dependencies, %d findings %v\n", rep.FilesScanned, len(rep.Dependencies), len(rep.Findings), rep.Summary)
		for _, f := range rep.Findings {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Fprintf(w, "%-8s %-26s %s  %s\n", f.Severity, f.Rule, loc, f.Message)
		}
	}
	if *failOn != "none" && supplychain.Rank(rep.MaxSeverity()) >= supplychain.Rank(*failOn) {
		return ExitFindings
	}
	return ExitOK
}
