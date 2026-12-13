// Package cli implements the travelrule-fuzzer command line, shared by the standalone binary and
// `ceg trfuzz`.
package cli

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule-fuzzer/fuzz"
)

//go:embed seeds/*.json
var seedFS embed.FS

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitFindings = 3
)

const usageText = `usage: %[1]s <command> [flags]

Travel Rule Conformance Fuzzer (N5): mutate IVMS101 payloads and transfers, check conformance oracles.

commands:
  run      -mode validate|decide [-target embedded|URL] [-diff embedded|URL] [-token T]
           [-cases 500] [-seed 1] [-seeds FILE…] [-mutators a,b] [-complete] [-today YYYY-MM-DD]
           [-out DIR] [-o report.json] [-fail-on high|medium|low|none]
           exit 3 when a finding is at least -fail-on (default high)
  mutators list the mutation catalogue
  replay   -mode validate|decide [-target …] input.json   run one saved input and print the verdict

targets: "embedded" runs the H8 engine in-process; a URL targets any service with the H8 HTTP API
(POST /v1/ivms101/validate, POST /v1/decide), e.g. ` + "`travelrule serve`" + `.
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
	case "run":
		return run(ctx, prog+" run", args[1:], out, errOut)
	case "replay":
		return replay(ctx, prog+" replay", args[1:], out, errOut)
	case "mutators":
		for _, m := range fuzz.Mutators {
			fmt.Fprintf(out, "%-24s %s\n", m.Name, m.Class)
		}
		return ExitOK
	}
	fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
	return ExitUsage
}

type common struct {
	mode, target, token, today *string
	complete                   *bool
}

func addCommon(fs *flag.FlagSet) common {
	return common{
		mode:     fs.String("mode", "validate", "validate (IVMS101 payloads) or decide (transfers)"),
		target:   fs.String("target", "embedded", "embedded or a base URL"),
		token:    fs.String("token", os.Getenv("CEG_TRFUZZ_TOKEN"), "bearer token for HTTP targets (env CEG_TRFUZZ_TOKEN)"),
		complete: fs.Bool("complete", true, "require originator, beneficiary and VASPs when validating"),
		today:    fs.String("today", time.Now().UTC().Format("2006-01-02"), "date for the date-of-birth-in-the-past check"),
	}
}

func (c common) opts() travelrule.ValidateOptions {
	return travelrule.ValidateOptions{RequireOriginator: *c.complete, RequireBeneficiary: *c.complete, RequireVASPs: *c.complete, Today: *c.today}
}

func (c common) open(ctx context.Context, spec string) (fuzz.Target, error) {
	if spec == "embedded" {
		return fuzz.NewEmbedded(ctx, nil, c.opts())
	}
	if !strings.HasPrefix(spec, "http://") && !strings.HasPrefix(spec, "https://") {
		return nil, fmt.Errorf("target %q: want embedded or an http(s) URL", spec)
	}
	return &fuzz.HTTP{Base: spec, Token: *c.token, Opts: c.opts()}, nil
}

func loadSeeds(mode string, files []string) ([]fuzz.Seed, error) {
	var seeds []fuzz.Seed
	addDoc := func(name string, b []byte) error {
		d, err := fuzz.Parse(b)
		if err != nil {
			return fmt.Errorf("seed %s: %w", name, err)
		}
		seeds = append(seeds, fuzz.Seed{Name: name, Doc: d})
		return nil
	}
	if len(files) > 0 {
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := addDoc(filepath.Base(f), b); err != nil {
				return nil, err
			}
		}
		return seeds, nil
	}
	prefix := map[string]string{"validate": "ivms101-", "decide": "transfer-"}[mode]
	entries, _ := seedFS.ReadDir("seeds")
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			b, _ := seedFS.ReadFile("seeds/" + e.Name())
			if err := addDoc(e.Name(), b); err != nil {
				return nil, err
			}
		}
	}
	return seeds, nil
}

func run(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	c := addCommon(fs)
	diff := fs.String("diff", "", "second target for differential testing")
	cases := fs.Int("cases", 500, "number of cases")
	seed := fs.Uint64("seed", 1, "campaign seed (same seed = same cases)")
	var seedFiles []string
	fs.Func("seeds", "seed document (repeatable; default: built-in seeds for the mode)", func(v string) error { seedFiles = append(seedFiles, v); return nil })
	mutList := fs.String("mutators", "", "comma-separated mutator names (default all)")
	outDir := fs.String("out", "", "write each finding's input to this directory")
	report := fs.String("o", "", "JSON report file (default stdout)")
	failOn := fs.String("fail-on", fuzz.SevHigh, "minimum severity for exit 3 (or none)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprintf(errOut, usageText, strings.TrimSuffix(prog, " run"))
		return ExitUsage
	}
	if *failOn != "none" && fuzz.SeverityRank(*failOn) == 0 {
		fmt.Fprintf(errOut, "-fail-on: unknown severity %q\n", *failOn)
		return ExitUsage
	}
	seeds, err := loadSeeds(*c.mode, seedFiles)
	if err != nil {
		return fail(errOut, err)
	}
	t, err := c.open(ctx, *c.target)
	if err != nil {
		return fail(errOut, err)
	}
	defer t.Close(ctx)
	o := fuzz.Options{Mode: *c.mode, Cases: *cases, Seed: *seed}
	if *mutList != "" {
		o.Mutators = strings.Split(*mutList, ",")
	}
	if *diff != "" {
		if o.Other, err = c.open(ctx, *diff); err != nil {
			return fail(errOut, err)
		}
		defer o.Other.Close(ctx)
	}
	rep, err := fuzz.Run(ctx, t, seeds, o)
	if err != nil {
		return fail(errOut, err)
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return fail(errOut, err)
		}
		for i, f := range rep.Findings {
			p := filepath.Join(*outDir, fmt.Sprintf("%03d-%s.json", i+1, strings.ToLower(f.Code)))
			if err := os.WriteFile(p, []byte(f.Input), 0o644); err != nil {
				return fail(errOut, err)
			}
		}
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	b = append(b, '\n')
	if *report != "" {
		if err := os.WriteFile(*report, b, 0o644); err != nil {
			return fail(errOut, err)
		}
	} else {
		_, _ = out.Write(b)
	}
	fmt.Fprintf(errOut, "%s: %d cases, %d executions in %s, %d findings %v\n", rep.Target, rep.Cases, rep.Executions, rep.Elapsed, len(rep.Findings), rep.Summary)
	if *failOn != "none" {
		for _, f := range rep.Findings {
			if fuzz.SeverityRank(f.Severity) >= fuzz.SeverityRank(*failOn) {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

func replay(ctx context.Context, prog string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	c := addCommon(fs)
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, usageText, strings.TrimSuffix(prog, " replay"))
		return ExitUsage
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return fail(errOut, err)
	}
	t, err := c.open(ctx, *c.target)
	if err != nil {
		return fail(errOut, err)
	}
	defer t.Close(ctx)
	var v fuzz.Verdict
	if *c.mode == "decide" {
		v = t.Decide(ctx, b)
	} else {
		v = t.Validate(ctx, b)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	if v.Crashed {
		return ExitFindings
	}
	return ExitOK
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}
