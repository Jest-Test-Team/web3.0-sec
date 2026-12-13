// Package cli implements the risk-diff command line, shared by the standalone binary and
// `ceg riskdiff`.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
	"github.com/Jest-Test-Team/web3.0-sec/go/risk-diff/riskdiff"
)

// Exit codes: 0 no finding at or above -fail-on, 1 error, 2 usage, 3 findings at or above -fail-on.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitFindings = 3
)

const usageText = `usage: %[1]s run -provider P -provider P … (-addresses FILE | <chain> <address>…) [flags]

On-chain Risk Differential Testing (N10): compare E1 intelligence providers on the same addresses.

providers (repeat -provider, two or more unless -metamorphic):
  mock, ofac, bcs, evm, esplora, trongrid, ceghttp    configured with the usual CEG_INTEL_* / provider env vars
  dataset:FILE[=NAME]                                 a static dataset in the mock provider's JSON format

flags:
  -addresses FILE     lines of "<chain> <address>" ('#' comments allowed)
  -metamorphic        also check case invariance, determinism and order invariance per provider
  -score-delta N      score gap reported as SCORE_DIVERGENCE (default 25)
  -jaccard X          label similarity below X is LABEL_DISAGREEMENT (default 0.5)
  -o FILE             write the JSON report (default stdout)
  -html FILE          write a self-contained HTML report
  -fail-on SEV        exit 3 when a finding is at least SEV: info|low|medium|high|critical|none (default critical)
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
	if args[0] != "run" {
		fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
		return ExitUsage
	}
	fs := flag.NewFlagSet(prog+" run", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var specs []string
	fs.Func("provider", "provider name or dataset:FILE[=NAME] (repeatable)", func(v string) error { specs = append(specs, v); return nil })
	addrFile := fs.String("addresses", "", "address list file")
	meta := fs.Bool("metamorphic", false, "check metamorphic properties per provider")
	delta := fs.Float64("score-delta", 25, "score divergence threshold")
	jac := fs.Float64("jaccard", 0.5, "label Jaccard threshold")
	outFile := fs.String("o", "", "JSON report file")
	htmlFile := fs.String("html", "", "HTML report file")
	failOn := fs.String("fail-on", riskdiff.Critical, "minimum severity for exit 3 (or none)")
	if err := fs.Parse(args[1:]); err != nil {
		return ExitUsage
	}
	if *failOn != "none" && riskdiff.SeverityRank(*failOn) < 0 {
		fmt.Fprintf(errOut, "-fail-on: unknown severity %q\n", *failOn)
		return ExitUsage
	}
	var addrs []t.Address
	if *addrFile != "" {
		a, err := readAddresses(*addrFile)
		if err != nil {
			return fail(errOut, err)
		}
		addrs = a
	}
	rest := fs.Args()
	if len(rest)%2 != 0 {
		fmt.Fprintln(errOut, "positional arguments must be <chain> <address> pairs")
		return ExitUsage
	}
	for i := 0; i < len(rest); i += 2 {
		addrs = append(addrs, t.Address{Chain: t.Chain(rest[i]), Address: rest[i+1]})
	}
	if len(addrs) == 0 || len(specs) == 0 {
		fmt.Fprintf(errOut, usageText, prog)
		return ExitUsage
	}
	providers, err := buildProviders(ctx, specs)
	if err != nil {
		return fail(errOut, err)
	}
	rep, err := riskdiff.Run(ctx, providers, addrs, riskdiff.Options{ScoreDelta: *delta, LabelJaccard: *jac, Metamorphic: *meta, Timeout: 20 * time.Second})
	if err != nil {
		return fail(errOut, err)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	b = append(b, '\n')
	if *outFile != "" {
		if err := os.WriteFile(*outFile, b, 0o644); err != nil {
			return fail(errOut, err)
		}
	} else {
		_, _ = out.Write(b)
	}
	if *htmlFile != "" {
		f, err := os.Create(*htmlFile)
		if err != nil {
			return fail(errOut, err)
		}
		err = riskdiff.WriteHTML(f, rep)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(errOut, err)
		}
	}
	fmt.Fprintf(errOut, "%d addresses, %d providers, %d findings %v, agreement %.1f%%\n",
		rep.Addresses, len(rep.Providers), len(rep.Findings), rep.Summary, rep.Agreement*100)
	if *failOn != "none" && len(rep.Findings) > 0 && riskdiff.SeverityRank(rep.MaxSeverity()) >= riskdiff.SeverityRank(*failOn) {
		return ExitFindings
	}
	return ExitOK
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}

func readAddresses(path string) ([]t.Address, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []t.Address
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%s:%d: want \"<chain> <address>\"", path, n)
		}
		out = append(out, t.Address{Chain: t.Chain(parts[0]), Address: parts[1]})
	}
	return out, sc.Err()
}

// named overrides a provider's name so two instances of one provider type can be compared.
type named struct {
	intel.Provider
	name string
}

func (n named) Name() string { return n.name }

func buildProviders(ctx context.Context, specs []string) ([]intel.Provider, error) {
	var out []intel.Provider
	seen := map[string]bool{}
	for _, s := range specs {
		var p intel.Provider
		if rest, ok := strings.CutPrefix(s, "dataset:"); ok {
			path, name, _ := strings.Cut(rest, "=")
			if name == "" {
				name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			var ds mock.Dataset
			if err := json.Unmarshal(b, &ds); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			p = named{mock.NewWithDataset(&ds), name}
		} else {
			cfg := setup.FromEnv()
			cfg.Providers = []string{s}
			cfg.Fallback = false
			c, err := setup.Build(ctx, cfg)
			if err != nil {
				return nil, fmt.Errorf("provider %s: %w", s, err)
			}
			if len(c.Providers()) != 1 {
				return nil, fmt.Errorf("provider %s: unknown", s)
			}
			p = c.Providers()[0]
		}
		if seen[p.Name()] {
			return nil, fmt.Errorf("provider name %q used twice; use dataset:FILE=NAME", p.Name())
		}
		seen[p.Name()] = true
		out = append(out, p)
	}
	return out, nil
}
