// Package cli is the custody-chaos command line (also `ceg chaos`).
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/scenario"
)

// Version of the tool.
const Version = "0.1.0"

const usage = `%[1]s: custody chaos engineering: fault injection against wallet, custody and payment systems,
checked against financial security invariants

usage:
  %[1]s run [-out DIR] [-only NAME,...] [-json] SCENARIO.yaml|DIR ...   run scenarios, write report.json + REPORT.md
  %[1]s check -observation obs.json                                     check an exported observation
  %[1]s faults                                                         list the fault injectors
  %[1]s invariants                                                     list the invariants
  %[1]s validate SCENARIO.yaml|DIR ...                                  parse scenarios without running them
exit status: 0 all expectations met, 1 error, 2 usage, 3 an expectation failed
`

// Run executes the CLI.
func Run(ctx context.Context, name string, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintf(out, usage, name)
		return 0
	}
	fs := flag.NewFlagSet(name+" "+args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	outDir := fs.String("out", "", "report directory")
	only := fs.String("only", "", "comma-separated scenario names")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	obsPath := fs.String("observation", "", "observation JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch args[0] {
	case "faults":
		for _, i := range faults.Registry {
			modes := "action"
			if !i.Action {
				var m []string
				for _, x := range i.Modes {
					m = append(m, string(x))
				}
				modes = strings.Join(m, "|")
			}
			fmt.Fprintf(out, "%-24s %-12s %-40s %s\n", i.Name, i.Dependency, modes, i.Verifies)
		}
		return 0
	case "invariants":
		for _, d := range invariants.All {
			fmt.Fprintf(out, "%s  %-24s %s\n", d.ID, d.Name, d.Statement)
		}
		return 0
	case "check":
		b, err := os.ReadFile(*obsPath)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		var o invariants.Observation
		if err := json.Unmarshal(b, &o); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		rs := invariants.Check(&o)
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		e.Encode(rs)
		for _, r := range rs {
			if !r.Passed {
				return 3
			}
		}
		return 0
	case "run", "validate":
		ss, err := load(fs.Args())
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		if *only != "" {
			keep := map[string]bool{}
			for _, n := range strings.Split(*only, ",") {
				keep[strings.TrimSpace(n)] = true
			}
			var f []*scenario.Scenario
			for _, s := range ss {
				if keep[s.Name] {
					f = append(f, s)
				}
			}
			ss = f
		}
		if args[0] == "validate" {
			for _, s := range ss {
				fmt.Fprintf(out, "ok  %s (%s, %d faults)\n", s.Name, s.Target, len(s.Faults))
			}
			return 0
		}
		var rs []*scenario.Result
		for _, s := range ss {
			r := scenario.Run(ctx, s)
			status := map[bool]string{true: "PASS", false: "FAIL"}[r.Passed]
			fmt.Fprintf(errOut, "%s  %-36s %6.1fs", status, s.Name, r.Duration.Seconds())
			for _, inv := range r.Invariants {
				fmt.Fprintf(errOut, " %s:%s", inv.ID[4:], map[bool]string{true: "ok", false: "X"}[inv.Passed])
			}
			if r.Error != "" {
				fmt.Fprintf(errOut, " error: %s", r.Error)
			}
			fmt.Fprintln(errOut)
			rs = append(rs, r)
		}
		suite := scenario.Summarize(Version, rs)
		if *outDir != "" {
			if err := suite.WriteFiles(*outDir); err != nil {
				fmt.Fprintln(errOut, err)
				return 1
			}
		}
		if *asJSON {
			e := json.NewEncoder(out)
			e.SetIndent("", "  ")
			e.Encode(suite)
		} else {
			suite.Markdown(out)
		}
		if suite.Failed > 0 {
			return 3
		}
		return 0
	}
	fmt.Fprintf(errOut, "%s: unknown command %q\n", name, args[0])
	return 2
}

func load(paths []string) ([]*scenario.Scenario, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("give scenario files or directories")
	}
	var out []*scenario.Scenario
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			ss, err := scenario.LoadDir(p)
			if err != nil {
				return nil, err
			}
			out = append(out, ss...)
			continue
		}
		s, err := scenario.Load(p)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}
