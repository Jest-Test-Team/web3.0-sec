// Package cli implements the timeline command line, shared by the standalone binary and
// `ceg timeline`.
package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
	"github.com/Jest-Test-Team/web3.0-sec/go/timeline/timeline"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

const usageText = `usage: %[1]s build -i INPUT [-i INPUT …] [flags]

Forensic Timeline Correlator (N9): merge sources into one timeline and link related events.

INPUT is [FORMAT:]PATH[@SKEW]
  FORMAT  events (E4 collector JSONL) | alerts (H3 SIEM JSONL) | bundle (N1 evidence) | csv | jsonl
          detected from the content when omitted
  SKEW    duration added to every timestamp of that source to correct its clock, e.g. @-90s, @+2h

flags:
  -window D        max gap between two events linked by a shared entity (default 24h)
  -max-fanout N    entities in more than N events (hot wallets, gateways) do not link (default 200)
  -o FILE          JSON timeline (default stdout)
  -csv FILE        events as CSV
  -html FILE       self-contained HTML report
  -seal FILE       also write an N1 evidence bundle holding the timeline
  -key FILE        sign the evidence bundle with this ceg key file
  -case-id ID      case ID for the evidence bundle (default derived from the timeline digest)
  -examiner NAME   actor recorded in the evidence bundle (default "analyst")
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
	if args[0] != "build" {
		fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
		return ExitUsage
	}
	fs := flag.NewFlagSet(prog+" build", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var specs []string
	fs.Func("i", "input [FORMAT:]PATH[@SKEW] (repeatable)", func(v string) error { specs = append(specs, v); return nil })
	window := fs.Duration("window", 24*time.Hour, "link window")
	fanout := fs.Int("max-fanout", 200, "max events per linking entity")
	outFile := fs.String("o", "", "JSON output")
	csvFile := fs.String("csv", "", "CSV output")
	htmlFile := fs.String("html", "", "HTML output")
	seal := fs.String("seal", "", "N1 evidence bundle output")
	keyPath := fs.String("key", "", "signing key for the bundle")
	caseID := fs.String("case-id", "", "case ID")
	examiner := fs.String("examiner", "analyst", "actor in the bundle")
	if err := fs.Parse(args[1:]); err != nil {
		return ExitUsage
	}
	for _, a := range fs.Args() { // allow bare paths after the flags
		specs = append(specs, a)
	}
	if len(specs) == 0 {
		fmt.Fprintf(errOut, usageText, prog)
		return ExitUsage
	}
	var inputs []timeline.Input
	for _, s := range specs {
		in, err := parseSpec(s)
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return ExitUsage
		}
		inputs = append(inputs, in)
	}
	tl, err := timeline.Build(inputs, timeline.Options{Window: *window, MaxFanout: *fanout})
	if err != nil {
		return fail(errOut, err)
	}
	b, _ := json.MarshalIndent(tl, "", "  ")
	b = append(b, '\n')
	if *outFile != "" {
		if err := os.WriteFile(*outFile, b, 0o644); err != nil {
			return fail(errOut, err)
		}
	} else {
		_, _ = out.Write(b)
	}
	for path, write := range map[string]func(io.Writer, *timeline.Timeline) error{*csvFile: timeline.WriteCSV, *htmlFile: timeline.WriteHTML} {
		if path == "" {
			continue
		}
		f, err := os.Create(path)
		if err != nil {
			return fail(errOut, err)
		}
		err = write(f, tl)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(errOut, err)
		}
	}
	if *seal != "" {
		if err := sealBundle(ctx, tl, b, *seal, *keyPath, *caseID, *examiner); err != nil {
			return fail(errOut, err)
		}
		fmt.Fprintf(errOut, "evidence bundle -> %s\n", *seal)
	}
	fmt.Fprintf(errOut, "%d events from %d sources, %d incidents\n", len(tl.Events), len(tl.Sources), len(tl.Incidents))
	return ExitOK
}

var formats = map[string]bool{"events": true, "alerts": true, "bundle": true, "csv": true, "jsonl": true}

func parseSpec(s string) (timeline.Input, error) {
	var in timeline.Input
	if f, rest, ok := strings.Cut(s, ":"); ok && formats[f] {
		in.Format, s = f, rest
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		d, err := time.ParseDuration(strings.TrimPrefix(s[i+1:], "+"))
		if err != nil {
			return in, fmt.Errorf("input %q: bad skew: %w", s, err)
		}
		in.Skew, s = d, s[:i]
	}
	data, err := os.ReadFile(s)
	if err != nil {
		return in, err
	}
	in.Name, in.Data = filepath.Base(s), data
	return in, nil
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}

// sealBundle stores the timeline in an N1 evidence bundle. Each incident becomes an inference
// (correlation is analysis, not proof), so verifiers see it as such.
func sealBundle(ctx context.Context, tl *timeline.Timeline, doc []byte, path, keyPath, caseID, actor string) error {
	ev, err := evidence.New(ctx)
	if err != nil {
		return err
	}
	defer ev.Close(ctx)
	sum := sha256.Sum256(doc)
	digest := hex.EncodeToString(sum[:])
	fileID := "file:" + digest[:16]
	if caseID == "" {
		caseID = "timeline-" + digest[:12]
	}
	asserts := []evidence.AssertionInput{{
		Statement: fmt.Sprintf("Timeline of %d events from %d sources; document sha256 %s", len(tl.Events), len(tl.Sources), digest),
		Basis:     evidence.Fact, Confidence: 1, Supports: []string{fileID}, Method: "ceg-timeline/1",
	}}
	for _, inc := range tl.Incidents {
		conf := 0.5 + 0.1*float64(len(inc.Sources))
		if conf > 0.9 {
			conf = 0.9
		}
		asserts = append(asserts, evidence.AssertionInput{
			Statement: fmt.Sprintf("%s: %s between %s and %s; linked by %s", inc.ID, inc.Summary,
				inc.Start.Format(time.RFC3339), inc.End.Format(time.RFC3339), strings.Join(inc.Entities, ", ")),
			Basis: evidence.Inference, Confidence: conf, Supports: []string{fileID}, Method: "entity co-occurrence within " + tl.Window,
		})
	}
	b, err := ev.Build(ctx, evidence.BuildInput{
		ID: caseID, Case: evidence.Case{CaseID: caseID, Title: "Forensic timeline"}, At: time.Now().UTC().Format(time.RFC3339), Actor: actor,
		Files:      []evidence.FileInput{{Name: "timeline.json", MediaType: "application/json", Content: doc}},
		Assertions: asserts,
	})
	if err != nil {
		return err
	}
	if keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		var k evidence.KeyFile
		if err := json.Unmarshal(raw, &k); err != nil {
			return fmt.Errorf("%s: %w", keyPath, err)
		}
		if b, err = ev.Sign(ctx, b, k, actor); err != nil {
			return err
		}
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, b, "", "  ") == nil {
		b = pretty.Bytes()
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
