// Package cli implements the crosschain-monitor command line, shared by the standalone binary
// and `ceg crosschain`.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/agents/crosschain-monitor/monitor"
)

// Exit codes: check exits 3 when an alert reaches -fail-on.
const (
	ExitOK     = 0
	ExitError  = 1
	ExitUsage  = 2
	ExitAlerts = 3
)

const usageText = `usage: %[1]s <command> [flags]

Cross-chain Risk Monitor (H6): reconcile bridge lock/mint and burn/release legs across chains.

commands:
  check [-config c.json] [-fail-on SEV] [-now T] events.jsonl|-
        reconcile a complete event file; alerts as JSON lines on stdout;
        exit 3 when an alert is at least -fail-on (default high; none disables)
  watch -config c.json [-stdin] [-webhook URL]
        poll eth_getLogs on the configured sources (and/or read events from stdin) and
        stream alerts; stuck and unbacked transfers are swept every poll interval
  sources -config c.json
        print each source's topic0 so you can check the event signatures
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
	case "check":
		return check(prog+" check", args[1:], out, errOut)
	case "watch":
		return watch(ctx, prog+" watch", args[1:], os.Stdin, out, errOut)
	case "sources":
		return sources(prog+" sources", args[1:], out, errOut)
	}
	fmt.Fprintf(errOut, "%s: unknown command %q\n", prog, args[0])
	return ExitUsage
}

func loadConfig(path string) (monitor.Config, error) {
	var c monitor.Config
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func readEvents(r io.Reader, fn func(monitor.Event) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		var e monitor.Event
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if err := fn(e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return sc.Err()
}

func check(prog string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "config file (SLA, fee tolerance, large-transfer limits)")
	failOn := fs.String("fail-on", monitor.SevHigh, "minimum severity for exit 3 (or none)")
	nowFlag := fs.String("now", "", "evaluation time for stuck transfers (RFC 3339; default: last event time)")
	if fs.Parse(args) != nil || fs.NArg() != 1 {
		fmt.Fprintf(errOut, usageText, strings.TrimSuffix(prog, " check"))
		return ExitUsage
	}
	if *failOn != "none" && monitor.SeverityRank(*failOn) < 0 {
		fmt.Fprintf(errOut, "-fail-on: unknown severity %q\n", *failOn)
		return ExitUsage
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(errOut, err)
	}
	m, err := monitor.New(cfg)
	if err != nil {
		return fail(errOut, err)
	}
	var in io.Reader = os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return fail(errOut, err)
		}
		defer f.Close()
		in = f
	}
	var alerts []monitor.Alert
	var events []monitor.Event
	if err := readEvents(in, func(e monitor.Event) error { events = append(events, e); return nil }); err != nil {
		return fail(errOut, err)
	}
	// Feeds from different chains interleave arbitrarily: process in event-time order.
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	var last time.Time
	for _, e := range events {
		a, err := m.Process(e)
		if err != nil {
			return fail(errOut, err)
		}
		alerts = append(alerts, a...)
		if e.Time.After(last) {
			last = e.Time
		}
	}
	now := last
	if *nowFlag != "" {
		if now, err = time.Parse(time.RFC3339, *nowFlag); err != nil {
			return fail(errOut, err)
		}
	}
	alerts = append(alerts, m.Sweep(now, true)...)
	enc := json.NewEncoder(out)
	worst := -1
	counts := map[string]int{}
	for _, a := range alerts {
		_ = enc.Encode(a)
		counts[a.Severity]++
		if r := monitor.SeverityRank(a.Severity); r > worst {
			worst = r
		}
	}
	fmt.Fprintf(errOut, "%d events, %d alerts %v\n", len(events), len(alerts), counts)
	if *failOn != "none" && worst >= monitor.SeverityRank(*failOn) {
		return ExitAlerts
	}
	return ExitOK
}

func watch(ctx context.Context, prog string, args []string, stdin io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "config file with sources")
	useStdin := fs.Bool("stdin", false, "also read bridge events (JSON lines) from stdin")
	webhook := fs.String("webhook", os.Getenv("CEG_CROSSCHAIN_WEBHOOK"), "POST each alert as JSON to this URL (env CEG_CROSSCHAIN_WEBHOOK)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *cfgPath == "" {
		fmt.Fprintf(errOut, usageText, strings.TrimSuffix(prog, " watch"))
		return ExitUsage
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(errOut, err)
	}
	m, err := monitor.New(cfg)
	if err != nil {
		return fail(errOut, err)
	}
	cfg = m.Config()
	var pollers []*monitor.Poller
	for _, s := range cfg.Sources {
		p, err := monitor.NewPoller(s, cfg.Confirmations)
		if err != nil {
			return fail(errOut, err)
		}
		pollers = append(pollers, p)
	}
	if len(pollers) == 0 && !*useStdin {
		return fail(errOut, fmt.Errorf("no sources in %s and -stdin not set", *cfgPath))
	}
	enc := json.NewEncoder(out)
	client := &http.Client{Timeout: 10 * time.Second}
	emit := func(as []monitor.Alert) {
		for _, a := range as {
			_ = enc.Encode(a)
			if *webhook != "" {
				b, _ := json.Marshal(a)
				req, err := http.NewRequestWithContext(ctx, "POST", *webhook, bytes.NewReader(b))
				if err == nil {
					req.Header.Set("Content-Type", "application/json")
					if res, err := client.Do(req); err != nil {
						fmt.Fprintln(errOut, "webhook:", err)
					} else {
						res.Body.Close()
					}
				}
			}
		}
	}
	events := make(chan monitor.Event, 256)
	if *useStdin {
		go func() {
			if err := readEvents(stdin, func(e monitor.Event) error {
				select {
				case events <- e:
				case <-ctx.Done():
					return ctx.Err()
				}
				return nil
			}); err != nil && ctx.Err() == nil {
				fmt.Fprintln(errOut, "stdin:", err)
			}
		}()
	}
	tick := time.NewTicker(cfg.PollInterval.Duration)
	defer tick.Stop()
	fmt.Fprintf(errOut, "watching %d source(s), poll %s, SLA %s\n", len(pollers), cfg.PollInterval.Duration, cfg.SLA.Duration)
	poll := func() {
		for _, p := range pollers {
			evs, err := p.Poll(ctx)
			if err != nil {
				fmt.Fprintf(errOut, "source %s: %v\n", p.Src.Name, err)
				continue
			}
			for _, e := range evs {
				as, err := m.Process(e)
				if err != nil {
					fmt.Fprintf(errOut, "source %s: %v\n", p.Src.Name, err)
					continue
				}
				emit(as)
			}
		}
		emit(m.Sweep(time.Now().UTC(), false))
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			return ExitOK
		case e := <-events:
			as, err := m.Process(e)
			if err != nil {
				fmt.Fprintln(errOut, "event:", err)
				continue
			}
			emit(as)
		case <-tick.C:
			poll()
		}
	}
}

func sources(prog string, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(errOut)
	cfgPath := fs.String("config", "", "config file")
	if fs.Parse(args) != nil || *cfgPath == "" {
		return ExitUsage
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return fail(errOut, err)
	}
	for _, s := range cfg.Sources {
		ev, err := monitor.ParseEvent(s.Event)
		if err != nil {
			return fail(errOut, err)
		}
		fmt.Fprintf(out, "%-16s %-10s %-8s %s %s\n", s.Name, s.Chain, s.Kind, ev.Topic0, s.Event)
	}
	return ExitOK
}

func fail(errOut io.Writer, err error) int {
	fmt.Fprintln(errOut, "error:", err)
	return ExitError
}
