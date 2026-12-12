// Package cli is the intel-collector command line, shared by the standalone binary and
// `ceg collect`. The collector polls crypto intelligence providers and EVM chains and writes a
// normalized event stream (JSON Lines) for SIEM, SOAR and SOC pipelines.
//
//	intel-collector -config collector.json            # run until interrupted
//	intel-collector -config collector.json -once      # one cycle, then exit
//	intel-collector -validate events.jsonl            # check events against the format
//	intel-collector -kinds                            # list event kinds
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/config"
)

// Version is the collector version.
var Version = "0.1.0"

// Run executes the command line with args (without the program name) and returns the exit code.
// Name is used in messages ("intel-collector" or "ceg collect").
func Run(ctx context.Context, name string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "configuration file (JSON)")
	once := fs.Bool("once", false, "run one collection cycle and exit")
	output := fs.String("output", "", "override output: - for stdout or a file to append to")
	state := fs.String("state", "", "override the state file")
	validate := fs.String("validate", "", "validate a JSONL event file (- for stdin) and exit")
	kinds := fs.Bool("kinds", false, "list event kinds and exit")
	verbose := fs.Bool("v", false, "debug logging")
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case *showVersion:
		fmt.Fprintln(stdout, "intel-collector", Version)
		return 0
	case *kinds:
		for _, k := range collector.Kinds {
			fmt.Fprintln(stdout, k)
		}
		return 0
	case *validate != "":
		return validateFile(name, *validate, stdout, stderr)
	case *cfgPath == "":
		fmt.Fprintln(stderr, name+": -config is required (see -h)")
		return 2
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, name+":", err)
		return 2
	}
	if *output != "" {
		cfg.Output = *output
	}
	if *state != "" {
		cfg.State = *state
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	sources, err := cfg.Sources(ctx)
	if err != nil {
		fmt.Fprintln(stderr, name+":", err)
		return 2
	}
	w := stdout
	if cfg.Output != "" && cfg.Output != "-" {
		f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, name+":", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	st, err := collector.LoadState(cfg.State, cfg.MaxSeen)
	if err != nil {
		fmt.Fprintln(stderr, name+":", err)
		return 1
	}
	c := &collector.Collector{Sources: sources, Sink: &collector.JSONLSink{W: w}, State: st, StatePath: cfg.State, Interval: cfg.IntervalValue(), Log: log}
	if *once {
		evs, err := c.Once(ctx)
		log.Info("cycle complete", "events", len(evs))
		if err != nil {
			fmt.Fprintln(stderr, name+":", err)
			return 1
		}
		return 0
	}
	log.Info("collector started", "sources", len(sources), "interval", c.Interval)
	if err := c.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, name+":", err)
		return 1
	}
	s := c.Stats()
	log.Info("collector stopped", "cycles", s.Cycles, "emitted", s.Emitted)
	return 0
}

func validateFile(name, path string, stdout, stderr io.Writer) int {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, name+":", err)
			return 2
		}
		defer f.Close()
		r = f
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	n, bad := 0, 0
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		n++
		var ev collector.Event
		err := json.Unmarshal(sc.Bytes(), &ev)
		if err == nil {
			err = ev.Validate()
		}
		if err != nil {
			bad++
			fmt.Fprintf(stderr, "line %d: %v\n", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(stderr, name+":", err)
		return 2
	}
	fmt.Fprintf(stdout, "%d events, %d invalid\n", n, bad)
	if bad > 0 {
		return 1
	}
	return 0
}
