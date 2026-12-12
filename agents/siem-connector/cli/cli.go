// Package cli is the siem-connector command line, shared by the standalone binary and `ceg siem`.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/demo"
	"github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/siem"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	collectorcfg "github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/config"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/setup"
)

// Version of the connector.
var Version = siem.Product.Version

// Config is the connector configuration file.
type Config struct {
	// Collector is a crypto-intel-collector configuration (sources, interval, state).
	Collector collectorcfg.Config `json:"collector"`
	// Rules is the rule pack inline; RulesFile loads it from a file instead.
	Rules      *siem.Config        `json:"rules,omitempty"`
	RulesFile  string              `json:"rules_file,omitempty"`
	RulesState string              `json:"rules_state,omitempty"` // engine memory file
	Outputs    []siem.OutputConfig `json:"outputs"`
}

// ParseConfig decodes a configuration, rejecting unknown fields.
func ParseConfig(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.Collector.Check(); err != nil {
		return nil, err
	}
	if c.Rules != nil && c.RulesFile != "" {
		return nil, errors.New("config: set rules or rules_file, not both")
	}
	if c.Rules != nil {
		// Re-validate through the rule pack parser.
		rb, _ := json.Marshal(c.Rules)
		if _, err := siem.ParseConfig(rb); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

func (c *Config) rules() (siem.Config, error) {
	switch {
	case c.RulesFile != "":
		r, err := siem.LoadConfig(c.RulesFile)
		if err != nil {
			return siem.Config{}, err
		}
		return *r, nil
	case c.Rules != nil:
		return *c.Rules, nil
	}
	return siem.Config{}, nil
}

func buildOutputs(cfgs []siem.OutputConfig, stdout io.Writer) ([]siem.Output, error) {
	if len(cfgs) == 0 {
		cfgs = []siem.OutputConfig{{Type: "jsonl", Path: "-"}}
	}
	var outs []siem.Output
	for _, oc := range cfgs {
		o, err := siem.NewOutput(oc, stdout)
		if err != nil {
			for _, x := range outs {
				x.Close()
			}
			return nil, err
		}
		outs = append(outs, o)
	}
	return outs, nil
}

// Run executes the command line and returns the exit code.
func Run(ctx context.Context, name string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "connector configuration (JSON)")
	once := fs.Bool("once", false, "run one collection cycle and exit")
	replay := fs.String("replay", "", "evaluate a JSONL event file (- for stdin) instead of collecting")
	runDemo := fs.Bool("demo", false, "play the scripted SOC demo incident through the rules and outputs")
	demoLoop := fs.Duration("demo-loop", 0, "with -demo: replay the incident on this interval until interrupted")
	format := fs.String("format", "", "stdout format when no outputs are configured: json, ocsf or cef")
	listRules := fs.Bool("rules", false, "list detection rules and exit")
	verbose := fs.Bool("v", false, "debug logging")
	showVersion := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "siem-connector", Version)
		return 0
	}
	if *listRules {
		for _, r := range siem.RuleNames {
			fmt.Fprintf(stdout, "%-26s %s\n", r, siem.RuleInfo[r])
		}
		return 0
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return code
	}
	cfg := &Config{}
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return fail(2, err)
		}
		if cfg, err = ParseConfig(b); err != nil {
			return fail(2, err)
		}
	} else if !*runDemo && *replay == "" {
		return fail(2, errors.New("-config is required (or use -replay, -demo, -rules; see -h)"))
	}
	if len(cfg.Outputs) == 0 && *format != "" {
		cfg.Outputs = []siem.OutputConfig{{Type: "jsonl", Path: "-", Format: *format}}
	}
	outs, err := buildOutputs(cfg.Outputs, stdout)
	if err != nil {
		return fail(2, err)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *runDemo {
		defer closeAll(outs)
		for {
			res, err := demo.Run(ctx, time.Now(), outs)
			if err != nil {
				return fail(1, err)
			}
			log.Info("demo incident played", "events", len(res.Events), "alerts", len(res.Alerts))
			if *demoLoop <= 0 {
				return 0
			}
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(*demoLoop):
			}
		}
	}

	rules, err := cfg.rules()
	if err != nil {
		closeAll(outs)
		return fail(2, err)
	}
	var lookup siem.RiskLookup
	if rules.Counterparty.Lookup {
		sc := setup.FromEnv()
		if cfg.Collector.Intel != nil && len(cfg.Collector.Intel.Providers) > 0 {
			sc.Providers = cfg.Collector.Intel.Providers
		}
		client, err := setup.Build(ctx, sc)
		if err != nil {
			closeAll(outs)
			return fail(2, err)
		}
		lookup = client
	}
	pipe := &siem.Pipeline{Engine: siem.NewEngine(rules, lookup), Outputs: outs, StatePath: cfg.RulesState}
	defer pipe.Close()
	if err := pipe.LoadStateFile(); err != nil {
		return fail(1, err)
	}
	counts := map[siem.Severity]int{}
	pipe.OnAlert = func(a siem.Alert) { counts[a.Severity]++ }

	if *replay != "" {
		return replayFile(ctx, name, *replay, pipe, counts, stderr)
	}
	sources, err := cfg.Collector.Sources(ctx)
	if err != nil {
		return fail(2, err)
	}
	st, err := collector.LoadState(cfg.Collector.State, cfg.Collector.MaxSeen)
	if err != nil {
		return fail(1, err)
	}
	c := &collector.Collector{Sources: sources, Sink: pipe, State: st, StatePath: cfg.Collector.State, Interval: cfg.Collector.IntervalValue(), Log: log}
	if *once {
		evs, err := c.Once(ctx)
		log.Info("cycle complete", "events", len(evs), "alerts", summary(counts))
		if err != nil {
			return fail(1, err)
		}
		return 0
	}
	log.Info("siem-connector started", "sources", len(sources), "outputs", len(outs), "interval", c.Interval)
	if err := c.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return fail(1, err)
	}
	log.Info("siem-connector stopped", "alerts", summary(counts))
	return 0
}

func closeAll(outs []siem.Output) {
	for _, o := range outs {
		o.Close()
	}
}

func summary(counts map[siem.Severity]int) string {
	var keys []string
	for k := range counts {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	s := ""
	for _, k := range keys {
		s += fmt.Sprintf("%s=%d ", k, counts[siem.Severity(k)])
	}
	if s == "" {
		return "none"
	}
	return s[:len(s)-1]
}

func replayFile(ctx context.Context, name, path string, pipe *siem.Pipeline, counts map[siem.Severity]int, stderr io.Writer) int {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return 2
		}
		defer f.Close()
		r = f
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var batch []collector.Event
	n, bad := 0, 0
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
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
			continue
		}
		batch = append(batch, ev)
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 2
	}
	if _, err := pipe.Process(ctx, batch); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	fmt.Fprintf(stderr, "%d events (%d invalid), alerts: %s\n", n, bad, summary(counts))
	if bad > 0 {
		return 1
	}
	return 0
}
