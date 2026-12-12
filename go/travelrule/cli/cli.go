// Package cli implements the travelrule command line, shared by the standalone binary and
// `ceg travelrule`.
package cli

import (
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
	"strings"
	"syscall"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule/service"
)

// Exit codes for decide (validate uses 0 valid / 1 invalid).
const (
	ExitAllow  = 0
	ExitError  = 1
	ExitReview = 2
	ExitHold   = 3
	ExitReject = 4
	ExitUsage  = 64
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

type sub struct {
	usage string
	help  string
	run   func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int
}

func readJSON(path string) (json.RawMessage, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s: invalid JSON", path)
	}
	return b, nil
}

func emit(out io.Writer, v any) {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fail(errOut io.Writer, name string, err error) int {
	fmt.Fprintf(errOut, "%s: %v\n", name, err)
	return ExitError
}

// TrustStore builds a ceg-signing trust store from public key files.
func TrustStore(paths []string) (json.RawMessage, error) {
	keys := map[string]any{}
	for _, p := range paths {
		raw, err := readJSON(p)
		if err != nil {
			return nil, err
		}
		var k struct {
			Kid    string `json:"kid"`
			Secret string `json:"secret"`
		}
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		if k.Secret != "" {
			return nil, fmt.Errorf("%s contains a secret key; pass the public key", p)
		}
		keys[k.Kid] = map[string]any{"key": raw, "name": p}
	}
	return json.Marshal(map[string]any{"keys": keys})
}

func decisionExit(d string) int {
	switch d {
	case travelrule.Allow:
		return ExitAllow
	case travelrule.Review:
		return ExitReview
	case travelrule.Hold:
		return ExitHold
	default:
		return ExitReject
	}
}

func printDecision(out io.Writer, d *travelrule.Decision, format string) {
	if format == "json" {
		emit(out, d)
		return
	}
	a := d.Applied
	fmt.Fprintf(out, "decision:   %s\ntransfer:   %s\npolicy:     %s %s (%s)\n", strings.ToUpper(d.Decision), d.TransferID, a.PolicyID, a.PolicyVersion, a.PolicyHash)
	fmt.Fprintf(out, "rules:      home %s, counterparty %s, threshold %s %s (value %s USD vs %s USD, above=%v)\n", a.Home, a.Counterparty, a.Threshold.Amount, a.Threshold.Currency, a.ValueUSD, a.ThresholdUSD, a.AboveThreshold)
	for _, r := range d.Reasons {
		id := r.Code
		if r.Rule != "" {
			id = "rule " + r.Rule
		}
		fmt.Fprintf(out, "  [%s] %s: %s\n", r.Action, id, r.Message)
	}
	if len(d.Missing) > 0 {
		fmt.Fprintf(out, "missing:    %s\n", strings.Join(d.Missing, ", "))
	}
	fmt.Fprintf(out, "obligations: %s\n", strings.Join(d.Obligations, ", "))
}

func loadPolicy(ctx context.Context, e *travelrule.Engine, path string) (json.RawMessage, error) {
	if path == "" {
		return e.Baseline(ctx)
	}
	return readJSON(path)
}

func subs() map[string]sub {
	return map[string]sub{
		"validate": {usage: "[-complete] [-today YYYY-MM-DD] ivms101.json", help: "validate an IVMS101 payload (exit 1 if invalid)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("validate", flag.ContinueOnError)
			fs.SetOutput(errOut)
			complete := fs.Bool("complete", false, "require originator, beneficiary and both VASPs")
			today := fs.String("today", "", "date for the date-of-birth check")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
				return ExitUsage
			}
			p, err := readJSON(fs.Arg(0))
			if err != nil {
				return fail(errOut, "validate", err)
			}
			r, err := e.ValidateIVMS101(ctx, p, travelrule.ValidateOptions{RequireOriginator: *complete, RequireBeneficiary: *complete, RequireVASPs: *complete, Today: *today})
			if err != nil {
				return fail(errOut, "validate", err)
			}
			emit(out, r)
			if !r.Valid {
				return 1
			}
			return 0
		}},
		"redact": {usage: "ivms101.json", help: "hash every string in an IVMS101 payload (safe for logs)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			if len(args) != 1 {
				return ExitUsage
			}
			p, err := readJSON(args[0])
			if err != nil {
				return fail(errOut, "redact", err)
			}
			r, err := e.RedactIVMS101(ctx, p)
			if err != nil {
				return fail(errOut, "redact", err)
			}
			emit(out, r)
			return 0
		}},
		"decide": {usage: "[-policy p.json] [-policy-trust pub.json]… [-audit log.jsonl] [-format text|json] transfer.json", help: "decide on a transfer (exit 0 allow, 2 review, 3 hold, 4 reject)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("decide", flag.ContinueOnError)
			fs.SetOutput(errOut)
			policy := fs.String("policy", "", "policy bundle, plain or signed (default: built-in baseline)")
			var trust multi
			fs.Var(&trust, "policy-trust", "require a valid policy signature from this public key (repeatable)")
			auditPath := fs.String("audit", "", "append the decision to this JSONL audit log")
			auditKey := fs.String("audit-key", "", "sign audit records with this key file")
			actor := fs.String("actor", "", "actor recorded in the audit log")
			format := fs.String("format", "text", "text or json")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
				return ExitUsage
			}
			p, err := loadPolicy(ctx, e, *policy)
			if err != nil {
				return fail(errOut, "decide", err)
			}
			var ts json.RawMessage
			if len(trust) > 0 {
				if ts, err = TrustStore(trust); err != nil {
					return fail(errOut, "decide", err)
				}
			}
			raw, err := readJSON(fs.Arg(0))
			if err != nil {
				return fail(errOut, "decide", err)
			}
			var t travelrule.Transfer
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&t); err != nil {
				return fail(errOut, "decide", fmt.Errorf("transfer: %w", err))
			}
			d, err := e.Decide(ctx, p, t, ts)
			if err != nil {
				return fail(errOut, "decide", err)
			}
			if *auditPath != "" {
				var key json.RawMessage
				if *auditKey != "" {
					if key, err = readJSON(*auditKey); err != nil {
						return fail(errOut, "decide", err)
					}
				}
				l, err := travelrule.OpenAuditLog(ctx, e, *auditPath, key, *actor)
				if err != nil {
					return fail(errOut, "decide", err)
				}
				if _, err := l.Append(ctx, d); err != nil {
					return fail(errOut, "decide", err)
				}
			}
			printDecision(out, d, *format)
			return decisionExit(d.Decision)
		}},
		"lint": {usage: "policy.json", help: "lint a policy bundle (exit 1 on errors)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			if len(args) != 1 {
				return ExitUsage
			}
			p, err := readJSON(args[0])
			if err != nil {
				return fail(errOut, "lint", err)
			}
			r, err := e.Lint(ctx, p)
			if err != nil {
				return fail(errOut, "lint", err)
			}
			emit(out, r)
			for _, f := range r.Findings {
				if f.Severity == "error" {
					return 1
				}
			}
			return 0
		}},
		"diff": {usage: "old.json new.json", help: "list changes between two policy versions", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			if len(args) != 2 {
				return ExitUsage
			}
			a, err := readJSON(args[0])
			if err != nil {
				return fail(errOut, "diff", err)
			}
			b, err := readJSON(args[1])
			if err != nil {
				return fail(errOut, "diff", err)
			}
			lines, err := e.Diff(ctx, a, b)
			if err != nil {
				return fail(errOut, "diff", err)
			}
			for _, l := range lines {
				fmt.Fprintln(out, l)
			}
			return 0
		}},
		"sign": {usage: "-key key.json [-o signed.json] policy.json", help: "sign a policy bundle", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("sign", flag.ContinueOnError)
			fs.SetOutput(errOut)
			keyPath := fs.String("key", "", "ceg-signing key file (secret)")
			o := fs.String("o", "", "output file (default stdout)")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *keyPath == "" {
				return ExitUsage
			}
			p, err := readJSON(fs.Arg(0))
			if err != nil {
				return fail(errOut, "sign", err)
			}
			k, err := readJSON(*keyPath)
			if err != nil {
				return fail(errOut, "sign", err)
			}
			s, err := e.Sign(ctx, p, k)
			if err != nil {
				return fail(errOut, "sign", err)
			}
			if *o == "" {
				emit(out, s)
				return 0
			}
			b, _ := json.MarshalIndent(s, "", "  ")
			if err := os.WriteFile(*o, append(b, '\n'), 0o644); err != nil {
				return fail(errOut, "sign", err)
			}
			return 0
		}},
		"verify": {usage: "-trust pub.json… signed.json", help: "verify a signed policy bundle (exit 1 if invalid)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("verify", flag.ContinueOnError)
			fs.SetOutput(errOut)
			var trust multi
			fs.Var(&trust, "trust", "trusted public key (repeatable)")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 || len(trust) == 0 {
				return ExitUsage
			}
			s, err := readJSON(fs.Arg(0))
			if err != nil {
				return fail(errOut, "verify", err)
			}
			ts, err := TrustStore(trust)
			if err != nil {
				return fail(errOut, "verify", err)
			}
			ok, rep, err := e.VerifyPolicy(ctx, s, ts)
			if err != nil {
				return fail(errOut, "verify", err)
			}
			emit(out, rep)
			if !ok {
				return 1
			}
			return 0
		}},
		"audit-verify": {usage: "[-trust pub.json]… log.jsonl", help: "verify an audit log's hash chain and signatures (exit 1 if broken)", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
			fs.SetOutput(errOut)
			var trust multi
			fs.Var(&trust, "trust", "require signatures from this public key (repeatable)")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
				return ExitUsage
			}
			raw, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return fail(errOut, "audit-verify", err)
			}
			var recs []travelrule.AuditRecord
			for i, line := range strings.Split(string(raw), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				var r travelrule.AuditRecord
				if err := json.Unmarshal([]byte(line), &r); err != nil {
					return fail(errOut, "audit-verify", fmt.Errorf("line %d: %w", i+1, err))
				}
				recs = append(recs, r)
			}
			var ts json.RawMessage
			if len(trust) > 0 {
				if ts, err = TrustStore(trust); err != nil {
					return fail(errOut, "audit-verify", err)
				}
			}
			rep, err := e.AuditVerify(ctx, recs, ts)
			if err != nil {
				return fail(errOut, "audit-verify", err)
			}
			emit(out, rep)
			if !rep.OK {
				return 1
			}
			return 0
		}},
		"baseline": {usage: "", help: "print the built-in illustrative policy bundle", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			b, err := e.Baseline(ctx)
			if err != nil {
				return fail(errOut, "baseline", err)
			}
			emit(out, b)
			return 0
		}},
		"serve": {usage: "[-config c.json] [-listen addr]", help: "run the decision HTTP service", run: func(ctx context.Context, e *travelrule.Engine, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("serve", flag.ContinueOnError)
			fs.SetOutput(errOut)
			cfgPath := fs.String("config", "", "service config JSON")
			listen := fs.String("listen", "", "override the listen address")
			if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
				return ExitUsage
			}
			raw := []byte("{}")
			if *cfgPath != "" {
				var err error
				if raw, err = os.ReadFile(*cfgPath); err != nil {
					return fail(errOut, "serve", err)
				}
			}
			cfg, err := service.ParseConfig(raw)
			if err != nil {
				return fail(errOut, "serve", err)
			}
			if *listen != "" {
				cfg.Listen = *listen
			}
			log := slog.New(slog.NewJSONHandler(errOut, nil))
			s, err := service.New(ctx, e, cfg, log)
			if err != nil {
				return fail(errOut, "serve", err)
			}
			sctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()
			if err := s.ListenAndServe(sctx); err != nil && !errors.Is(err, context.Canceled) {
				return fail(errOut, "serve", err)
			}
			return 0
		}},
	}
}

// Run executes the CLI and returns the process exit code.
func Run(ctx context.Context, name string, args []string, out, errOut io.Writer) int {
	s := subs()
	usage := func() {
		fmt.Fprintf(errOut, "usage: %s <command> [flags]\n\ncommands:\n", name)
		keys := make([]string, 0, len(s))
		for k := range s {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(errOut, "  %-13s %s\n                %s %s %s\n", k, s[k].help, name, k, s[k].usage)
		}
		fmt.Fprintf(errOut, "  version       print the core version\n")
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		if len(args) == 0 {
			return ExitUsage
		}
		return 0
	}
	e, err := travelrule.New(ctx)
	if err != nil {
		return fail(errOut, name, err)
	}
	defer e.Close(ctx)
	if args[0] == "version" || args[0] == "-version" {
		v, err := e.Version(ctx)
		if err != nil {
			return fail(errOut, name, err)
		}
		fmt.Fprintf(out, "%s %s\n", name, v)
		return 0
	}
	c, ok := s[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "%s: unknown command %q\n", name, args[0])
		usage()
		return ExitUsage
	}
	code := c.run(ctx, e, args[1:], out, errOut)
	if code == ExitUsage {
		fmt.Fprintf(errOut, "usage: %s %s %s\n", name, args[0], c.usage)
	}
	return code
}
