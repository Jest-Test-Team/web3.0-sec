// Package cli implements the intent-verifier command line, shared by the standalone binary and
// `ceg intent`.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/intent"
)

// Exit codes for verify.
const (
	ExitApproved = 0
	ExitError    = 1
	ExitReview   = 2
	ExitRejected = 3
	ExitUsage    = 64
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

type sub struct {
	usage string
	help  string
	run   func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int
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

func loadRequest(path string, descriptors []string) (intent.Request, error) {
	var req intent.Request
	b, err := readJSON(path)
	if err != nil {
		return req, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("request: %w", err)
	}
	for _, d := range descriptors {
		raw, err := readJSON(d)
		if err != nil {
			return req, err
		}
		req.Descriptors = append(req.Descriptors, raw)
	}
	if req.Now == nil {
		n := uint64(time.Now().Unix())
		req.Now = &n
	}
	return req, nil
}

func verdictExit(v *intent.Verdict) int {
	switch v.Decision {
	case intent.Approved:
		return ExitApproved
	case intent.Review:
		return ExitReview
	default:
		return ExitRejected
	}
}

func printVerdict(out io.Writer, v *intent.Verdict, format string) {
	if format == "json" {
		emit(out, v)
		return
	}
	fmt.Fprintf(out, "decision: %s\nsummary:  %s\npayload:  %s\n", strings.ToUpper(v.Decision), v.Summary, v.PayloadHash)
	for _, r := range v.Reasons {
		fmt.Fprintf(out, "  [%s] %s: %s\n", r.Severity, r.Code, r.Message)
	}
	if v.ClearSign != nil && v.ClearSign.Matched {
		fmt.Fprintf(out, "clear signing: %s\n", v.ClearSign.Intent)
		for _, f := range v.ClearSign.Fields {
			fmt.Fprintf(out, "  %-14s %s\n", f.Label+":", f.Value)
		}
	}
	if s := v.Simulation; s != nil {
		fmt.Fprintf(out, "simulation (%s): success=%v\n", s.Source, s.Success)
		for _, d := range s.Deltas {
			fmt.Fprintf(out, "  %s %s %s\n", d.Holder, d.Asset.Token, d.Delta)
		}
	}
}

func subs() map[string]sub {
	return map[string]sub{
		"verify": {usage: "[-rpc URL] [-descriptor d.json]… [-format text|json] request.json", help: "verify a payload against an intent (exit 0 approved, 2 review, 3 rejected)", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("verify", flag.ContinueOnError)
			fs.SetOutput(errOut)
			rpcURL := fs.String("rpc", "", "resolve proxies and simulate over this JSON-RPC endpoint")
			format := fs.String("format", "text", "text or json")
			var descs multi
			fs.Var(&descs, "descriptor", "ERC-7730 descriptor (repeatable)")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
				return ExitUsage
			}
			req, err := loadRequest(fs.Arg(0), descs)
			if err != nil {
				return fail(errOut, "verify", err)
			}
			var vd *intent.Verdict
			if *rpcURL != "" {
				vd, err = v.VerifyOnline(ctx, intent.NewRPC(*rpcURL), req)
			} else {
				vd, err = v.Verify(ctx, req)
			}
			if err != nil {
				return fail(errOut, "verify", err)
			}
			printVerdict(out, vd, *format)
			return verdictExit(vd)
		}},
		"approve": {usage: "-key k.json [-ttl 300] [-ack CODE]… [-approver NAME] [-rpc URL] [-o approval.json] request.json", help: "verify, then sign an approval bound to the payload hash", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("approve", flag.ContinueOnError)
			fs.SetOutput(errOut)
			keyPath := fs.String("key", "", "ceg-signing key file (with secret)")
			ttl := fs.Uint64("ttl", 300, "approval lifetime in seconds (max 86400)")
			approver := fs.String("approver", "", "approver name")
			rpcURL := fs.String("rpc", "", "resolve proxies and simulate over this endpoint first")
			outPath := fs.String("o", "", "write the signed approval here")
			var ack multi
			fs.Var(&ack, "ack", "acknowledge a review reason code (repeatable)")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *keyPath == "" {
				return ExitUsage
			}
			req, err := loadRequest(fs.Arg(0), nil)
			if err != nil {
				return fail(errOut, "approve", err)
			}
			if *rpcURL != "" {
				if req, err = v.Prepare(ctx, intent.NewRPC(*rpcURL), req); err != nil {
					return fail(errOut, "approve", err)
				}
			}
			key, err := readJSON(*keyPath)
			if err != nil {
				return fail(errOut, "approve", err)
			}
			signed, err := v.Bind(ctx, intent.ApprovalInput{Request: req, Key: key, Now: *req.Now, TTL: *ttl, Acknowledged: ack, Approver: *approver})
			if err != nil {
				return fail(errOut, "approve", err)
			}
			if *outPath != "" {
				if err := os.WriteFile(*outPath, append(signed, '\n'), 0o644); err != nil {
					return fail(errOut, "approve", err)
				}
				fmt.Fprintf(out, "wrote %s\n", *outPath)
				return 0
			}
			emit(out, signed)
			return 0
		}},
		"check": {usage: "-approval a.json -payload p.json -trust pub.json… [-intent i.json] [-min-signatures 1]", help: "check that a payload is exactly what a signed approval covers", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("check", flag.ContinueOnError)
			fs.SetOutput(errOut)
			ap := fs.String("approval", "", "signed approval")
			pl := fs.String("payload", "", "payload JSON ({\"tx\":…} or {\"typed_data\":…})")
			in := fs.String("intent", "", "intent JSON (optional, checked against the intent hash)")
			minSigs := fs.Int("min-signatures", 1, "minimum valid signatures")
			var trust multi
			fs.Var(&trust, "trust", "trusted public key file (repeatable)")
			if err := fs.Parse(args); err != nil || *ap == "" || *pl == "" || len(trust) == 0 {
				return ExitUsage
			}
			approval, err := readJSON(*ap)
			if err != nil {
				return fail(errOut, "check", err)
			}
			payload, err := readJSON(*pl)
			if err != nil {
				return fail(errOut, "check", err)
			}
			keys := map[string]any{}
			for _, p := range trust {
				raw, err := readJSON(p)
				if err != nil {
					return fail(errOut, "check", err)
				}
				var k struct {
					Kid string `json:"kid"`
				}
				_ = json.Unmarshal(raw, &k)
				keys[k.Kid] = map[string]any{"key": raw, "name": p}
			}
			ts, _ := json.Marshal(map[string]any{"keys": keys})
			pol, _ := json.Marshal(map[string]any{"min_signatures": *minSigs})
			input := intent.CheckInput{Approval: approval, Payload: payload, Trust: ts, Policy: pol, Now: uint64(time.Now().Unix())}
			if *in != "" {
				raw, err := readJSON(*in)
				if err != nil {
					return fail(errOut, "check", err)
				}
				var it intent.Intent
				if err := json.Unmarshal(raw, &it); err != nil {
					return fail(errOut, "check", err)
				}
				input.Intent = &it
			}
			r, err := v.CheckBinding(ctx, input)
			if err != nil {
				return fail(errOut, "check", err)
			}
			emit(out, r)
			if !r.OK {
				return ExitError
			}
			return 0
		}},
		"hash-typed": {usage: "typed-data.json", help: "validate EIP-712 typed data and print its hashes", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			if len(args) != 1 {
				return ExitUsage
			}
			b, err := readJSON(args[0])
			if err != nil {
				return fail(errOut, "hash-typed", err)
			}
			h, err := v.HashTypedData(ctx, b)
			if err != nil {
				return fail(errOut, "hash-typed", err)
			}
			emit(out, h)
			return 0
		}},
		"decode": {usage: "-data 0x… [-to ADDR] [-abi abi.json]", help: "decode calldata (built-in ABIs, Safe and multicall nesting)", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("decode", flag.ContinueOnError)
			fs.SetOutput(errOut)
			data := fs.String("data", "", "calldata hex")
			to := fs.String("to", "0x0000000000000000000000000000000000000000", "call target")
			abiPath := fs.String("abi", "", "ABI file")
			if err := fs.Parse(args); err != nil || *data == "" {
				return ExitUsage
			}
			var abi json.RawMessage
			if *abiPath != "" {
				var err error
				if abi, err = readJSON(*abiPath); err != nil {
					return fail(errOut, "decode", err)
				}
			}
			d, err := v.Decode(ctx, *to, *data, abi)
			if err != nil {
				return fail(errOut, "decode", err)
			}
			emit(out, d)
			return 0
		}},
		"render": {usage: "-payload p.json -descriptor d.json… [-abi abi.json] [-registry r.json]", help: "render a payload through ERC-7730 descriptors (exit 2 if none matches)", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("render", flag.ContinueOnError)
			fs.SetOutput(errOut)
			pl := fs.String("payload", "", "payload JSON")
			abiPath := fs.String("abi", "", "ABI file")
			regPath := fs.String("registry", "", "registry JSON (tokens, address_book)")
			var descs multi
			fs.Var(&descs, "descriptor", "ERC-7730 descriptor (repeatable)")
			if err := fs.Parse(args); err != nil || *pl == "" || len(descs) == 0 {
				return ExitUsage
			}
			payload, err := readJSON(*pl)
			if err != nil {
				return fail(errOut, "render", err)
			}
			var ds []json.RawMessage
			for _, d := range descs {
				raw, err := readJSON(d)
				if err != nil {
					return fail(errOut, "render", err)
				}
				ds = append(ds, raw)
			}
			var abi json.RawMessage
			if *abiPath != "" {
				if abi, err = readJSON(*abiPath); err != nil {
					return fail(errOut, "render", err)
				}
			}
			var reg *intent.Registry
			if *regPath != "" {
				raw, err := readJSON(*regPath)
				if err != nil {
					return fail(errOut, "render", err)
				}
				reg = &intent.Registry{}
				if err := json.Unmarshal(raw, reg); err != nil {
					return fail(errOut, "render", err)
				}
			}
			cs, err := v.Render(ctx, payload, ds, abi, reg)
			if err != nil {
				return fail(errOut, "render", err)
			}
			emit(out, cs)
			if !cs.Matched {
				return ExitReview
			}
			return 0
		}},
		"lint": {usage: "[-strict] descriptor.json…", help: "lint ERC-7730 descriptors (exit 1 on errors, or warnings with -strict)", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("lint", flag.ContinueOnError)
			fs.SetOutput(errOut)
			strict := fs.Bool("strict", false, "treat warnings as errors")
			if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
				return ExitUsage
			}
			bad := false
			for _, p := range fs.Args() {
				raw, err := readJSON(p)
				if err != nil {
					return fail(errOut, "lint", err)
				}
				ds, err := v.Lint(ctx, raw)
				if err != nil {
					return fail(errOut, "lint", err)
				}
				if len(ds) == 0 {
					fmt.Fprintf(out, "%s: ok\n", p)
				}
				for _, d := range ds {
					fmt.Fprintf(out, "%s:%s: %s: %s\n", p, d.Pointer, d.Severity, d.Message)
					if d.Severity == "error" || (*strict && d.Severity == "warning") {
						bad = true
					}
				}
			}
			if bad {
				return ExitError
			}
			return 0
		}},
		"scaffold": {usage: "-abi abi.json -chain-id N -address ADDR", help: "generate an ERC-7730 descriptor skeleton from an ABI", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
			fs.SetOutput(errOut)
			abiPath := fs.String("abi", "", "ABI file")
			chainID := fs.Uint64("chain-id", 1, "chain id")
			addr := fs.String("address", "", "contract address")
			if err := fs.Parse(args); err != nil || *abiPath == "" || *addr == "" {
				return ExitUsage
			}
			abi, err := readJSON(*abiPath)
			if err != nil {
				return fail(errOut, "scaffold", err)
			}
			d, err := v.Scaffold(ctx, *chainID, *addr, abi)
			if err != nil {
				return fail(errOut, "scaffold", err)
			}
			emit(out, d)
			return 0
		}},
		"proxy": {usage: "[-rpc URL] [-block latest] ADDRESS", help: "resolve a proxy chain (EIP-1967/1822/beacon/1167/7702/Safe)", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
			fs.SetOutput(errOut)
			rpcURL := fs.String("rpc", os.Getenv("CEG_EVM_RPC_URL"), "JSON-RPC URL (env CEG_EVM_RPC_URL)")
			block := fs.String("block", "latest", "block tag or number")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *rpcURL == "" {
				return ExitUsage
			}
			r, err := v.ResolveProxy(ctx, intent.NewRPC(*rpcURL), fs.Arg(0), *block)
			if err != nil {
				return fail(errOut, "proxy", err)
			}
			emit(out, r)
			return 0
		}},
		"simulate": {usage: "[-rpc URL] [-block latest] tx.json", help: "simulate a transaction and print asset changes", run: func(ctx context.Context, v *intent.Verifier, args []string, out, errOut io.Writer) int {
			fs := flag.NewFlagSet("simulate", flag.ContinueOnError)
			fs.SetOutput(errOut)
			rpcURL := fs.String("rpc", os.Getenv("CEG_EVM_RPC_URL"), "JSON-RPC URL (env CEG_EVM_RPC_URL)")
			block := fs.String("block", "latest", "block tag or number")
			if err := fs.Parse(args); err != nil || fs.NArg() != 1 || *rpcURL == "" {
				return ExitUsage
			}
			tx, err := readJSON(fs.Arg(0))
			if err != nil {
				return fail(errOut, "simulate", err)
			}
			e, err := v.Simulate(ctx, intent.NewRPC(*rpcURL), tx, *block)
			if err != nil {
				return fail(errOut, "simulate", err)
			}
			emit(out, e)
			return 0
		}},
	}
}

// Run executes the CLI. name is the program name used in usage text.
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
			fmt.Fprintf(errOut, "  %-11s %s\n              %s %s %s\n", k, s[k].help, name, k, s[k].usage)
		}
		fmt.Fprintf(errOut, "  version     print the core version\n")
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		if len(args) == 0 {
			return ExitUsage
		}
		return 0
	}
	v, err := intent.New(ctx)
	if err != nil {
		return fail(errOut, name, err)
	}
	defer v.Close(ctx)
	if args[0] == "version" || args[0] == "-version" {
		ver, err := v.Version(ctx)
		if err != nil {
			return fail(errOut, name, err)
		}
		fmt.Fprintf(out, "%s %s\n", name, ver)
		return 0
	}
	c, ok := s[args[0]]
	if !ok {
		fmt.Fprintf(errOut, "%s: unknown command %q\n", name, args[0])
		usage()
		return ExitUsage
	}
	code := c.run(ctx, v, args[1:], out, errOut)
	if code == ExitUsage {
		fmt.Fprintf(errOut, "usage: %s %s %s\n", name, args[0], c.usage)
	}
	return code
}
