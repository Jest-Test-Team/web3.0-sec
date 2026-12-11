package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
)

func init() {
	register("evidence", command{product: "N1", summary: "collect, sign, verify and export verifiable evidence bundles", run: runEvidence})
}

func readKey(path string) (evidence.KeyFile, error) {
	var k evidence.KeyFile
	b, err := os.ReadFile(path)
	if err != nil {
		return k, err
	}
	return k, json.Unmarshal(b, &k)
}

func parseAnchor(s string) (evidence.Anchor, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) < 2 || len(parts[1]) != 66 {
		return evidence.Anchor{}, fmt.Errorf("anchor must be chain_id:0xhash, got %q", s)
	}
	id, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return evidence.Anchor{}, err
	}
	a := evidence.Anchor{ChainID: id, BlockHash: strings.ToLower(parts[1]), Source: "cli"}
	if len(parts) == 3 {
		a.Source = parts[2]
	}
	return a, nil
}

func runEvidence(ctx context.Context, args []string, out, errOut io.Writer) int {
	engine := func() (*evidence.Engine, error) { return evidence.New(ctx) }
	subs := map[string]sub{
		"collect": {usage: "-rpc URL -tx H… -account A… -case-id ID -title T -o bundle.json [-key k.json] [-with-intel]", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("collect", errOut)
			rpcURL := fs.String("rpc", os.Getenv("CEG_EVM_RPC_URL"), "EVM JSON-RPC URL (env CEG_EVM_RPC_URL)")
			var txs, accts multi
			fs.Var(&txs, "tx", "transaction hash (repeatable)")
			fs.Var(&accts, "account", "account to prove (repeatable)")
			block := fs.String("block", "", "block for account proofs when no -tx (number, hash, tag)")
			caseID := fs.String("case-id", "", "case identifier")
			title := fs.String("title", "", "case title")
			examiner := fs.String("examiner", "examiner", "examiner / actor")
			chain := fs.String("chain", "ethereum", "chain name")
			withIntel := fs.Bool("with-intel", false, "add crypto-intel-sdk risk results for each -account as observed claims")
			keyPath := fs.String("key", "", "sign with this key file")
			outPath := fs.String("o", "", "output bundle path")
			if fs.Parse(args) != nil {
				return 2
			}
			if *rpcURL == "" || *caseID == "" || *title == "" || *outPath == "" || (len(txs) == 0 && len(accts) == 0) {
				fmt.Fprintln(errOut, "collect needs -rpc, -case-id, -title, -o and at least one -tx or -account")
				return 2
			}
			req := evidence.CollectRequest{Case: evidence.Case{CaseID: *caseID, Title: *title, Examiner: *examiner}, Actor: *examiner, Chain: *chain, Txs: txs, Accounts: accts, Block: *block}
			if *withIntel {
				c, err := intelClient(ctx)
				if err != nil {
					return fail(errOut, err)
				}
				for _, a := range accts {
					r, err := c.RiskScore(ctx, t.Address{Chain: t.Chain(*chain), Address: a})
					if err != nil {
						if errors.Is(err, context.Canceled) {
							return 1
						}
						fmt.Fprintf(errOut, "warning: intel for %s: %v\n", a, err)
						continue
					}
					req.Intel = append(req.Intel, evidence.IntelInput{Op: "risk_score", Data: r, Provenance: []evidence.Provenance{toProv(r.Provenance)}})
				}
			}
			eng, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer eng.Close(ctx)
			in, err := evidence.Collect(ctx, evidence.NewRPC(*rpcURL), req)
			if err != nil {
				return fail(errOut, err)
			}
			b, err := eng.Build(ctx, in)
			if err != nil {
				return fail(errOut, err)
			}
			if *keyPath != "" {
				k, err := readKey(*keyPath)
				if err != nil {
					return fail(errOut, err)
				}
				if b, err = eng.Sign(ctx, b, k, *examiner); err != nil {
					return fail(errOut, err)
				}
			}
			if err := writeFile(*outPath, append(indent(b), '\n'), false); err != nil {
				return fail(errOut, err)
			}
			d, _ := eng.Digest(ctx, b)
			fmt.Fprintf(errOut, "sealed bundle %s (digest %s)\n", *outPath, d)
			return 0
		}},
		"verify": {usage: "bundle.json [-anchor chain:0xhash]… [-anchor-rpc URL]… [-trust-key k.pub.json]… [-tsa-cert c.pem]… [-strict] [-json]", run: func(args []string, out, errOut io.Writer) int {
			if len(args) == 0 || strings.HasPrefix(args[0], "-") {
				fmt.Fprintln(errOut, "usage: ceg evidence verify bundle.json [flags]")
				return 2
			}
			path := args[0]
			fs := newFlags("verify", errOut)
			var anchors, anchorRPCs, trustKeys, tsaCerts, files multi
			fs.Var(&anchors, "anchor", "trusted block hash chain_id:0xhash[:source]")
			fs.Var(&anchorRPCs, "anchor-rpc", "fetch anchors from RPCs that must all agree")
			fs.Var(&trustKeys, "trust-key", "trusted public key file")
			fs.Var(&tsaCerts, "tsa-cert", "pinned TSA certificate (PEM/DER)")
			fs.Var(&files, "file", "attached file name=path")
			minSigs := fs.Int("min-signatures", 1, "minimum valid signatures")
			reqAnchor := fs.Bool("require-anchor", false, "fail without a trusted anchor")
			reqSig := fs.Bool("require-signature", false, "fail without a trusted signature")
			reqTS := fs.Bool("require-timestamp", false, "fail without a verified timestamp")
			strict := fs.Bool("strict", false, "all -require-* flags")
			asJSON := fs.Bool("json", false, "JSON report")
			if fs.Parse(args[1:]) != nil {
				return 2
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(errOut, "error:", err)
				return 2
			}
			in := evidence.VerifyInput{Bundle: raw, MinSignatures: *minSigs, RequireAnchor: *reqAnchor || *strict, RequireSignature: *reqSig || *strict, RequireTimestamp: *reqTS || *strict, Files: map[string][]byte{}}
			if !json.Valid(raw) {
				in.Bundle = json.RawMessage(`{"__unparseable":true}`)
			}
			for _, a := range anchors {
				an, err := parseAnchor(a)
				if err != nil {
					fmt.Fprintln(errOut, "error:", err)
					return 2
				}
				in.Anchors = append(in.Anchors, an)
			}
			if len(anchorRPCs) > 0 {
				blocks, err := bundleBlocks(raw)
				if err != nil {
					return fail(errOut, err)
				}
				rpcs := make([]*evidence.RPC, len(anchorRPCs))
				for i, u := range anchorRPCs {
					rpcs[i] = evidence.NewRPC(u)
				}
				for _, b := range blocks {
					an, err := evidence.AnchorFrom(ctx, rpcs, b.ChainID, b.Number)
					if err != nil {
						return fail(errOut, err)
					}
					in.Anchors = append(in.Anchors, an)
				}
			}
			for _, p := range trustKeys {
				k, err := readKey(p)
				if err != nil {
					fmt.Fprintln(errOut, "error:", err)
					return 2
				}
				k.Secret = ""
				in.TrustKeys = append(in.TrustKeys, k)
			}
			for _, p := range tsaCerts {
				b, err := os.ReadFile(p)
				if err != nil {
					fmt.Fprintln(errOut, "error:", err)
					return 2
				}
				in.TSACerts = append(in.TSACerts, b)
			}
			for _, f := range files {
				name, p, ok := strings.Cut(f, "=")
				if !ok {
					fmt.Fprintln(errOut, "error: -file expects name=path")
					return 2
				}
				b, err := os.ReadFile(p)
				if err != nil {
					fmt.Fprintln(errOut, "error:", err)
					return 2
				}
				in.Files[name] = b
			}
			eng, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer eng.Close(ctx)
			r, err := eng.Verify(ctx, in)
			if err != nil {
				return fail(errOut, err)
			}
			if *asJSON {
				_ = printJSON(out, r)
			} else {
				for _, c := range r.Checks {
					fmt.Fprintf(out, "%-4s  %-18s %-24s %s\n", strings.ToUpper(c.Status), c.Check, shorten(c.Subject), c.Detail)
				}
				verdict := "INVALID"
				if r.Valid {
					verdict = "VALID"
				}
				fmt.Fprintf(out, "\n%s: anchored=%v signed=%v timestamped=%v facts=%d inferences=%d observed_claims=%d\n", verdict, r.Anchored, r.Signed, r.Timestamped, r.Facts, r.Inferences, r.ObservedClaims)
			}
			if !r.Valid {
				return 1
			}
			return 0
		}},
		"sign": {usage: "bundle.json -key k.json -actor NAME", run: bundleOp("sign", func(eng *evidence.Engine, b evidence.Bundle, fs flagVals) (evidence.Bundle, error) {
			k, err := readKey(fs.key)
			if err != nil {
				return nil, err
			}
			return eng.Sign(ctx, b, k, fs.actor)
		})},
		"custody": {usage: "bundle.json -action transferred|accessed|exported|verified -actor NAME [-note N] [-key k.json]", run: bundleOp("custody", func(eng *evidence.Engine, b evidence.Bundle, fs flagVals) (evidence.Bundle, error) {
			var kp *evidence.KeyFile
			if fs.key != "" {
				k, err := readKey(fs.key)
				if err != nil {
					return nil, err
				}
				kp = &k
			}
			return eng.Custody(ctx, b, fs.actor, fs.action, fs.note, kp)
		})},
		"digest": {usage: "bundle.json", run: func(args []string, out, errOut io.Writer) int {
			return withBundle(ctx, args, errOut, func(eng *evidence.Engine, b evidence.Bundle) error {
				d, err := eng.Digest(ctx, b)
				fmt.Fprintln(out, d)
				return err
			})
		}},
		"export-case": {usage: "bundle.json  (CASE/UCO JSON-LD to stdout)", run: func(args []string, out, errOut io.Writer) int {
			return withBundle(ctx, args, errOut, func(eng *evidence.Engine, b evidence.Bundle) error {
				doc, err := eng.ExportCASE(ctx, b)
				if err == nil {
					_, err = out.Write(append(indent(doc), '\n'))
				}
				return err
			})
		}},
		"keygen": {usage: "-o key.json [-alg ed25519|ecdsa-p256-sha256]  (writes key.json 0600 and key.pub.json)", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("keygen", errOut)
			alg := fs.String("alg", "ed25519", "algorithm")
			o := fs.String("o", "", "output key file")
			if fs.Parse(args) != nil || *o == "" {
				fmt.Fprintln(errOut, "usage: ceg evidence keygen -o key.json")
				return 2
			}
			eng, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer eng.Close(ctx)
			seed := make([]byte, 32)
			if _, err := rand.Read(seed); err != nil {
				return fail(errOut, err)
			}
			k, err := eng.Keygen(ctx, *alg, base64.RawURLEncoding.EncodeToString(seed))
			if err != nil {
				return fail(errOut, err)
			}
			kb, _ := json.MarshalIndent(k, "", "  ")
			if err := writeFile(*o, append(kb, '\n'), true); err != nil {
				return fail(errOut, err)
			}
			k.Secret = ""
			pb, _ := json.MarshalIndent(k, "", "  ")
			pub := strings.TrimSuffix(*o, filepath.Ext(*o)) + ".pub.json"
			if err := writeFile(pub, append(pb, '\n'), false); err != nil {
				return fail(errOut, err)
			}
			fmt.Fprintf(out, "kid %s\nprivate %s (0600)\npublic  %s\n", k.Kid, *o, pub)
			return 0
		}},
	}
	return dispatch("evidence", subs, []string{"collect", "verify", "sign", "custody", "digest", "export-case", "keygen"}, args, out, errOut)
}

func toProv(p t.SourceProvenance) evidence.Provenance {
	out := evidence.Provenance{Provider: p.Provider, Method: p.Method, RetrievedAt: p.RetrievedAt, CreditCost: p.CreditCost, CreditRemaining: p.CreditRemaining}
	if p.RequestID != nil {
		out.RequestID = *p.RequestID
	}
	if p.ResponseSHA256 != nil {
		out.ResponseSHA256 = *p.ResponseSHA256
	}
	return out
}

type flagVals struct{ key, actor, action, note string }

func bundleOp(name string, op func(*evidence.Engine, evidence.Bundle, flagVals) (evidence.Bundle, error)) func([]string, io.Writer, io.Writer) int {
	return func(args []string, out, errOut io.Writer) int {
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(errOut, "usage: ceg evidence %s bundle.json [flags]\n", name)
			return 2
		}
		fs := newFlags(name, errOut)
		var v flagVals
		fs.StringVar(&v.key, "key", "", "key file")
		fs.StringVar(&v.actor, "actor", "", "actor name")
		fs.StringVar(&v.action, "action", "", "custody action")
		fs.StringVar(&v.note, "note", "", "note")
		if fs.Parse(args[1:]) != nil || v.actor == "" {
			fmt.Fprintf(errOut, "ceg evidence %s: -actor is required\n", name)
			return 2
		}
		raw, err := os.ReadFile(args[0])
		if err != nil {
			return fail(errOut, err)
		}
		eng, err := evidence.New(context.Background())
		if err != nil {
			return fail(errOut, err)
		}
		defer eng.Close(context.Background())
		b, err := op(eng, raw, v)
		if err != nil {
			return fail(errOut, err)
		}
		if err := writeFile(args[0], append(indent(b), '\n'), false); err != nil {
			return fail(errOut, err)
		}
		return 0
	}
}

func withBundle(ctx context.Context, args []string, errOut io.Writer, f func(*evidence.Engine, evidence.Bundle) error) int {
	if len(args) != 1 {
		fmt.Fprintln(errOut, "expected one bundle path")
		return 2
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return fail(errOut, err)
	}
	eng, err := evidence.New(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer eng.Close(ctx)
	if err := f(eng, raw); err != nil {
		return fail(errOut, err)
	}
	return 0
}

type blockRef struct {
	ChainID uint64
	Number  uint64
}

func bundleBlocks(raw []byte) ([]blockRef, error) {
	var b struct {
		Items []struct {
			Type    string `json:"type"`
			ChainID uint64 `json:"chain_id"`
			Number  uint64 `json:"number"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	var out []blockRef
	for _, it := range b.Items {
		if it.Type == "block_header" {
			out = append(out, blockRef{it.ChainID, it.Number})
		}
	}
	return out, nil
}

// indent pretty-prints JSON without re-encoding values (keeps the core's exact output).
func indent(b []byte) []byte {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") != nil {
		return b
	}
	return buf.Bytes()
}

func shorten(s string) string {
	if len(s) <= 24 {
		return s
	}
	return s[:13] + "…" + s[len(s)-8:]
}
