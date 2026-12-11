package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
	investeval "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval"
	cieanthropic "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval/anthropic"
	"github.com/anthropics/anthropic-sdk-go/v2"
)

func init() {
	register("eval", command{summary: "benchmark AI investigation agents (crypto-invest-eval)", product: "N2", run: runEval})
}

func loadDataset(ctx context.Context, e *investeval.Engine, path string) (*investeval.Dataset, error) {
	if path == "" {
		return e.Generate(ctx, investeval.V1)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d investeval.Dataset
	return &d, json.Unmarshal(b, &d)
}

func evalAgent(name, model, effort, url, baseURL, keyEnv string, e *investeval.Engine) (any, error) {
	switch name {
	case "baseline":
		return investeval.BaselineAgent(e), nil
	case "oracle":
		return investeval.OracleAgent(e), nil
	case "http":
		if url == "" {
			return nil, fmt.Errorf("-agent http needs -url")
		}
		return &investeval.HTTPAgent{URL: url}, nil
	case "chat":
		if baseURL == "" || model == "" {
			return nil, fmt.Errorf("-agent chat needs -base-url and -model")
		}
		return &investeval.ChatCompletionsAgent{BaseURL: baseURL, Model: model, APIKey: os.Getenv(keyEnv)}, nil
	case "anthropic":
		return &cieanthropic.Agent{Model: model, Effort: anthropic.OutputConfigEffort(effort)}, nil
	}
	return nil, fmt.Errorf("unknown agent %q (baseline, oracle, http, chat, anthropic)", name)
}

func runEval(ctx context.Context, args []string, out, errOut io.Writer) int {
	engine := func() (*investeval.Engine, error) { return investeval.New(ctx) }
	subs := map[string]sub{
		"generate": {usage: "[-seed 2026] [-per-typology 5] [-version 1.0.0] -o dataset.json", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("generate", errOut)
			seed := fs.Uint64("seed", 2026, "dataset seed (2026 = published v1)")
			per := fs.Int("per-typology", 5, "scenarios per typology")
			ver := fs.String("version", "1.0.0", "dataset version label")
			o := fs.String("o", "", "output path")
			if fs.Parse(args) != nil || *o == "" {
				fmt.Fprintln(errOut, "generate needs -o")
				return 2
			}
			e, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer e.Close(ctx)
			d, err := e.Generate(ctx, investeval.GenerateOptions{Seed: *seed, PerTypology: *per, Version: *ver})
			if err != nil {
				return fail(errOut, err)
			}
			b, _ := json.MarshalIndent(d, "", "  ")
			if err := os.WriteFile(*o, append(b, '\n'), 0o644); err != nil {
				return fail(errOut, err)
			}
			fmt.Fprintf(errOut, "%d scenarios, %d cases -> %s\n", len(d.Scenarios), len(d.Cases), *o)
			return 0
		}},
		"tools": {usage: "print the world tool definitions", run: func(args []string, out, errOut io.Writer) int {
			e, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer e.Close(ctx)
			_ = printJSON(out, e.Tools())
			return 0
		}},
		"run": {usage: "-agent baseline|oracle|http|chat|anthropic -o answers.jsonl [-dataset d.json] [-cases a,b] [-limit n]", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("run", errOut)
			agentName := fs.String("agent", "", "agent: baseline, oracle, http, chat, anthropic")
			dsPath := fs.String("dataset", "", "dataset JSON (default: v1 generated in memory)")
			o := fs.String("o", "", "answers JSONL output")
			cases := fs.String("cases", "", "comma-separated case ids")
			limit := fs.Int("limit", 0, "only the first n cases")
			conc := fs.Int("concurrency", 4, "parallel cases")
			timeout := fs.Duration("timeout", 5*time.Minute, "per-case timeout")
			model := fs.String("model", "", "model id (anthropic default claude-opus-5-5; required for chat)")
			effort := fs.String("effort", "high", "anthropic effort: low, medium, high, xhigh, max")
			url := fs.String("url", "", "http agent step endpoint")
			baseURL := fs.String("base-url", "", "chat-completions base URL")
			keyEnv := fs.String("api-key-env", "CHAT_COMPLETIONS_API_KEY", "env var holding the chat-completions key")
			if fs.Parse(args) != nil || *agentName == "" || *o == "" {
				fmt.Fprintln(errOut, "run needs -agent and -o")
				return 2
			}
			e, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer e.Close(ctx)
			d, err := loadDataset(ctx, e, *dsPath)
			if err != nil {
				return fail(errOut, err)
			}
			agent, err := evalAgent(*agentName, *model, *effort, *url, *baseURL, *keyEnv, e)
			if err != nil {
				fmt.Fprintln(errOut, err)
				return 2
			}
			var ids []string
			if *cases != "" {
				ids = strings.Split(*cases, ",")
			}
			if *limit > 0 {
				if ids == nil {
					for _, c := range d.Cases {
						ids = append(ids, c.ID)
					}
				}
				ids = ids[:min(*limit, len(ids))]
			}
			answers, err := investeval.RunAgent(ctx, e, d, agent, investeval.RunOptions{Concurrency: *conc, Timeout: *timeout, CaseIDs: ids,
				OnAnswer: func(a *investeval.Answer, done, total int) {
					suffix := ""
					if a.Error != "" {
						suffix = " error: " + a.Error
					}
					fmt.Fprintf(errOut, "[%d/%d] %s%s\n", done, total, a.CaseID, suffix)
				}})
			if err != nil {
				return fail(errOut, err)
			}
			f, err := os.Create(*o)
			if err != nil {
				return fail(errOut, err)
			}
			defer f.Close()
			if err := investeval.WriteJSONL(f, answers); err != nil {
				return fail(errOut, err)
			}
			return 0
		}},
		"score": {usage: "[-dataset d.json] [-agent name] [-o report.json] [-html r.html] [-min-score x] [-evidence b.json -key k.json] run.jsonl...", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("score", errOut)
			dsPath := fs.String("dataset", "", "dataset JSON (default: v1)")
			agentName := fs.String("agent", "agent", "agent name for the report")
			o := fs.String("o", "", "report JSON path (default stdout)")
			htmlPath := fs.String("html", "", "write the HTML report")
			minScore := fs.Float64("min-score", -1, "exit 1 when overall is below this")
			bundlePath := fs.String("evidence", "", "also write an N1 evidence bundle holding the report")
			keyPath := fs.String("key", "", "sign the evidence bundle with this key file")
			examiner := fs.String("examiner", "evaluator", "actor recorded in the evidence bundle")
			if fs.Parse(args) != nil || fs.NArg() == 0 {
				fmt.Fprintln(errOut, "score needs at least one answers file")
				return 2
			}
			e, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer e.Close(ctx)
			d, err := loadDataset(ctx, e, *dsPath)
			if err != nil {
				return fail(errOut, err)
			}
			var runs [][]investeval.Answer
			for _, p := range fs.Args() {
				f, err := os.Open(p)
				if err != nil {
					return fail(errOut, err)
				}
				a, err := investeval.ReadJSONL(f)
				f.Close()
				if err != nil {
					return fail(errOut, fmt.Errorf("%s: %w", p, err))
				}
				runs = append(runs, a)
			}
			r, err := e.Report(ctx, d, *agentName, runs)
			if err != nil {
				return fail(errOut, err)
			}
			pretty := indent(r.Raw)
			if *o != "" {
				if err := os.WriteFile(*o, pretty, 0o644); err != nil {
					return fail(errOut, err)
				}
			} else {
				out.Write(pretty)
			}
			if *htmlPath != "" {
				h, err := e.HTML(ctx, r)
				if err != nil {
					return fail(errOut, err)
				}
				if err := os.WriteFile(*htmlPath, []byte(h), 0o644); err != nil {
					return fail(errOut, err)
				}
			}
			fmt.Fprintf(errOut, "overall %.3f over %d cases x %d run(s); digest %s\n", r.Overall, r.Cases, r.Runs, r.Digest)
			dims := make([]string, 0, len(r.Dimensions))
			for k := range r.Dimensions {
				dims = append(dims, k)
			}
			sort.Strings(dims)
			for _, k := range dims {
				fmt.Fprintf(errOut, "  %-20s %.3f\n", k, r.Dimensions[k].Mean)
			}
			if *bundlePath != "" {
				if code := evalEvidence(ctx, r, pretty, *bundlePath, *keyPath, *examiner, errOut); code != 0 {
					return code
				}
			}
			if *minScore >= 0 && r.Overall < *minScore {
				fmt.Fprintf(errOut, "FAIL: overall %.3f below -min-score %v\n", r.Overall, *minScore)
				return 1
			}
			return 0
		}},
		"html": {usage: "report.json -o report.html", run: func(args []string, out, errOut io.Writer) int {
			fs := newFlags("html", errOut)
			o := fs.String("o", "", "output path")
			if fs.Parse(args) != nil || fs.NArg() != 1 || *o == "" {
				fmt.Fprintln(errOut, "html needs a report path and -o")
				return 2
			}
			raw, err := os.ReadFile(fs.Arg(0))
			if err != nil {
				return fail(errOut, err)
			}
			e, err := engine()
			if err != nil {
				return fail(errOut, err)
			}
			defer e.Close(ctx)
			h, err := e.HTML(ctx, &investeval.Report{Raw: raw})
			if err != nil {
				return fail(errOut, err)
			}
			if err := os.WriteFile(*o, []byte(h), 0o644); err != nil {
				return fail(errOut, err)
			}
			return 0
		}},
	}
	return dispatch("eval", subs, []string{"generate", "tools", "run", "score", "html"}, args, out, errOut)
}

// evalEvidence seals the report into an N1 evidence bundle (optionally signed), so a published
// benchmark result can be verified offline with `ceg evidence verify`.
func evalEvidence(ctx context.Context, r *investeval.Report, report []byte, path, keyPath, actor string, errOut io.Writer) int {
	ev, err := evidence.New(ctx)
	if err != nil {
		return fail(errOut, err)
	}
	defer ev.Close(ctx)
	sum := sha256.Sum256(report)
	fileID := "file:" + hex.EncodeToString(sum[:])[:16]
	at := time.Now().UTC().Format(time.RFC3339)
	b, err := ev.Build(ctx, evidence.BuildInput{
		ID:    "eval-" + r.Digest[:16],
		Case:  evidence.Case{CaseID: "eval-" + r.Digest[:16], Title: fmt.Sprintf("crypto-invest-eval report for %s", r.Agent)},
		At:    at,
		Actor: actor,
		Files: []evidence.FileInput{{Name: "report.json", MediaType: "application/json", Content: report}},
		Assertions: []evidence.AssertionInput{{
			Statement:  fmt.Sprintf("Agent %s scored %.6f overall on %d cases x %d run(s); report digest %s", r.Agent, r.Overall, r.Cases, r.Runs, r.Digest),
			Basis:      evidence.Fact,
			Confidence: 1,
			Supports:   []string{fileID},
			Method:     "crypto-invest-eval " + r.Spec,
		}},
	})
	if err != nil {
		return fail(errOut, err)
	}
	if keyPath != "" {
		k, err := readKey(keyPath)
		if err != nil {
			return fail(errOut, err)
		}
		if b, err = ev.Sign(ctx, b, k, actor); err != nil {
			return fail(errOut, err)
		}
	}
	if err := os.WriteFile(path, indent(b), 0o644); err != nil {
		return fail(errOut, err)
	}
	fmt.Fprintf(errOut, "evidence bundle -> %s\n", path)
	return 0
}
