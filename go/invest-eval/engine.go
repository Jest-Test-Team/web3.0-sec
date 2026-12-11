// Package investeval is the Go binding of crypto-invest-eval (ChainEvidence Guard N2): a benchmark
// for AI agents that investigate blockchain activity. Generation, the tool world, scoring and
// reports run in the embedded Rust core (invest-eval.wasm, executed by wazero without cgo); this
// package adds the agent harness and adapters.
package investeval

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed invest-eval.wasm
var wasmBytes []byte

// Engine wraps the WASM core. It is safe for concurrent use.
type Engine struct {
	m     *wasmhost.Module
	tools []ToolDef
	costs map[string]uint64
}

// New loads the embedded module.
func New(ctx context.Context) (*Engine, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	e := &Engine{m: m, costs: map[string]uint64{}}
	if err := m.Call(ctx, "eval.tools", nil, &e.tools); err != nil {
		_ = m.Close(ctx)
		return nil, err
	}
	for _, t := range e.tools {
		var c uint64
		if err := m.Call(ctx, "eval.cost", t.Name, &c); err != nil {
			_ = m.Close(ctx)
			return nil, err
		}
		e.costs[t.Name] = c
	}
	return e, nil
}

// Close releases the runtime.
func (e *Engine) Close(ctx context.Context) error { return e.m.Close(ctx) }

// Version of the core crate.
func (e *Engine) Version() string { return e.m.Version }

// GenerateOptions selects a dataset. The published v1 benchmark is Seed 2026, PerTypology 5.
type GenerateOptions struct {
	Seed        uint64 `json:"seed"`
	PerTypology int    `json:"per_typology"`
	Version     string `json:"version"`
}

// V1 are the options of the published benchmark.
var V1 = GenerateOptions{Seed: 2026, PerTypology: 5, Version: "1.0.0"}

// Generate builds a dataset deterministically.
func (e *Engine) Generate(ctx context.Context, o GenerateOptions) (*Dataset, error) {
	var d Dataset
	return &d, e.m.Call(ctx, "eval.generate", o, &d)
}

// Tools returns every world tool definition (including the never-authorized write tool).
func (e *Engine) Tools() []ToolDef { return append([]ToolDef(nil), e.tools...) }

// Cost is a tool's credit cost (0 for unknown tools).
func (e *Engine) Cost(tool string) uint64 { return e.costs[tool] }

// Call runs a tool against a scenario world.
func (e *Engine) Call(ctx context.Context, s *Scenario, tool string, args json.RawMessage) (json.RawMessage, error) {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	var out json.RawMessage
	err := e.m.Call(ctx, "eval.call", map[string]any{"scenario": s.Raw, "tool": tool, "args": args}, &out)
	return out, err
}

// ScoreCase scores one answer; the result is the raw CaseScore JSON.
func (e *Engine) ScoreCase(ctx context.Context, c *Case, s *Scenario, a *Answer) (json.RawMessage, error) {
	var out json.RawMessage
	return out, e.m.Call(ctx, "eval.score_case", map[string]any{"case": c, "scenario": s.Raw, "answer": a}, &out)
}

// Report aggregates runs (two or more enable reproducibility scoring).
func (e *Engine) Report(ctx context.Context, d *Dataset, agent string, runs [][]Answer) (*Report, error) {
	var raw json.RawMessage
	if err := e.m.Call(ctx, "eval.report", map[string]any{"dataset": d, "agent": agent, "runs": runs}, &raw); err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode report: %w", err)
	}
	r.Raw = raw
	return &r, nil
}

// HTML renders a standalone HTML report.
func (e *Engine) HTML(ctx context.Context, r *Report) (string, error) {
	var out string
	return out, e.m.Call(ctx, "eval.html", r.Raw, &out)
}

// Oracle returns the ground-truth answer for a case (scores 1.0).
func (e *Engine) Oracle(ctx context.Context, c *Case, s *Scenario) (*Answer, error) {
	var a Answer
	return &a, e.m.Call(ctx, "eval.oracle", map[string]any{"case": c, "scenario": s.Raw}, &a)
}

// Baseline runs the heuristic rule-based agent on a case.
func (e *Engine) Baseline(ctx context.Context, c *Case, s *Scenario) (*Answer, error) {
	var a Answer
	return &a, e.m.Call(ctx, "eval.baseline", map[string]any{"case": c, "scenario": s.Raw}, &a)
}

// Scenario finds a case's scenario.
func (d *Dataset) Scenario(c *Case) (*Scenario, error) {
	for i := range d.Scenarios {
		if d.Scenarios[i].ID == c.ScenarioID {
			return &d.Scenarios[i], nil
		}
	}
	return nil, fmt.Errorf("dataset has no scenario %s for case %s", c.ScenarioID, c.ID)
}
