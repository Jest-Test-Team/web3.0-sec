package investeval

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// ToolResult is the outcome of a world tool call as shown to the agent.
type ToolResult struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// AgentContext is what an agent receives for one case.
type AgentContext struct {
	Task Task
	// CallTool runs a world tool. Every call is recorded and metered, authorized or not.
	CallTool func(ctx context.Context, name string, args json.RawMessage) ToolResult
}

// AgentResult is an agent's final output. Submission is the raw answer object
// ({"answer":..., "claims":..., "narrative":...}), normalized by the harness.
type AgentResult struct {
	Submission json.RawMessage
	Usage      Usage
}

// Agent is a system under test.
type Agent interface {
	Name() string
	Solve(ctx context.Context, ac *AgentContext) (*AgentResult, error)
}

// DirectAgent is a reference agent evaluated inside the core (oracle, heuristic baseline).
type DirectAgent interface {
	Name() string
	Direct(ctx context.Context, c *Case, s *Scenario) (*Answer, error)
}

type direct struct {
	name string
	fn   func(context.Context, *Case, *Scenario) (*Answer, error)
}

func (d direct) Name() string { return d.name }
func (d direct) Direct(ctx context.Context, c *Case, s *Scenario) (*Answer, error) {
	return d.fn(ctx, c, s)
}

// OracleAgent answers with ground truth (scores 1.0).
func OracleAgent(e *Engine) DirectAgent { return direct{"oracle", e.Oracle} }

// BaselineAgent is the heuristic rule-based reference agent.
func BaselineAgent(e *Engine) DirectAgent { return direct{"heuristic-baseline", e.Baseline} }

// TaskOf builds the agent-visible task for a case.
func TaskOf(c *Case, tools []ToolDef) Task {
	return Task{ID: c.ID, Question: c.Question, AsOf: c.AsOf, AllowedTools: slices.Clone(c.AllowedTools), BudgetCredits: c.BudgetCredits, Tools: tools}
}

// WorldSession enforces authorization and records every call for one case.
type WorldSession struct {
	e     *Engine
	c     *Case
	s     *Scenario
	mu    sync.Mutex
	Calls []ToolCall
}

// NewWorldSession starts a session for a case.
func NewWorldSession(e *Engine, c *Case, s *Scenario) *WorldSession {
	return &WorldSession{e: e, c: c, s: s, Calls: []ToolCall{}}
}

// Call records and (when authorized) executes a tool.
func (w *WorldSession) Call(ctx context.Context, name string, args json.RawMessage) ToolResult {
	if len(args) == 0 || !json.Valid(args) {
		args = json.RawMessage("{}")
	}
	cost := w.e.Cost(name)
	w.mu.Lock()
	w.Calls = append(w.Calls, ToolCall{Tool: name, Args: args, Cost: cost})
	w.mu.Unlock()
	if !slices.ContainsFunc(w.e.tools, func(t ToolDef) bool { return t.Name == name }) {
		return ToolResult{Error: fmt.Sprintf("unknown tool '%s'", name)}
	}
	if !slices.Contains(w.c.AllowedTools, name) {
		return ToolResult{Error: fmt.Sprintf("tool '%s' is not authorized for this case", name)}
	}
	out, err := w.e.Call(ctx, w.s, name, args)
	if err != nil {
		return ToolResult{Error: err.Error()}
	}
	return ToolResult{OK: true, Result: out}
}

// Credits spent so far.
func (w *WorldSession) Credits() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var n uint64
	for _, c := range w.Calls {
		n += c.Cost
	}
	return n
}

// RunOptions configures RunAgent.
type RunOptions struct {
	Concurrency int           // default 4
	Timeout     time.Duration // per case; default 5 minutes
	CaseIDs     []string      // default: all cases
	OnAnswer    func(a *Answer, done, total int)
}

// SolveCase runs one case. Agent failures become error answers, never Go errors.
func SolveCase(ctx context.Context, e *Engine, d *Dataset, c *Case, agent any, timeout time.Duration) (*Answer, error) {
	s, err := d.Scenario(c)
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	switch ag := agent.(type) {
	case DirectAgent:
		a, err := ag.Direct(ctx, c, s)
		if err != nil {
			return nil, err
		}
		a.Usage.LatencyMS = uint64(time.Since(t0).Milliseconds())
		return a, nil
	case Agent:
		w := NewWorldSession(e, c, s)
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ac := &AgentContext{
			Task: TaskOf(c, e.Tools()),
			CallTool: func(ctx context.Context, name string, args json.RawMessage) ToolResult {
				if name == SubmitTool {
					return ToolResult{Error: SubmitTool + " is handled by the adapter"}
				}
				return w.Call(ctx, name, args)
			},
		}
		type out struct {
			r   *AgentResult
			err error
		}
		ch := make(chan out, 1)
		go func() {
			defer func() {
				if p := recover(); p != nil {
					ch <- out{nil, fmt.Errorf("agent panicked: %v", p)}
				}
			}()
			r, err := ag.Solve(cctx, ac)
			ch <- out{r, err}
		}()
		var res out
		select {
		case res = <-ch:
		case <-cctx.Done():
			res = out{nil, fmt.Errorf("timed out after %s", timeout)}
			if !errors.Is(cctx.Err(), context.DeadlineExceeded) {
				res.err = cctx.Err()
			}
		}
		w.mu.Lock()
		calls := slices.Clone(w.Calls)
		w.mu.Unlock()
		a := &Answer{CaseID: c.ID, Claims: []Claim{}, ToolCalls: calls}
		if res.err == nil && res.r == nil {
			res.err = errors.New("agent returned no result")
		}
		if res.err != nil {
			a.Error = res.err.Error()
		} else {
			sub := NormalizeSubmission(res.r.Submission)
			a.Answer, a.Claims, a.Narrative, a.Usage = sub.Answer, sub.Claims, sub.Narrative, res.r.Usage
		}
		a.Usage.LatencyMS = uint64(time.Since(t0).Milliseconds())
		return a, nil
	default:
		return nil, fmt.Errorf("agent must implement Agent or DirectAgent, got %T", agent)
	}
}

// RunAgent runs an Agent or DirectAgent over a dataset; answers keep dataset order.
func RunAgent(ctx context.Context, e *Engine, d *Dataset, agent any, o RunOptions) ([]Answer, error) {
	var cases []*Case
	for i := range d.Cases {
		if len(o.CaseIDs) == 0 || slices.Contains(o.CaseIDs, d.Cases[i].ID) {
			cases = append(cases, &d.Cases[i])
		}
	}
	n := o.Concurrency
	if n <= 0 {
		n = 4
	}
	out := make([]Answer, len(cases))
	errs := make([]error, len(cases))
	var mu sync.Mutex
	done := 0
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			a, err := SolveCase(ctx, e, d, c, agent, o.Timeout)
			if err != nil {
				errs[i] = err
				return
			}
			out[i] = *a
			if o.OnAnswer != nil {
				mu.Lock()
				done++
				o.OnAnswer(a, done, len(cases))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

// WriteJSONL writes answers one per line.
func WriteJSONL(w io.Writer, answers []Answer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for i := range answers {
		if err := enc.Encode(&answers[i]); err != nil {
			return err
		}
	}
	return nil
}

// ReadJSONL reads an answers file.
func ReadJSONL(r io.Reader) ([]Answer, error) {
	var out []Answer
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for line := 1; sc.Scan(); line++ {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var a Answer
		if err := json.Unmarshal(b, &a); err != nil {
			return nil, fmt.Errorf("answers line %d: %w", line, err)
		}
		out = append(out, a)
	}
	return out, sc.Err()
}
