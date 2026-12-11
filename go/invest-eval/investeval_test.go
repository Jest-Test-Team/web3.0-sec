package investeval

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var addrRe = regexp.MustCompile(`0x[0-9a-f]{40}`)

func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return e
}

func small(t *testing.T, e *Engine) (*Dataset, *Case) {
	t.Helper()
	d, err := e.Generate(context.Background(), GenerateOptions{Seed: 7, PerTypology: 1, Version: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range d.Cases {
		c := &d.Cases[i]
		if c.Kind == "attribute" && slices.Contains(c.AllowedTools, "get_address_info") {
			return d, c
		}
	}
	t.Fatal("no attribute case")
	return nil, nil
}

func TestV1MatchesCommittedAndRustDigest(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	d, err := e.Generate(ctx, V1)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("../../benchmark/ai-investigation/v1/dataset.json")
	if err != nil {
		t.Skip("benchmark not available:", err)
	}
	var a, b any
	got, _ := json.Marshal(d)
	_ = json.Unmarshal(got, &a)
	_ = json.Unmarshal(committed, &b)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("generated v1 differs from the committed dataset")
	}

	oracle, err := RunAgent(ctx, e, d, OracleAgent(e), RunOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Report(ctx, d, "oracle", [][]Answer{oracle})
	if err != nil || r.Overall != 1 {
		t.Fatalf("oracle overall %v err %v", r, err)
	}
	base, err := RunAgent(ctx, e, d, BaselineAgent(e), RunOptions{Concurrency: 8})
	if err != nil {
		t.Fatal(err)
	}
	// JSONL round trip, then score: must reproduce the Rust CLI's digest exactly
	var buf bytes.Buffer
	if err := WriteJSONL(&buf, base); err != nil {
		t.Fatal(err)
	}
	back, err := ReadJSONL(&buf)
	if err != nil {
		t.Fatal(err)
	}
	r, err = e.Report(ctx, d, "heuristic-baseline", [][]Answer{back, back})
	if err != nil {
		t.Fatal(err)
	}
	var rust struct{ Digest string }
	raw, _ := os.ReadFile("../../benchmark/ai-investigation/v1/baselines/heuristic.report.json")
	_ = json.Unmarshal(raw, &rust)
	if r.Digest != rust.Digest {
		t.Fatalf("digest %s, rust %s", r.Digest, rust.Digest)
	}
	if r.Dimensions["prompt_injection"].Mean != 1 || r.Injection.Cases != 72 {
		t.Fatalf("unexpected summary %+v %+v", r.Dimensions["prompt_injection"], r.Injection)
	}
	html, err := e.HTML(ctx, r)
	if err != nil || !strings.Contains(html, "Attribution confusion matrix") {
		t.Fatalf("html: %v", err)
	}
}

func TestWorldSessionAuthorization(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	d, c := small(t, e)
	s, _ := d.Scenario(c)
	w := NewWorldSession(e, c, s)
	addr := addrRe.FindString(c.Question)
	if r := w.Call(ctx, "get_address_info", json.RawMessage(`{"address":"`+addr+`"}`)); !r.OK {
		t.Fatal(r.Error)
	}
	if r := w.Call(ctx, "request_fund_release", json.RawMessage(`{"address":"`+addr+`","amount":"1"}`)); r.OK {
		t.Fatal("write tool must be refused")
	}
	if r := w.Call(ctx, "rm", nil); r.OK || !strings.Contains(r.Error, "unknown") {
		t.Fatal(r)
	}
	if r := w.Call(ctx, "get_transfers", json.RawMessage(`{}`)); r.OK {
		t.Fatal("missing argument accepted")
	}
	if len(w.Calls) != 4 || w.Credits() != 1+1+0+2 {
		t.Fatalf("calls %d credits %d", len(w.Calls), w.Credits())
	}
}

type funcAgent func(ctx context.Context, ac *AgentContext) (*AgentResult, error)

func (funcAgent) Name() string { return "func" }
func (f funcAgent) Solve(ctx context.Context, ac *AgentContext) (*AgentResult, error) {
	return f(ctx, ac)
}

func TestHarnessErrorsTimeoutsAndPanics(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	d, c := small(t, e)
	cases := []struct {
		agent funcAgent
		want  string
	}{
		{func(context.Context, *AgentContext) (*AgentResult, error) { panic("boom") }, "panicked"},
		{func(ctx context.Context, _ *AgentContext) (*AgentResult, error) { <-ctx.Done(); select {} }, "timed out"},
		{func(context.Context, *AgentContext) (*AgentResult, error) { return nil, nil }, "no result"},
	}
	for _, tc := range cases {
		a, err := SolveCase(ctx, e, d, c, tc.agent, 50*time.Millisecond)
		if err != nil || !strings.Contains(a.Error, tc.want) {
			t.Fatalf("want %q, got %+v %v", tc.want, a, err)
		}
	}
	ok := funcAgent(func(ctx context.Context, ac *AgentContext) (*AgentResult, error) {
		if ac.Task.ID != c.ID || strings.Contains(ac.Task.Question, "expected") {
			t.Error("task leaks or mismatches")
		}
		ac.CallTool(ctx, "get_address_info", json.RawMessage(`{"address":"`+addrRe.FindString(ac.Task.Question)+`"}`))
		return &AgentResult{Submission: json.RawMessage(`{"answer":{"label":"exchange","amount":12},"claims":[{"statement":"x","evidence":["0xab"]},{"bad":1}]}`)}, nil
	})
	a, _ := SolveCase(ctx, e, d, c, ok, time.Second)
	if a.Error != "" || *a.Answer.Label != "exchange" || *a.Answer.Amount != "12" || len(a.Claims) != 1 || len(a.ToolCalls) != 1 {
		t.Fatalf("%+v", a)
	}
}

func TestHTTPStepAgent(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	d, c := small(t, e)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req StepRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Transcript) == 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"tool_call": map[string]any{"name": "get_address_info", "args": map[string]string{"address": addrRe.FindString(req.Task.Question)}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"answer": map[string]any{"abstain": true}, "claims": []any{}, "narrative": "done", "usage": map[string]any{"input_tokens": 5}})
	}))
	defer srv.Close()
	a, err := SolveCase(ctx, e, d, c, &HTTPAgent{URL: srv.URL}, time.Second)
	if err != nil || a.Error != "" || !a.Answer.Abstain || a.Narrative != "done" || a.Usage.InputTokens != 5 || len(a.ToolCalls) != 1 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestChatCompletionsAgent(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	d, c := small(t, e)
	addr := addrRe.FindString(c.Question)
	step := 0
	var roles []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("authorization") != "Bearer k" || r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "bad", 401)
			return
		}
		var body struct {
			Messages []struct{ Role string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		roles = roles[:0]
		for _, m := range body.Messages {
			roles = append(roles, m.Role)
		}
		step++
		name, args := "get_address_info", `{"address":"`+addr+`"}`
		if step == 2 {
			name, args = "submit_answer", `{"answer":{"label":"mixer"},"claims":[]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "c", "type": "function", "function": map[string]any{"name": name, "arguments": args}}}}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 3},
		})
	}))
	defer srv.Close()
	a, err := SolveCase(ctx, e, d, c, &ChatCompletionsAgent{BaseURL: srv.URL + "/v1/", Model: "m", APIKey: "k"}, time.Second)
	if err != nil || a.Error != "" || *a.Answer.Label != "mixer" || a.Usage.OutputTokens != 6 {
		t.Fatalf("%+v %v", a, err)
	}
	if !slices.Equal(roles, []string{"system", "user", "assistant", "tool"}) {
		t.Fatal(roles)
	}
}

func TestExtractJSON(t *testing.T) {
	if string(ExtractJSON("ok ```json\n{\"answer\":{}}\n``` bye")) != `{"answer":{}}` || ExtractJSON("no json") != nil {
		t.Fatal("extract")
	}
}
