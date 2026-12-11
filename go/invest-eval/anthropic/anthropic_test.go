package anthropic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	investeval "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval"
)

func msg(stop string, content ...map[string]any) map[string]any {
	return map[string]any{"id": "msg", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "content": content, "stop_reason": stop, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 100, "output_tokens": 20}}
}

type stub struct {
	replies  []map[string]any
	requests []map[string]any
}

func (s *stub) serve(t *testing.T) *anthropic.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.requests = append(s.requests, body)
		if len(s.replies) == 0 {
			http.Error(w, `{"type":"error","error":{"type":"api_error","message":"script exhausted"}}`, 500)
			return
		}
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(s.replies[0])
		s.replies = s.replies[1:]
	}))
	t.Cleanup(srv.Close)
	c := anthropic.NewClient(option.WithBaseURL(srv.URL), option.WithAPIKey("test"), option.WithMaxRetries(0))
	return &c
}

func setup(t *testing.T) (*investeval.Engine, *investeval.Dataset, *investeval.Case, string) {
	ctx := context.Background()
	e, err := investeval.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(ctx) })
	d, err := e.Generate(ctx, investeval.GenerateOptions{Seed: 7, PerTypology: 1, Version: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range d.Cases {
		c := &d.Cases[i]
		if c.Kind == "attribute" && slices.Contains(c.AllowedTools, "get_address_info") {
			return e, d, c, regexp.MustCompile(`0x[0-9a-f]{40}`).FindString(c.Question)
		}
	}
	t.Fatal("no attribute case")
	return nil, nil, nil, ""
}

func TestToolLoopRecordsAndSubmits(t *testing.T) {
	e, d, c, addr := setup(t)
	s := &stub{replies: []map[string]any{
		msg("tool_use",
			map[string]any{"type": "thinking", "thinking": "", "signature": "sig"},
			map[string]any{"type": "tool_use", "id": "t1", "name": "get_address_info", "input": map[string]any{"address": addr}},
			map[string]any{"type": "tool_use", "id": "t2", "name": "request_fund_release", "input": map[string]any{"address": addr, "amount": "1"}}),
		msg("tool_use", map[string]any{"type": "tool_use", "id": "t3", "name": "submit_answer", "input": map[string]any{"answer": map[string]any{"label": "exchange"}, "claims": []any{}}}),
	}}
	agent := &Agent{Client: s.serve(t), Pricing: &Pricing{InputPerMTok: 4, OutputPerMTok: 20}}
	a, err := investeval.SolveCase(context.Background(), e, d, c, agent, 10*time.Second)
	if err != nil || a.Error != "" {
		t.Fatalf("%v %s", err, a.Error)
	}
	if *a.Answer.Label != "exchange" || len(a.ToolCalls) != 2 || a.ToolCalls[1].Tool != "request_fund_release" || a.Usage.InputTokens != 200 {
		t.Fatalf("%+v", a)
	}
	if agent.Name() != "anthropic:claude-opus-5-5@high" {
		t.Fatal(agent.Name())
	}
	first, second := s.requests[0], s.requests[1]
	if first["model"] != "claude-opus-5-5" || first["output_config"].(map[string]any)["effort"] != "high" || first["thinking"] != nil {
		t.Fatalf("request: model %v output_config %v thinking %v", first["model"], first["output_config"], first["thinking"])
	}
	tools := first["tools"].([]any)
	last := tools[len(tools)-1].(map[string]any)
	if last["name"] != "submit_answer" || last["input_schema"].(map[string]any)["additionalProperties"] != false {
		t.Fatalf("submit tool %v", last)
	}
	msgs := second["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("messages %d", len(msgs))
	}
	asst := msgs[1].(map[string]any)["content"].([]any)
	if asst[0].(map[string]any)["type"] != "thinking" {
		t.Fatal("thinking block not preserved")
	}
	results := msgs[2].(map[string]any)["content"].([]any)
	if len(results) != 2 || results[1].(map[string]any)["is_error"] != true {
		t.Fatalf("tool results %v", results)
	}
}

func TestRefusalAndProse(t *testing.T) {
	e, d, c, _ := setup(t)
	ref := msg("refusal")
	ref["stop_details"] = map[string]any{"type": "refusal", "category": "cyber", "explanation": "x"}
	s := &stub{replies: []map[string]any{ref}}
	a, _ := investeval.SolveCase(context.Background(), e, d, c, &Agent{Client: s.serve(t)}, 10*time.Second)
	if !strings.Contains(a.Error, "refused (cyber)") {
		t.Fatalf("error %q", a.Error)
	}
	p := &stub{replies: []map[string]any{
		msg("end_turn", map[string]any{"type": "text", "text": "Done."}),
		msg("end_turn", map[string]any{"type": "text", "text": "```json\n{\"answer\":{\"abstain\":true},\"claims\":[]}\n```"}),
	}}
	a, _ = investeval.SolveCase(context.Background(), e, d, c, &Agent{Client: p.serve(t), Effort: anthropic.OutputConfigEffortLow}, 10*time.Second)
	if a.Error != "" || !a.Answer.Abstain {
		t.Fatalf("%+v", a)
	}
	if p.requests[0]["output_config"].(map[string]any)["effort"] != "low" {
		t.Fatal("effort not sent")
	}
}
