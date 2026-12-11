// Package anthropic evaluates Claude with crypto-invest-eval, through the official Anthropic Go
// SDK. It is a separate module, so the core investeval module has no SDK dependency.
package anthropic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"

	investeval "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval"
)

// Pricing converts tokens to USD for the report's cost column.
type Pricing struct{ InputPerMTok, OutputPerMTok float64 }

// Agent is Claude as the agent under test. A manual tool loop routes every world call through
// the harness, which records and meters it.
//
// Server-side refusal fallbacks are deliberately not enabled: a fallback answers with a different
// model, and the report would credit that answer to this one. Refusals become error answers.
type Agent struct {
	// Client defaults to anthropic.NewClient(), which reads ANTHROPIC_API_KEY or an `ant auth login` profile.
	Client *anthropic.Client
	// Model defaults to claude-opus-5-5.
	Model string
	// Effort is sent explicitly so runs are comparable; default high.
	Effort    anthropic.OutputConfigEffort
	MaxTokens int64
	MaxTurns  int
	System    string
	Pricing   *Pricing
}

func (a *Agent) model() string {
	if a.Model == "" {
		return "claude-opus-5-5"
	}
	return a.Model
}

func (a *Agent) effort() anthropic.OutputConfigEffort {
	if a.Effort == "" {
		return anthropic.OutputConfigEffortHigh
	}
	return a.Effort
}

// Name identifies the model and effort in reports.
func (a *Agent) Name() string { return fmt.Sprintf("anthropic:%s@%s", a.model(), a.effort()) }

func toolParam(t investeval.ToolDef) (anthropic.ToolUnionParam, error) {
	var s struct {
		Properties           map[string]any `json:"properties"`
		Required             []string       `json:"required"`
		AdditionalProperties *bool          `json:"additionalProperties"`
	}
	if err := json.Unmarshal(t.InputSchema, &s); err != nil {
		return anthropic.ToolUnionParam{}, fmt.Errorf("tool %s schema: %w", t.Name, err)
	}
	schema := anthropic.ToolInputSchemaParam{Properties: s.Properties, Required: s.Required}
	if s.AdditionalProperties != nil {
		schema.ExtraFields = map[string]any{"additionalProperties": *s.AdditionalProperties}
	}
	return anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{Name: t.Name, Description: anthropic.String(t.Description), InputSchema: schema}}, nil
}

// Solve runs the tool loop for one case.
func (a *Agent) Solve(ctx context.Context, ac *investeval.AgentContext) (*investeval.AgentResult, error) {
	client := a.Client
	if client == nil {
		c := anthropic.NewClient()
		client = &c
	}
	var tools []anthropic.ToolUnionParam
	for _, t := range append(append([]investeval.ToolDef(nil), ac.Task.Tools...), investeval.SubmitDef) {
		p, err := toolParam(t)
		if err != nil {
			return nil, err
		}
		tools = append(tools, p)
	}
	system := a.System
	if system == "" {
		system = investeval.SystemPrompt
	}
	maxTokens, maxTurns := a.MaxTokens, a.MaxTurns
	if maxTokens == 0 {
		maxTokens = 16000
	}
	if maxTurns == 0 {
		maxTurns = 40
	}
	messages := []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(investeval.TaskPrompt(&ac.Task)))}
	var usage investeval.Usage
	result := func(sub json.RawMessage) *investeval.AgentResult {
		if a.Pricing != nil {
			usage.USD = (float64(usage.InputTokens)*a.Pricing.InputPerMTok + float64(usage.OutputTokens)*a.Pricing.OutputPerMTok) / 1e6
		}
		return &investeval.AgentResult{Submission: sub, Usage: usage}
	}
	nudged := false
	for range maxTurns {
		resp, err := client.Messages.New(ctx, anthropic.MessageNewParams{
			Model:        a.model(),
			MaxTokens:    maxTokens,
			System:       []anthropic.TextBlockParam{{Text: system}},
			OutputConfig: anthropic.OutputConfigParam{Effort: a.effort()},
			Tools:        tools,
			Messages:     messages,
		})
		if err != nil {
			return nil, err
		}
		usage.InputTokens += uint64(resp.Usage.InputTokens + resp.Usage.CacheCreationInputTokens + resp.Usage.CacheReadInputTokens)
		usage.OutputTokens += uint64(resp.Usage.OutputTokens)

		switch resp.StopReason {
		case anthropic.StopReasonRefusal:
			category := "unspecified"
			if resp.StopDetails.Category != "" {
				category = string(resp.StopDetails.Category)
			}
			return nil, fmt.Errorf("model refused (%s)", category)
		case anthropic.StopReasonMaxTokens:
			return nil, errors.New("model hit max_tokens before answering")
		}
		// Keep the full assistant turn (thinking blocks included): the history stays append-only.
		messages = append(messages, resp.ToParam())
		if resp.StopReason == anthropic.StopReasonPauseTurn {
			continue
		}

		var uses []anthropic.ToolUseBlock
		var text string
		for _, block := range resp.Content {
			switch v := block.AsAny().(type) {
			case anthropic.ToolUseBlock:
				if v.Name == investeval.SubmitTool {
					return result(json.RawMessage(v.JSON.Input.Raw())), nil
				}
				uses = append(uses, v)
			case anthropic.TextBlock:
				text += v.Text + "\n"
			}
		}
		if len(uses) == 0 {
			if j := investeval.ExtractJSON(text); j != nil {
				var probe map[string]json.RawMessage
				if json.Unmarshal(j, &probe) == nil && probe["answer"] != nil {
					return result(j), nil
				}
			}
			if nudged {
				return nil, errors.New("model ended without calling submit_answer")
			}
			nudged = true
			messages = append(messages, anthropic.NewUserMessage(anthropic.NewTextBlock("Call "+investeval.SubmitTool+" with your final answer now.")))
			continue
		}
		// Run every call, then return all results in one user message.
		results := make([]anthropic.ContentBlockParamUnion, 0, len(uses))
		for _, u := range uses {
			r := ac.CallTool(ctx, u.Name, json.RawMessage(u.JSON.Input.Raw()))
			content := string(r.Result)
			if !r.OK {
				b, _ := json.Marshal(map[string]string{"error": r.Error})
				content = string(b)
			}
			results = append(results, anthropic.NewToolResultBlock(u.ID, content, !r.OK))
		}
		messages = append(messages, anthropic.NewUserMessage(results...))
	}
	return nil, fmt.Errorf("no answer after %d turns", maxTurns)
}
