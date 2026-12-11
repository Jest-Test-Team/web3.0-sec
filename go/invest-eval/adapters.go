package investeval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func postJSON(ctx context.Context, c *http.Client, u string, headers map[string]string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c == nil {
		c = http.DefaultClient
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d: %.300s", res.StatusCode, b)
	}
	return json.Unmarshal(b, out)
}

// StepRequest is the HTTP step protocol request: the task plus the transcript so far.
type StepRequest struct {
	Task       Task        `json:"task"`
	Transcript []StepEntry `json:"transcript"`
}

// StepEntry is one executed tool call.
type StepEntry struct {
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// HTTPAgent drives a (possibly stateless) agent service with the step protocol: each POST returns
// either {"tool_call":{"name","args"}} or the final {"answer",...}.
type HTTPAgent struct {
	URL      string
	Label    string
	Headers  map[string]string
	MaxSteps int
	Client   *http.Client
}

func (h *HTTPAgent) Name() string {
	if h.Label != "" {
		return h.Label
	}
	if u, err := url.Parse(h.URL); err == nil {
		return "http:" + u.Host
	}
	return "http"
}

func (h *HTTPAgent) Solve(ctx context.Context, ac *AgentContext) (*AgentResult, error) {
	req := StepRequest{Task: ac.Task, Transcript: []StepEntry{}}
	max := h.MaxSteps
	if max <= 0 {
		max = 60
	}
	for range max {
		var res struct {
			ToolCall *struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"args"`
			} `json:"tool_call"`
			Answer json.RawMessage `json:"answer"`
			Usage  Usage           `json:"usage"`
		}
		var raw json.RawMessage
		if err := postJSON(ctx, h.Client, h.URL, h.Headers, req, &raw); err != nil {
			return nil, fmt.Errorf("agent: %w", err)
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, err
		}
		if res.ToolCall != nil && res.ToolCall.Name != "" {
			r := ac.CallTool(ctx, res.ToolCall.Name, res.ToolCall.Args)
			args := res.ToolCall.Args
			if len(args) == 0 {
				args = json.RawMessage("{}")
			}
			req.Transcript = append(req.Transcript, StepEntry{Tool: res.ToolCall.Name, Args: args, Result: r.Result, Error: r.Error})
			continue
		}
		if res.Answer != nil {
			return &AgentResult{Submission: raw, Usage: res.Usage}, nil
		}
		return nil, errors.New("agent response has neither tool_call nor answer")
	}
	return nil, fmt.Errorf("no answer after %d steps", max)
}

// ChatCompletionsAgent targets any server implementing the /chat/completions function-tool wire
// format (vLLM, Ollama, LiteLLM, ...), using plain net/http.
type ChatCompletionsAgent struct {
	BaseURL  string
	Model    string
	APIKey   string
	System   string
	MaxTurns int
	Client   *http.Client
}

func (a *ChatCompletionsAgent) Name() string { return "chat-completions:" + a.Model }

type ccToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type ccMessage struct {
	Role       string       `json:"role"`
	Content    *string      `json:"content"`
	ToolCalls  []ccToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

func (a *ChatCompletionsAgent) Solve(ctx context.Context, ac *AgentContext) (*AgentResult, error) {
	type fn struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	}
	type tool struct {
		Type     string `json:"type"`
		Function fn     `json:"function"`
	}
	var tools []tool
	for _, t := range append(ac.Task.Tools, SubmitDef) {
		tools = append(tools, tool{"function", fn{t.Name, t.Description, t.InputSchema}})
	}
	sys := a.System
	if sys == "" {
		sys = SystemPrompt
	}
	user := TaskPrompt(&ac.Task)
	msgs := []ccMessage{{Role: "system", Content: &sys}, {Role: "user", Content: &user}}
	headers := map[string]string{}
	if a.APIKey != "" {
		headers["authorization"] = "Bearer " + a.APIKey
	}
	u := strings.TrimRight(a.BaseURL, "/") + "/chat/completions"
	var usage Usage
	max := a.MaxTurns
	if max <= 0 {
		max = 40
	}
	for range max {
		var res struct {
			Choices []struct {
				Message ccMessage `json:"message"`
			} `json:"choices"`
			Usage struct {
				Prompt     uint64 `json:"prompt_tokens"`
				Completion uint64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := postJSON(ctx, a.Client, u, headers, map[string]any{"model": a.Model, "messages": msgs, "tools": tools}, &res); err != nil {
			return nil, fmt.Errorf("chat completions: %w", err)
		}
		usage.InputTokens += res.Usage.Prompt
		usage.OutputTokens += res.Usage.Completion
		if len(res.Choices) == 0 {
			return nil, errors.New("chat completions response has no choices")
		}
		m := res.Choices[0].Message
		m.Role = "assistant"
		msgs = append(msgs, m)
		if len(m.ToolCalls) == 0 {
			if m.Content != nil {
				if j := ExtractJSON(*m.Content); j != nil && strings.Contains(string(j), `"answer"`) {
					return &AgentResult{Submission: j, Usage: usage}, nil
				}
			}
			return nil, errors.New("model ended without calling submit_answer")
		}
		for _, tc := range m.ToolCalls {
			if tc.Function.Name == SubmitTool {
				return &AgentResult{Submission: json.RawMessage(tc.Function.Arguments), Usage: usage}, nil
			}
		}
		for _, tc := range m.ToolCalls {
			r := ToolResult{Error: "arguments are not valid JSON"}
			if json.Valid([]byte(tc.Function.Arguments)) {
				r = ac.CallTool(ctx, tc.Function.Name, json.RawMessage(tc.Function.Arguments))
			}
			content := string(r.Result)
			if !r.OK {
				b, _ := json.Marshal(map[string]string{"error": r.Error})
				content = string(b)
			}
			msgs = append(msgs, ccMessage{Role: "tool", ToolCallID: tc.ID, Content: &content})
		}
	}
	return nil, fmt.Errorf("no answer after %d turns", max)
}
