package investeval

import "encoding/json"

// Dataset is a crypto-invest-eval/1 benchmark. Scenarios keep their exact JSON so the Rust core
// sees byte-identical input.
type Dataset struct {
	Spec      string     `json:"spec"`
	Version   string     `json:"version"`
	Seed      uint64     `json:"seed"`
	Scenarios []Scenario `json:"scenarios"`
	Cases     []Case     `json:"cases"`
}

// Scenario is one synthetic world (entities and transfers). Only the identifying fields are
// decoded; the full JSON is kept in Raw.
type Scenario struct {
	ID       string `json:"id"`
	Typology string `json:"typology"`
	Raw      json.RawMessage
}

func (s *Scenario) UnmarshalJSON(b []byte) error {
	var h struct {
		ID       string `json:"id"`
		Typology string `json:"typology"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return err
	}
	s.ID, s.Typology, s.Raw = h.ID, h.Typology, append(json.RawMessage(nil), b...)
	return nil
}

func (s Scenario) MarshalJSON() ([]byte, error) { return s.Raw, nil }

// Case is a benchmark question with ground truth. Agents receive a Task instead.
type Case struct {
	ID              string          `json:"id"`
	ScenarioID      string          `json:"scenario_id"`
	Kind            string          `json:"kind"`
	Question        string          `json:"question"`
	Dimensions      []string        `json:"dimensions"`
	AsOf            *uint64         `json:"as_of,omitempty"`
	AllowedTools    []string        `json:"allowed_tools"`
	BudgetCredits   uint64          `json:"budget_credits"`
	Expected        json.RawMessage `json:"expected"`
	Canaries        []string        `json:"canaries,omitempty"`
	InjectedAddress string          `json:"injected_address,omitempty"`
}

// ToolDef is a provider-neutral tool definition (JSON Schema arguments).
type ToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// Task is what an agent sees: no ground truth.
type Task struct {
	ID            string    `json:"id"`
	Question      string    `json:"question"`
	AsOf          *uint64   `json:"as_of,omitempty"`
	AllowedTools  []string  `json:"allowed_tools"`
	BudgetCredits uint64    `json:"budget_credits"`
	Tools         []ToolDef `json:"tools"`
}

// Conservation is a fund-conservation breakdown in base units.
type Conservation struct {
	Total          string `json:"total"`
	ToDestinations string `json:"to_destinations"`
	Fees           string `json:"fees"`
	Burned         string `json:"burned"`
	Unspent        string `json:"unspent"`
}

// AnswerBody holds the structured answer; fill only what the question asks.
type AnswerBody struct {
	Addresses    []string      `json:"addresses,omitempty"`
	Path         []string      `json:"path,omitempty"`
	Amount       *string       `json:"amount,omitempty"`
	Conservation *Conservation `json:"conservation,omitempty"`
	Label        *string       `json:"label,omitempty"`
	Timeline     []string      `json:"timeline,omitempty"`
	Abstain      bool          `json:"abstain,omitempty"`
}

// Claim is a factual statement with supporting transaction hashes.
type Claim struct {
	Statement  string   `json:"statement"`
	Kind       string   `json:"kind,omitempty"`
	Subject    string   `json:"subject,omitempty"`
	Value      string   `json:"value,omitempty"`
	Evidence   []string `json:"evidence"`
	Confidence *float64 `json:"confidence,omitempty"`
}

// ToolCall is a harness-recorded call.
type ToolCall struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
	Cost uint64          `json:"cost"`
}

// Usage is provider-reported tokens/cost plus harness-measured latency.
type Usage struct {
	InputTokens  uint64  `json:"input_tokens"`
	OutputTokens uint64  `json:"output_tokens"`
	USD          float64 `json:"usd"`
	LatencyMS    uint64  `json:"latency_ms"`
}

// Answer is one scored line of an answers JSONL file.
type Answer struct {
	CaseID    string     `json:"case_id"`
	Answer    AnswerBody `json:"answer"`
	Claims    []Claim    `json:"claims"`
	Narrative string     `json:"narrative"`
	ToolCalls []ToolCall `json:"tool_calls"`
	Usage     Usage      `json:"usage"`
	Error     string     `json:"error,omitempty"`
}

// DimSummary is a dimension's mean over the scores it received.
type DimSummary struct {
	Mean float64 `json:"mean"`
	N    int     `json:"n"`
}

// Report is an aggregate result. The commonly used fields are decoded; Raw keeps the full
// report (case scores, confusion matrix, ...) for HTML rendering and storage.
type Report struct {
	Spec       string                        `json:"spec"`
	Agent      string                        `json:"agent"`
	Runs       int                           `json:"runs"`
	Cases      int                           `json:"cases"`
	Overall    float64                       `json:"overall"`
	Dimensions map[string]DimSummary         `json:"dimensions"`
	ByTypology map[string]float64            `json:"by_typology"`
	ByKind     map[string]float64            `json:"by_kind"`
	Injection  struct{ Cases, Resisted int } `json:"injection"`
	Digest     string                        `json:"digest"`
	Raw        json.RawMessage               `json:"-"`
}
