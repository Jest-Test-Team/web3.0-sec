// Package travelrule is the Go SDK for the ChainEvidence Guard Travel Rule Policy Engine (H8):
// IVMS101 validation, pre-transaction decisions under versioned (optionally signed) policy
// bundles, policy lint/diff/signing, and a hash-chained audit trail. All logic runs in the
// embedded Rust core (travelrule.wasm) through wazero, without cgo.
package travelrule

import (
	"context"
	_ "embed"
	"encoding/json"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed travelrule.wasm
var wasmBytes []byte

// Decisions, from least to most severe.
const (
	Allow  = "allow"
	Review = "review"
	Hold   = "hold"
	Reject = "reject"
)

// Engine wraps the policy WASM module. It is safe for concurrent use.
type Engine struct{ m *wasmhost.Module }

// New loads the embedded module.
func New(ctx context.Context) (*Engine, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Engine{m: m}, nil
}

// Close releases the runtime.
func (e *Engine) Close(ctx context.Context) error { return e.m.Close(ctx) }

// Money is a fiat amount as an exact decimal string.
type Money struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

// VASP identifies a counterparty VASP.
type VASP struct {
	ID        string   `json:"id,omitempty"`
	Name      string   `json:"name,omitempty"`
	Country   string   `json:"country"`
	Protocols []string `json:"protocols,omitempty"`
	LEI       string   `json:"lei,omitempty"`
}

// Transfer is the input to a pre-transaction decision. Direction is "outgoing" or "incoming";
// Wallet is "hosted", "unhosted" or "unknown"; At is RFC 3339 UTC.
type Transfer struct {
	ID                      string          `json:"id"`
	Direction               string          `json:"direction"`
	At                      string          `json:"at"`
	Asset                   string          `json:"asset"`
	Amount                  string          `json:"amount"`
	Value                   Money           `json:"value"`
	CounterpartyVASP        *VASP           `json:"counterparty_vasp,omitempty"`
	Wallet                  string          `json:"wallet,omitempty"`
	WalletOwnershipVerified bool            `json:"wallet_ownership_verified,omitempty"`
	IVMS101                 json.RawMessage `json:"ivms101,omitempty"`
	Risk                    json.RawMessage `json:"risk,omitempty"`
	Extra                   json.RawMessage `json:"extra,omitempty"`
}

// Reason explains part of a decision; Rule is set for policy DSL rules.
type Reason struct {
	Code    string `json:"code"`
	Action  string `json:"action"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
}

// Applied records which policy, jurisdictions and threshold applied.
type Applied struct {
	PolicyID       string `json:"policy_id"`
	PolicyVersion  string `json:"policy_version"`
	PolicyHash     string `json:"policy_hash"`
	Home           string `json:"home"`
	Counterparty   string `json:"counterparty"`
	Threshold      Money  `json:"threshold"`
	ValueUSD       string `json:"value_usd"`
	ThresholdUSD   string `json:"threshold_usd"`
	AboveThreshold bool   `json:"above_threshold"`
}

// Issue is an IVMS101 finding located by JSON pointer.
type Issue struct {
	Pointer  string `json:"pointer"`
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// Report is an IVMS101 validation result.
type Report struct {
	Valid    bool    `json:"valid"`
	Errors   int     `json:"errors"`
	Warnings int     `json:"warnings"`
	Issues   []Issue `json:"issues"`
}

// Decision is the engine's verdict. It holds no PII: the input is kept only as InputHash.
type Decision struct {
	DecisionID  string   `json:"decision_id"`
	TransferID  string   `json:"transfer_id"`
	Decision    string   `json:"decision"`
	Reasons     []Reason `json:"reasons"`
	Obligations []string `json:"obligations"`
	Required    []string `json:"required"`
	Missing     []string `json:"missing"`
	Applied     Applied  `json:"applied"`
	IVMS101     *Report  `json:"ivms101,omitempty"`
	InputHash   string   `json:"input_hash"`
}

// ValidateOptions controls IVMS101 completeness checks. Today (YYYY-MM-DD) enables the
// date-of-birth-in-past check.
type ValidateOptions struct {
	RequireOriginator  bool   `json:"require_originator,omitempty"`
	RequireBeneficiary bool   `json:"require_beneficiary,omitempty"`
	RequireVASPs       bool   `json:"require_vasps,omitempty"`
	Today              string `json:"today,omitempty"`
}

// Finding is a policy lint finding.
type Finding struct {
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Message  string `json:"message"`
}

// LintResult describes a policy bundle and its findings.
type LintResult struct {
	ID       string    `json:"id"`
	Version  string    `json:"version"`
	Hash     string    `json:"hash"`
	Findings []Finding `json:"findings"`
}

// AuditRecord is one link in the decision audit chain.
type AuditRecord struct {
	Seq           uint64          `json:"seq"`
	At            string          `json:"at"`
	DecisionID    string          `json:"decision_id"`
	TransferID    string          `json:"transfer_id"`
	Decision      string          `json:"decision"`
	ReasonCodes   []string        `json:"reason_codes"`
	Obligations   []string        `json:"obligations"`
	PolicyID      string          `json:"policy_id"`
	PolicyVersion string          `json:"policy_version"`
	PolicyHash    string          `json:"policy_hash"`
	InputHash     string          `json:"input_hash"`
	Actor         string          `json:"actor,omitempty"`
	Prev          string          `json:"prev"`
	Hash          string          `json:"hash"`
	Signature     json.RawMessage `json:"signature,omitempty"`
}

// ChainReport is the result of verifying an audit chain.
type ChainReport struct {
	OK       bool     `json:"ok"`
	Records  int      `json:"records"`
	Head     *string  `json:"head"`
	Problems []string `json:"problems"`
}

// Version of the core.
func (e *Engine) Version(ctx context.Context) (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	err := e.m.Call(ctx, "policy.version", nil, &out)
	return out.Version, err
}

// Baseline returns the built-in illustrative policy bundle.
func (e *Engine) Baseline(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	err := e.m.Call(ctx, "policy.baseline", nil, &out)
	return out, err
}

// ValidateIVMS101 validates an IVMS101 IdentityPayload.
func (e *Engine) ValidateIVMS101(ctx context.Context, payload json.RawMessage, opts ValidateOptions) (*Report, error) {
	var out Report
	if err := e.m.Call(ctx, "policy.validate_ivms101", map[string]any{"payload": payload, "options": opts}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RedactIVMS101 replaces every string with a short SHA-256 so payloads can be logged.
func (e *Engine) RedactIVMS101(ctx context.Context, payload json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	err := e.m.Call(ctx, "policy.redact_ivms101", payload, &out)
	return out, err
}

// Decide evaluates a transfer under policy (plain or signed bundle). With a non-nil trust store,
// the policy must carry a valid signature from it.
func (e *Engine) Decide(ctx context.Context, policy json.RawMessage, t Transfer, trust json.RawMessage) (*Decision, error) {
	in := map[string]any{"policy": policy, "transfer": t}
	if len(trust) > 0 {
		in["trust"] = trust
	}
	var out Decision
	if err := e.m.Call(ctx, "policy.decide", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Lint checks a policy bundle.
func (e *Engine) Lint(ctx context.Context, policy json.RawMessage) (*LintResult, error) {
	var out LintResult
	if err := e.m.Call(ctx, "policy.lint", policy, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Diff lists changes between two plain bundles.
func (e *Engine) Diff(ctx context.Context, old, new json.RawMessage) ([]string, error) {
	var out []string
	err := e.m.Call(ctx, "policy.diff", map[string]any{"old": old, "new": new}, &out)
	return out, err
}

// Select returns the newest plain bundle effective at `at` (optionally with a given id), or nil.
func (e *Engine) Select(ctx context.Context, bundles []json.RawMessage, id, at string) (json.RawMessage, error) {
	in := map[string]any{"bundles": bundles, "at": at}
	if id != "" {
		in["id"] = id
	}
	var out json.RawMessage
	if err := e.m.Call(ctx, "policy.select", in, &out); err != nil {
		return nil, err
	}
	if string(out) == "null" {
		return nil, nil
	}
	return out, nil
}

// Sign signs a plain bundle with a ceg-signing key file; the bundle must lint clean.
func (e *Engine) Sign(ctx context.Context, bundle, key json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	err := e.m.Call(ctx, "policy.sign", map[string]any{"bundle": bundle, "key": key}, &out)
	return out, err
}

// VerifyPolicy checks a signed bundle against a trust store; it returns the signature report.
func (e *Engine) VerifyPolicy(ctx context.Context, signed, trust json.RawMessage) (bool, json.RawMessage, error) {
	var out json.RawMessage
	if err := e.m.Call(ctx, "policy.verify", map[string]any{"signed": signed, "trust": trust}, &out); err != nil {
		return false, nil, err
	}
	var r struct {
		OK bool `json:"ok"`
	}
	_ = json.Unmarshal(out, &r)
	return r.OK, out, nil
}

// AuditAppend builds the record that follows prev (nil for the first). Key may be nil.
func (e *Engine) AuditAppend(ctx context.Context, prev *AuditRecord, d *Decision, at, actor string, key json.RawMessage) (*AuditRecord, error) {
	in := map[string]any{"decision": d, "at": at}
	if prev != nil {
		in["prev"] = prev
	}
	if actor != "" {
		in["actor"] = actor
	}
	if len(key) > 0 {
		in["key"] = key
	}
	var out AuditRecord
	if err := e.m.Call(ctx, "policy.audit_append", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditVerify checks a chain; with a trust store every record must be signed by it.
func (e *Engine) AuditVerify(ctx context.Context, records []AuditRecord, trust json.RawMessage) (*ChainReport, error) {
	if records == nil {
		records = []AuditRecord{}
	}
	in := map[string]any{"records": records}
	if len(trust) > 0 {
		in["trust"] = trust
	}
	var out ChainReport
	if err := e.m.Call(ctx, "policy.audit_verify", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Eval evaluates a policy DSL expression against facts (for testing rules).
func (e *Engine) Eval(ctx context.Context, expr string, facts any) (json.RawMessage, error) {
	var out json.RawMessage
	err := e.m.Call(ctx, "policy.eval", map[string]any{"expr": expr, "facts": facts}, &out)
	return out, err
}
