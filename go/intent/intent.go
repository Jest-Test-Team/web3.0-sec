// Package intent verifies that a transaction or EIP-712 payload matches what the user meant to
// do. EIP-712 hashing, ERC-7730 clear-signing rendering and lint, calldata decoding, proxy
// resolution, simulation analysis, intent comparison and signed approval binding all run in the
// embedded Rust core (intent.wasm, executed by wazero without cgo). This package adds typed
// wrappers and drives the RPC-dependent steps (proxy resolution, simulation) over any [Caller].
package intent

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed intent.wasm
var wasmBytes []byte

// Decisions.
const (
	Approved = "approved"
	Review   = "review"
	Rejected = "rejected"
)

// Verifier wraps the intent WASM module. It is safe for concurrent use.
type Verifier struct{ m *wasmhost.Module }

// New loads the embedded module.
func New(ctx context.Context) (*Verifier, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Verifier{m: m}, nil
}

// Close releases the WASM runtime.
func (v *Verifier) Close(ctx context.Context) error { return v.m.Close(ctx) }

// AssetAmount bounds a swap leg. Amount is in whole units (needs Decimals); AmountRaw in base units.
type AssetAmount struct {
	Token     string  `json:"token"`
	Decimals  *uint32 `json:"decimals,omitempty"`
	Amount    string  `json:"amount,omitempty"`
	AmountRaw string  `json:"amount_raw,omitempty"`
}

// Intent states what the user means to do. Action is transfer, approve, revoke, swap,
// contract_call or sign_typed.
type Intent struct {
	Action                 string       `json:"action"`
	ChainID                *uint64      `json:"chain_id,omitempty"`
	From                   string       `json:"from,omitempty"`
	Token                  string       `json:"token,omitempty"`
	Decimals               *uint32      `json:"decimals,omitempty"`
	Amount                 string       `json:"amount,omitempty"`
	AmountRaw              string       `json:"amount_raw,omitempty"`
	Recipient              string       `json:"recipient,omitempty"`
	Spender                string       `json:"spender,omitempty"`
	AllowUnlimited         bool         `json:"allow_unlimited,omitempty"`
	Contract               string       `json:"contract,omitempty"`
	Function               string       `json:"function,omitempty"`
	ExpectedImplementation string       `json:"expected_implementation,omitempty"`
	MaxSpend               *AssetAmount `json:"max_spend,omitempty"`
	MinReceive             *AssetAmount `json:"min_receive,omitempty"`
	MaxNative              string       `json:"max_native,omitempty"`
	PrimaryType            string       `json:"primary_type,omitempty"`
	MaxValiditySecs        *uint64      `json:"max_validity_secs,omitempty"`
	AllowDelegatecall      bool         `json:"allow_delegatecall,omitempty"`
	AllowPrivileged        bool         `json:"allow_privileged,omitempty"`
	AllowEIP7702           bool         `json:"allow_eip7702,omitempty"`
	RequireClearSigning    bool         `json:"require_clear_signing,omitempty"`
	Note                   string       `json:"note,omitempty"`
}

// Registry supplies token metadata and trusted address names for rendering.
type Registry struct {
	Tokens      map[string]TokenInfo `json:"tokens,omitempty"`
	AddressBook map[string]string    `json:"address_book,omitempty"`
}

// TokenInfo is token display metadata.
type TokenInfo struct {
	Symbol   string `json:"symbol"`
	Decimals uint32 `json:"decimals"`
}

// Request is the input to [Verifier.Verify]. Payload is {"tx": {...}} or {"typed_data": {...}}.
type Request struct {
	Intent      Intent            `json:"intent"`
	Payload     json.RawMessage   `json:"payload"`
	ABI         json.RawMessage   `json:"abi,omitempty"`
	Descriptors []json.RawMessage `json:"descriptors,omitempty"`
	Registry    *Registry         `json:"registry,omitempty"`
	Proxy       *Resolution       `json:"proxy,omitempty"`
	Simulation  *Effects          `json:"simulation,omitempty"`
	Now         *uint64           `json:"now,omitempty"`
}

// Reason explains a review or rejection. Severity is "review" or "reject".
type Reason struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// RenderedField is one line of a clear-signing screen.
type RenderedField struct {
	Label  string `json:"label"`
	Value  string `json:"value"`
	Path   string `json:"path"`
	Format string `json:"format"`
}

// ClearSign is an ERC-7730 rendering.
type ClearSign struct {
	Matched   bool            `json:"matched"`
	FormatKey string          `json:"format_key,omitempty"`
	Intent    string          `json:"intent,omitempty"`
	Fields    []RenderedField `json:"fields"`
	Hidden    []string        `json:"hidden"`
	Warnings  []string        `json:"warnings"`
}

// Verdict is the outcome of verification.
type Verdict struct {
	Decision    string          `json:"decision"`
	Reasons     []Reason        `json:"reasons"`
	PayloadHash string          `json:"payload_hash"`
	IntentHash  string          `json:"intent_hash"`
	Decoded     json.RawMessage `json:"decoded,omitempty"`
	TypedData   json.RawMessage `json:"typed_data,omitempty"`
	ClearSign   *ClearSign      `json:"clear_sign,omitempty"`
	Simulation  *Effects        `json:"simulation,omitempty"`
	Summary     string          `json:"summary"`
}

// Codes returns the reason codes.
func (v *Verdict) Codes() []string {
	out := make([]string, len(v.Reasons))
	for i, r := range v.Reasons {
		out[i] = r.Code
	}
	return out
}

// TypedDataHash holds EIP-712 hashes; Digest is what the wallet signs.
type TypedDataHash struct {
	DomainSeparator string `json:"domain_separator"`
	MessageHash     string `json:"message_hash"`
	Digest          string `json:"digest"`
	EncodeType      string `json:"encode_type"`
}

// Diagnostic is an ERC-7730 lint finding located by JSON pointer.
type Diagnostic struct {
	Severity string `json:"severity"`
	Pointer  string `json:"pointer"`
	Message  string `json:"message"`
}

// Hop is one link of a proxy chain.
type Hop struct {
	Address        string `json:"address"`
	Kind           string `json:"kind"`
	Implementation string `json:"implementation,omitempty"`
	Admin          string `json:"admin,omitempty"`
	Beacon         string `json:"beacon,omitempty"`
	CodeSize       int    `json:"code_size"`
	CodeHash       string `json:"code_hash"`
}

// Resolution is a resolved proxy chain.
type Resolution struct {
	Address        string   `json:"address"`
	IsProxy        bool     `json:"is_proxy"`
	Implementation string   `json:"implementation"`
	Chain          []Hop    `json:"chain"`
	Warnings       []string `json:"warnings"`
}

// Asset identifies the native coin (0xeeee…), an ERC-20, or an NFT id.
type Asset struct {
	Token    string `json:"token"`
	Standard string `json:"standard"`
	TokenID  string `json:"token_id,omitempty"`
}

// Delta is a net balance change in base units (signed decimal string).
type Delta struct {
	Holder string `json:"holder"`
	Asset  Asset  `json:"asset"`
	Delta  string `json:"delta"`
}

// ApprovalEffect is an allowance or operator grant observed in simulation.
type ApprovalEffect struct {
	Token   string `json:"token"`
	Owner   string `json:"owner"`
	Spender string `json:"spender"`
	Amount  string `json:"amount"`
	Kind    string `json:"kind"`
}

// Effects summarizes a simulated transaction.
type Effects struct {
	Success      bool             `json:"success"`
	Source       string           `json:"source"`
	RevertReason string           `json:"revert_reason,omitempty"`
	GasUsed      string           `json:"gas_used,omitempty"`
	Deltas       []Delta          `json:"deltas"`
	Approvals    []ApprovalEffect `json:"approvals"`
	Privileged   []string         `json:"privileged"`
	LogCount     int              `json:"log_count"`
}

// Version reports the core version.
func (v *Verifier) Version(ctx context.Context) (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	err := v.m.Call(ctx, "intent.version", nil, &out)
	return out.Version, err
}

// Verify compares the payload with the intent using whatever proxy/simulation data req carries.
func (v *Verifier) Verify(ctx context.Context, req Request) (*Verdict, error) {
	var out Verdict
	if err := v.m.Call(ctx, "intent.verify", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HashTypedData validates EIP-712 typed data and returns its hashes.
func (v *Verifier) HashTypedData(ctx context.Context, typedData json.RawMessage) (*TypedDataHash, error) {
	var out TypedDataHash
	if err := v.m.Call(ctx, "intent.hash_typed_data", typedData, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PayloadHash returns "sha256:…" for a transaction or "eip712:…" for typed data.
func (v *Verifier) PayloadHash(ctx context.Context, payload json.RawMessage) (string, error) {
	var out string
	err := v.m.Call(ctx, "intent.payload_hash", payload, &out)
	return out, err
}

// Decode decodes calldata with the built-in ABIs plus abi (JSON ABI or signature list; may be nil).
func (v *Verifier) Decode(ctx context.Context, to, data string, abi json.RawMessage) (json.RawMessage, error) {
	in := map[string]any{"to": to, "data": data}
	if len(abi) > 0 {
		in["abi"] = abi
	}
	var out json.RawMessage
	err := v.m.Call(ctx, "intent.decode_calldata", in, &out)
	return out, err
}

// Render shows a payload through ERC-7730 descriptors.
func (v *Verifier) Render(ctx context.Context, payload json.RawMessage, descriptors []json.RawMessage, abi json.RawMessage, reg *Registry) (*ClearSign, error) {
	in := map[string]any{"payload": payload, "descriptors": descriptors}
	if len(abi) > 0 {
		in["abi"] = abi
	}
	if reg != nil {
		in["registry"] = reg
	}
	var out ClearSign
	if err := v.m.Call(ctx, "intent.render", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Lint checks an ERC-7730 descriptor.
func (v *Verifier) Lint(ctx context.Context, descriptor json.RawMessage) ([]Diagnostic, error) {
	var out []Diagnostic
	err := v.m.Call(ctx, "intent.lint", descriptor, &out)
	return out, err
}

// Scaffold generates a descriptor skeleton for an ABI.
func (v *Verifier) Scaffold(ctx context.Context, chainID uint64, address string, abi json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	err := v.m.Call(ctx, "intent.scaffold", map[string]any{"chain_id": chainID, "address": address, "abi": abi}, &out)
	return out, err
}

// ApprovalInput signs an approval for a verified request.
type ApprovalInput struct {
	Request      Request         `json:"request"`
	Key          json.RawMessage `json:"key"`
	Now          uint64          `json:"now"`
	TTL          uint64          `json:"ttl,omitempty"`
	Acknowledged []string        `json:"acknowledged,omitempty"`
	Approver     string          `json:"approver,omitempty"`
	Nonce        string          `json:"nonce,omitempty"`
}

// Bind verifies the request and signs an approval record bound to the payload hash. Rejected
// verdicts and unacknowledged review reasons are refused.
func (v *Verifier) Bind(ctx context.Context, in ApprovalInput) (json.RawMessage, error) {
	if in.TTL == 0 {
		in.TTL = 300
	}
	var out json.RawMessage
	err := v.m.Call(ctx, "intent.bind", in, &out)
	return out, err
}

// BindingCheck is the result of [Verifier.CheckBinding].
type BindingCheck struct {
	OK          bool            `json:"ok"`
	PayloadHash string          `json:"payload_hash"`
	Failures    []string        `json:"failures"`
	Signatures  json.RawMessage `json:"signatures"`
}

// CheckInput checks a payload against a signed approval. Trust is a ceg-signing trust store.
type CheckInput struct {
	Approval json.RawMessage `json:"approval"`
	Payload  json.RawMessage `json:"payload"`
	Intent   *Intent         `json:"intent,omitempty"`
	Trust    json.RawMessage `json:"trust"`
	Policy   json.RawMessage `json:"policy,omitempty"`
	Now      uint64          `json:"now"`
}

// CheckBinding verifies that payload is exactly what the approval signed and that it is unexpired.
func (v *Verifier) CheckBinding(ctx context.Context, in CheckInput) (*BindingCheck, error) {
	var out BindingCheck
	if err := v.m.Call(ctx, "intent.check_binding", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Caller runs one JSON-RPC method and decodes its result.
type Caller interface {
	Call(ctx context.Context, method string, params []any, out any) error
}

type rpcRequest struct {
	ID     string            `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

type proxyStep struct {
	Status     string       `json:"status"`
	Requests   []rpcRequest `json:"requests"`
	Resolution *Resolution  `json:"resolution"`
}

func rawParams(ps []json.RawMessage) []any {
	out := make([]any, len(ps))
	for i, p := range ps {
		out[i] = p
	}
	return out
}

// ResolveProxy follows the proxy chain at address using the WASM state machine and rpc.
func (v *Verifier) ResolveProxy(ctx context.Context, rpc Caller, address, block string) (*Resolution, error) {
	if block == "" {
		block = "latest"
	}
	results := map[string]json.RawMessage{}
	for range 16 {
		var st proxyStep
		if err := v.m.Call(ctx, "intent.proxy_step", map[string]any{"address": address, "block": block, "results": results}, &st); err != nil {
			return nil, err
		}
		if st.Status == "done" {
			return st.Resolution, nil
		}
		for _, r := range st.Requests {
			var res json.RawMessage
			if err := rpc.Call(ctx, r.Method, rawParams(r.Params), &res); err != nil {
				if r.Method != "eth_call" {
					return nil, err
				}
				b, _ := json.Marshal(map[string]string{"error": err.Error()})
				res = b
			}
			results[r.ID] = res
		}
	}
	return nil, fmt.Errorf("proxy resolution of %s did not converge", address)
}

// Simulate runs eth_simulateV1 (falling back to debug_traceCall with callTracer) and analyzes
// the result. tx is a transaction object (from, to, value, data, gas).
func (v *Verifier) Simulate(ctx context.Context, rpc Caller, tx json.RawMessage, block string) (*Effects, error) {
	if block == "" {
		block = "latest"
	}
	var plan struct {
		Primary, Fallback struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
	}
	if err := v.m.Call(ctx, "intent.simulate_plan", map[string]any{"tx": tx, "block": block}, &plan); err != nil {
		return nil, err
	}
	var res json.RawMessage
	method := plan.Primary.Method
	err1 := rpc.Call(ctx, method, rawParams(plan.Primary.Params), &res)
	if err1 != nil {
		method = plan.Fallback.Method
		if err2 := rpc.Call(ctx, method, rawParams(plan.Fallback.Params), &res); err2 != nil {
			return nil, fmt.Errorf("simulation unavailable: eth_simulateV1: %v; debug_traceCall: %w", err1, err2)
		}
	}
	var out Effects
	if err := v.m.Call(ctx, "intent.simulate_analyze", map[string]any{"method": method, "result": res}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyOnline is [Verifier.Prepare] followed by [Verifier.Verify].
func (v *Verifier) VerifyOnline(ctx context.Context, rpc Caller, req Request) (*Verdict, error) {
	req, err := v.Prepare(ctx, rpc, req)
	if err != nil {
		return nil, err
	}
	return v.Verify(ctx, req)
}

// Prepare fills in proxy resolution and simulation over rpc for transaction payloads that lack
// them. Typed-data payloads are returned unchanged.
func (v *Verifier) Prepare(ctx context.Context, rpc Caller, req Request) (Request, error) {
	var p struct {
		Tx *struct {
			From string `json:"from"`
			To   string `json:"to"`
		} `json:"tx"`
		PrimaryType json.RawMessage `json:"primaryType"`
		TypedData   json.RawMessage `json:"typed_data"`
		To          string          `json:"to"`
		From        string          `json:"from"`
	}
	if err := json.Unmarshal(req.Payload, &p); err != nil {
		return req, fmt.Errorf("payload: %w", err)
	}
	if p.TypedData != nil || p.PrimaryType != nil {
		return req, nil
	}
	txRaw := req.Payload
	to, from := p.To, p.From
	if p.Tx != nil {
		var w struct {
			Tx json.RawMessage `json:"tx"`
		}
		_ = json.Unmarshal(req.Payload, &w)
		txRaw, to, from = w.Tx, p.Tx.To, p.Tx.From
	}
	if req.Proxy == nil && to != "" {
		r, err := v.ResolveProxy(ctx, rpc, to, "latest")
		if err != nil {
			return req, fmt.Errorf("proxy resolution: %w", err)
		}
		req.Proxy = r
	}
	if req.Simulation == nil {
		simTx := txRaw
		if from == "" && req.Intent.From != "" {
			var m map[string]any
			if err := json.Unmarshal(txRaw, &m); err == nil {
				m["from"] = req.Intent.From
				simTx, _ = json.Marshal(m)
			}
		}
		e, err := v.Simulate(ctx, rpc, simTx, "latest")
		if err != nil {
			return req, err
		}
		req.Simulation = e
	}
	return req, nil
}
