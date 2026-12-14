package attest

import (
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"sync"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed attest.wasm
var wasmBytes []byte

// Policy holds reference values (see crates/attestation-verifier).
type Policy struct {
	TrustedKeys      []string          `json:"trusted_keys,omitempty"`
	PCRs             map[string]string `json:"pcrs,omitempty"`
	Measurements     map[string]string `json:"measurements,omitempty"`
	AllowUnlisted    bool              `json:"allow_unlisted,omitempty"`
	RequireTPM       bool              `json:"require_tpm,omitempty"`
	RequireSafeClock bool              `json:"require_safe_clock,omitempty"`
}

// Check is one verifier check.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Verdict is the verifier's answer.
type Verdict struct {
	Spec     string          `json:"spec"`
	Trusted  bool            `json:"trusted"`
	Checks   []Check         `json:"checks"`
	Failures []string        `json:"failures"`
	Warnings []string        `json:"warnings"`
	Quote    json.RawMessage `json:"quote,omitempty"`
}

// Verifier runs the Rust verifier in WASM. Safe for concurrent use.
type Verifier struct {
	mu sync.Mutex
	m  *wasmhost.Module
}

// NewVerifier loads the embedded module.
func NewVerifier(ctx context.Context) (*Verifier, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Verifier{m: m}, nil
}

// Close releases the runtime.
func (v *Verifier) Close(ctx context.Context) error { return v.m.Close(ctx) }

// Verify checks evidence against the expected nonce and a policy.
func (v *Verifier) Verify(ctx context.Context, ev *Evidence, nonce []byte, p *Policy) (*Verdict, error) {
	if p == nil {
		p = &Policy{}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	var out Verdict
	err := v.m.Call(ctx, "attest.verify", map[string]any{"evidence": ev, "nonce": hex.EncodeToString(nonce), "policy": p}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// PolicyFrom derives reference values from known-good evidence ("golden" measurements).
func PolicyFrom(ev *Evidence, requireTPM bool) *Policy {
	p := &Policy{TrustedKeys: []string{ev.PublicKey}, PCRs: map[string]string{}, Measurements: map[string]string{}, RequireTPM: requireTPM}
	for k, v := range ev.PCRs {
		p.PCRs[k] = v
	}
	for _, e := range ev.EventLog {
		p.Measurements[e.Name] = e.Digest
	}
	return p
}
