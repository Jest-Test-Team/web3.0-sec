// Package forensic is the Go SDK for the ChainEvidence Guard hardened forensic parsers (N7):
// RLP, EVM typed transactions, ABI calldata and Bitcoin transactions, parsed by the embedded
// Rust core (forensic.wasm) through wazero, without cgo. Parsers never panic, enforce explicit
// resource limits and reject non-canonical encodings.
package forensic

import (
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"sync"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed forensic.wasm
var wasmBytes []byte

// Limits bound the work a parser may do; zero values take the defaults (1 MiB input, depth 32,
// 100 000 items).
type Limits struct {
	MaxInput int `json:"max_input,omitempty"`
	MaxDepth int `json:"max_depth,omitempty"`
	MaxItems int `json:"max_items,omitempty"`
}

// ParseError is a rejection with a stable code and the byte offset.
type ParseError struct {
	Code    string `json:"code"`
	Offset  int    `json:"offset"`
	Message string `json:"message"`
}

func (e *ParseError) Error() string { return e.Code + ": " + e.Message }

// Result is a parse outcome: Valid with Result, or a ParseError.
type Result struct {
	Valid  bool            `json:"valid"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *ParseError     `json:"error,omitempty"`
}

// Parser wraps the WASM module. It is safe for concurrent use.
type Parser struct {
	mu sync.Mutex
	m  *wasmhost.Module
}

// New loads the embedded module.
func New(ctx context.Context) (*Parser, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Parser{m: m}, nil
}

// Close releases the runtime.
func (p *Parser) Close(ctx context.Context) error { return p.m.Close(ctx) }

func (p *Parser) call(ctx context.Context, op string, in map[string]any) (*Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out Result
	if err := p.m.Call(ctx, op, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func input(data []byte, l *Limits) map[string]any {
	in := map[string]any{"hex": hex.EncodeToString(data)}
	if l != nil {
		lim := map[string]int{}
		if l.MaxInput > 0 {
			lim["max_input"] = l.MaxInput
		}
		if l.MaxDepth > 0 {
			lim["max_depth"] = l.MaxDepth
		}
		if l.MaxItems > 0 {
			lim["max_items"] = l.MaxItems
		}
		in["limits"] = lim
	}
	return in
}

// RLP decodes one canonical RLP item.
func (p *Parser) RLP(ctx context.Context, data []byte, l *Limits) (*Result, error) {
	return p.call(ctx, "forensic.rlp", input(data, l))
}

// EVMTx parses a raw signed EVM transaction (legacy, 0x01–0x04).
func (p *Parser) EVMTx(ctx context.Context, raw []byte, l *Limits) (*Result, error) {
	return p.call(ctx, "forensic.evm_tx", input(raw, l))
}

// BTCTx parses a raw Bitcoin transaction; network is mainnet, testnet, signet or regtest.
func (p *Parser) BTCTx(ctx context.Context, raw []byte, network string, l *Limits) (*Result, error) {
	in := input(raw, l)
	if network != "" {
		in["network"] = network
	}
	return p.call(ctx, "forensic.btc_tx", in)
}

// ABI decodes calldata against a function signature such as "transfer(address,uint256)", or
// bare arguments against an anonymous one such as "(uint256,address)".
func (p *Parser) ABI(ctx context.Context, sig string, calldata []byte, l *Limits) (*Result, error) {
	in := input(calldata, l)
	in["sig"] = sig
	return p.call(ctx, "forensic.abi", in)
}
