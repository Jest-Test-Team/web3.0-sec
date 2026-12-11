// Package evidence builds, signs and verifies ChainEvidence Guard evidence bundles (ceg-evidence/1)
// from Go. All consensus encoding, Merkle-Patricia proof logic and verification run in the
// embedded Rust core (evidence.wasm, executed by wazero without cgo); this package adds a native
// JSON-RPC collector and typed wrappers.
package evidence

import (
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed evidence.wasm
var wasmBytes []byte

// Engine wraps the evidence WASM module. It is safe for concurrent use.
type Engine struct{ m *wasmhost.Module }

// New loads the embedded evidence module.
func New(ctx context.Context) (*Engine, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Engine{m: m}, nil
}

// Close releases the WASM runtime.
func (e *Engine) Close(ctx context.Context) error { return e.m.Close(ctx) }

// Bundle is a serialized ceg-evidence/1 bundle. It is kept as raw JSON so the Rust core's exact
// encoding is preserved byte-for-byte through Go.
type Bundle = json.RawMessage

// Provenance records where a datum came from.
type Provenance struct {
	Provider        string  `json:"provider"`
	Method          string  `json:"method"`
	RequestID       string  `json:"request_id,omitempty"`
	RetrievedAt     string  `json:"retrieved_at"`
	ResponseSHA256  string  `json:"response_sha256,omitempty"`
	CreditCost      *uint64 `json:"credit_cost,omitempty"`
	CreditRemaining *uint64 `json:"credit_remaining,omitempty"`
}

// Case identifies the investigation.
type Case struct {
	CaseID       string `json:"case_id"`
	Title        string `json:"title"`
	Examiner     string `json:"examiner,omitempty"`
	Organization string `json:"organization,omitempty"`
}

// BlockInput is an eth_getBlockByHash(hash, false) result plus finality tags at collection time.
type BlockInput struct {
	Chain      string          `json:"chain"`
	ChainID    uint64          `json:"chain_id"`
	Block      json.RawMessage `json:"block"`
	Head       *uint64         `json:"head,omitempty"`
	Safe       *uint64         `json:"safe,omitempty"`
	Finalized  *uint64         `json:"finalized,omitempty"`
	Provenance []Provenance    `json:"provenance,omitempty"`
}

// TxInput proves one transaction; RawTxs and Receipts must cover the whole block.
type TxInput struct {
	Chain      string            `json:"chain"`
	ChainID    uint64            `json:"chain_id"`
	BlockHash  string            `json:"block_hash"`
	TxHash     string            `json:"tx_hash"`
	RawTxs     []string          `json:"raw_txs"`
	Receipts   []json.RawMessage `json:"receipts"`
	Provenance []Provenance      `json:"provenance,omitempty"`
}

// AccountInput is an eth_getProof result taken at BlockHash.
type AccountInput struct {
	Chain      string          `json:"chain"`
	ChainID    uint64          `json:"chain_id"`
	BlockHash  string          `json:"block_hash"`
	Proof      json.RawMessage `json:"proof"`
	Provenance []Provenance    `json:"provenance,omitempty"`
}

// IntelInput is an observed claim (e.g. a crypto-intel-sdk result); it is not provable on-chain.
type IntelInput struct {
	Op         string       `json:"op"`
	Data       any          `json:"data"`
	Provenance []Provenance `json:"provenance,omitempty"`
}

// FileInput attaches a file by content hash; Content is the raw bytes (sent base64).
type FileInput struct {
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Content   []byte `json:"content"`
	URI       string `json:"uri,omitempty"`
}

// Basis of an assertion.
const (
	Fact      = "fact"
	Inference = "inference"
)

// AssertionInput is an examiner statement citing item IDs.
type AssertionInput struct {
	Statement  string   `json:"statement"`
	Basis      string   `json:"basis"`
	Confidence float64  `json:"confidence"`
	Supports   []string `json:"supports"`
	Method     string   `json:"method,omitempty"`
}

// BuildInput describes a bundle to build and seal.
type BuildInput struct {
	ID            string           `json:"id"`
	Case          Case             `json:"case"`
	At            string           `json:"at"`
	Actor         string           `json:"actor"`
	Blocks        []BlockInput     `json:"blocks,omitempty"`
	Transactions  []TxInput        `json:"transactions,omitempty"`
	Accounts      []AccountInput   `json:"accounts,omitempty"`
	Intel         []IntelInput     `json:"intel,omitempty"`
	Files         []FileInput      `json:"files,omitempty"`
	Assertions    []AssertionInput `json:"assertions,omitempty"`
	CollectedNote string           `json:"collected_note,omitempty"`
}

// KeyFile is a ceg-signing key file (public part, optionally with secret).
type KeyFile struct {
	Alg    string `json:"alg"`
	Kid    string `json:"kid"`
	Public string `json:"public"`
	Secret string `json:"secret,omitempty"`
}

// Anchor is a block hash trusted out of band.
type Anchor struct {
	ChainID   uint64 `json:"chain_id"`
	BlockHash string `json:"block_hash"`
	Source    string `json:"source,omitempty"`
}

// VerifyInput configures verification.
type VerifyInput struct {
	Bundle           Bundle            `json:"bundle"`
	Anchors          []Anchor          `json:"anchors,omitempty"`
	TrustKeys        []KeyFile         `json:"trust_keys,omitempty"`
	MinSignatures    int               `json:"-"`
	TSACerts         [][]byte          `json:"tsa_certs,omitempty"`
	Files            map[string][]byte `json:"files,omitempty"`
	RequireAnchor    bool              `json:"require_anchor,omitempty"`
	RequireSignature bool              `json:"require_signature,omitempty"`
	RequireTimestamp bool              `json:"require_timestamp,omitempty"`
}

// Check is one verification result.
type Check struct {
	Subject string `json:"subject"`
	Check   string `json:"check"`
	Status  string `json:"status"` // pass | warn | fail
	Detail  string `json:"detail"`
}

// Report is the verification outcome.
type Report struct {
	BundleID       string  `json:"bundle_id"`
	Digest         *string `json:"digest"`
	Valid          bool    `json:"valid"`
	Anchored       bool    `json:"anchored"`
	Signed         bool    `json:"signed"`
	Timestamped    bool    `json:"timestamped"`
	Facts          int     `json:"facts"`
	Inferences     int     `json:"inferences"`
	ObservedClaims int     `json:"observed_claims"`
	Checks         []Check `json:"checks"`
}

// Failures returns the failed checks.
func (r *Report) Failures() []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Status == "fail" {
			out = append(out, c)
		}
	}
	return out
}

// Now is the RFC 3339 UTC time used when callers leave times empty.
func Now() string { return time.Now().UTC().Format(time.RFC3339) }

// Build validates every proof against its header and returns a sealed (unsigned) bundle.
func (e *Engine) Build(ctx context.Context, in BuildInput) (Bundle, error) {
	if in.At == "" {
		in.At = Now()
	}
	var out Bundle
	return out, e.m.Call(ctx, "evidence.build", in, &out)
}

// Sign adds a signature and a signed custody event.
func (e *Engine) Sign(ctx context.Context, b Bundle, key KeyFile, actor string) (Bundle, error) {
	var out Bundle
	err := e.m.Call(ctx, "evidence.sign", map[string]any{"bundle": b, "key": key, "actor": actor, "at": Now()}, &out)
	return out, err
}

// Custody appends a chain-of-custody event (action: transferred, accessed, exported, verified).
// key may be nil for an unsigned event.
func (e *Engine) Custody(ctx context.Context, b Bundle, actor, action, note string, key *KeyFile) (Bundle, error) {
	in := map[string]any{"bundle": b, "actor": actor, "action": action, "at": Now()}
	if note != "" {
		in["note"] = note
	}
	if key != nil {
		in["key"] = key
	}
	var out Bundle
	return out, e.m.Call(ctx, "evidence.custody", in, &out)
}

// Verify checks a bundle offline.
func (e *Engine) Verify(ctx context.Context, in VerifyInput) (*Report, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, err
	}
	if in.MinSignatures > 0 {
		m["policy"] = map[string]any{"min_signatures": in.MinSignatures}
	}
	var r Report
	return &r, e.m.Call(ctx, "evidence.verify", m, &r)
}

// Digest recomputes the bundle digest.
func (e *Engine) Digest(ctx context.Context, b Bundle) (string, error) {
	var d string
	return d, e.m.Call(ctx, "evidence.digest", b, &d)
}

// ExportCASE converts a bundle to CASE/UCO JSON-LD.
func (e *Engine) ExportCASE(ctx context.Context, b Bundle) (json.RawMessage, error) {
	var out json.RawMessage
	return out, e.m.Call(ctx, "evidence.export_case", b, &out)
}

// HeaderHash computes keccak(RLP(header)) for an eth_getBlockBy* result.
func (e *Engine) HeaderHash(ctx context.Context, block json.RawMessage) (string, error) {
	var out struct {
		Hash string `json:"hash"`
	}
	return out.Hash, e.m.Call(ctx, "evidence.header", block, &out)
}

// TrieVerify verifies a Merkle-Patricia proof; it returns the value (hex) or nil if absent.
func (e *Engine) TrieVerify(ctx context.Context, root, key string, proof []string) (*string, error) {
	var out *string
	return out, e.m.Call(ctx, "evidence.trie_verify", map[string]any{"root": root, "key": key, "proof": proof}, &out)
}

// Keygen creates a ceg-signing key from a 32-byte base64url seed taken from a CSPRNG
// (alg: "ed25519" or "ecdsa-p256-sha256").
func (e *Engine) Keygen(ctx context.Context, alg, seedB64URL string) (KeyFile, error) {
	var k KeyFile
	return k, e.m.Call(ctx, "signing.keygen", map[string]string{"alg": alg, "seed": seedB64URL}, &k)
}
