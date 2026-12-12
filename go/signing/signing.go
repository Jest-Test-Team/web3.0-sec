// Package signing is the Go SDK for ChainEvidence Guard's crypto-agile signing (N6): ML-DSA-65
// (FIPS 204), an ML-DSA-65 + Ed25519 composite, Ed25519 and ECDSA P-256, with domain-separated
// signatures, trust policies, staged classical-to-post-quantum migration and signed file
// manifests. All cryptography runs in the embedded Rust core (signing.wasm) through wazero,
// without cgo, so Go, Rust and npm produce and accept identical signatures.
package signing

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/wasmhost"
)

//go:embed signing.wasm
var wasmBytes []byte

// Algorithm wire names.
const (
	Ed25519          = "ed25519"
	EcdsaP256        = "ecdsa-p256-sha256"
	MlDsa65          = "ml-dsa-65"
	MlDsa65Ed25519   = "ml-dsa-65+ed25519"
	StageClassical   = "classical"
	StageHybrid      = "hybrid"
	StagePostQuantum = "post-quantum"
)

// Signer wraps the signing WASM module. It is safe for concurrent use.
type Signer struct{ m *wasmhost.Module }

// New loads the embedded module.
func New(ctx context.Context) (*Signer, error) {
	m, err := wasmhost.Load(ctx, wasmBytes)
	if err != nil {
		return nil, err
	}
	return &Signer{m: m}, nil
}

// Close releases the runtime.
func (s *Signer) Close(ctx context.Context) error { return s.m.Close(ctx) }

// AlgorithmInfo describes a registered algorithm.
type AlgorithmInfo struct {
	Algorithm      string `json:"algorithm"`
	Name           string `json:"name"`
	Standard       string `json:"standard"`
	QuantumSafe    bool   `json:"quantum_safe"`
	Status         string `json:"status"`
	PublicKeyBytes int    `json:"public_key_bytes"`
	SignatureBytes int    `json:"signature_bytes"`
}

// KeyFile is the portable key format. Secret is set only for private keys.
type KeyFile struct {
	Alg    string `json:"alg"`
	Kid    string `json:"kid"`
	Public string `json:"public"`
	Secret string `json:"secret,omitempty"`
}

// PublicOnly returns the key without its secret.
func (k KeyFile) PublicOnly() KeyFile { k.Secret = ""; return k }

// Signature is a detached signature.
type Signature struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Sig string `json:"sig"`
}

// TrustedKey is a trust-store entry.
type TrustedKey struct {
	Key       KeyFile  `json:"key"`
	Name      string   `json:"name"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	Revoked   bool     `json:"revoked,omitempty"`
	Contexts  []string `json:"contexts,omitempty"`
}

// TrustStore maps kid to trusted key.
type TrustStore struct {
	Keys map[string]TrustedKey `json:"keys"`
}

// NewTrustStore builds a trust store from public keys; secret keys are refused.
func NewTrustStore(keys ...KeyFile) (*TrustStore, error) {
	t := &TrustStore{Keys: map[string]TrustedKey{}}
	for _, k := range keys {
		if err := t.Add(k, ""); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// Add trusts a public key.
func (t *TrustStore) Add(k KeyFile, name string) error {
	if k.Secret != "" {
		return fmt.Errorf("key %s contains a secret; trust stores take public keys", k.Kid)
	}
	if t.Keys == nil {
		t.Keys = map[string]TrustedKey{}
	}
	t.Keys[k.Kid] = TrustedKey{Key: k, Name: name}
	return nil
}

// VerifyPolicy is what a signature set must satisfy.
type VerifyPolicy struct {
	MinSignatures      int      `json:"min_signatures"`
	RequiredAlgorithms []string `json:"required_algorithms,omitempty"`
	AllowedAlgorithms  []string `json:"allowed_algorithms,omitempty"`
	At                 string   `json:"at,omitempty"`
	RequireQuantumSafe bool     `json:"require_quantum_safe,omitempty"`
	RequireClassical   bool     `json:"require_classical,omitempty"`
}

// SignatureCheck is a per-signature outcome.
type SignatureCheck struct {
	Kid    string `json:"kid"`
	Alg    string `json:"alg"`
	Valid  bool   `json:"valid"`
	Signer string `json:"signer,omitempty"`
	Error  string `json:"error,omitempty"`
}

// VerifyReport is the result of verifying a signature set.
type VerifyReport struct {
	OK              bool             `json:"ok"`
	ValidSignatures int              `json:"valid_signatures"`
	Checks          []SignatureCheck `json:"checks"`
	PolicyFailures  []string         `json:"policy_failures,omitempty"`
}

// Plan is a migration timeline: stages start at RFC 3339 UTC instants.
type Plan struct {
	Stages [][2]string `json:"stages"`
}

// FileEntry is one manifest file.
type FileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   uint64 `json:"size"`
}

// Manifest lists files.
type Manifest struct {
	Version   int         `json:"version"`
	Subject   string      `json:"subject"`
	CreatedAt string      `json:"created_at"`
	Files     []FileEntry `json:"files"`
}

// SignedManifest is a manifest with detached signatures over its canonical JSON.
type SignedManifest struct {
	Manifest   Manifest    `json:"manifest"`
	Signatures []Signature `json:"signatures"`
}

// ManifestDiff compares a manifest with observed files.
type ManifestDiff struct {
	Modified   []string `json:"modified"`
	Missing    []string `json:"missing"`
	Unexpected []string `json:"unexpected"`
}

// ManifestReport is the result of ManifestVerify.
type ManifestReport struct {
	OK         bool          `json:"ok"`
	Signatures VerifyReport  `json:"signatures"`
	Files      *ManifestDiff `json:"files"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func payload(data []byte) map[string]string { return map[string]string{"b64": b64(data)} }

// Version of the core.
func (s *Signer) Version() string { return s.m.Version }

// Algorithms lists the registry.
func (s *Signer) Algorithms(ctx context.Context) ([]AlgorithmInfo, error) {
	var out []AlgorithmInfo
	err := s.m.Call(ctx, "signing.algorithms", nil, &out)
	return out, err
}

// Keygen creates a key from crypto/rand.
func (s *Signer) Keygen(ctx context.Context, alg string) (KeyFile, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return KeyFile{}, err
	}
	return s.KeyFromSeed(ctx, alg, seed)
}

// KeyFromSeed derives a key deterministically from 32 bytes of seed material.
func (s *Signer) KeyFromSeed(ctx context.Context, alg string, seed []byte) (KeyFile, error) {
	if len(seed) != 32 {
		return KeyFile{}, fmt.Errorf("seed must be 32 bytes")
	}
	var k KeyFile
	err := s.m.Call(ctx, "signing.keygen", map[string]string{"alg": alg, "seed": b64(seed)}, &k)
	return k, err
}

// PublicKey validates a key file and returns its public part.
func (s *Signer) PublicKey(ctx context.Context, k KeyFile) (KeyFile, error) {
	var out KeyFile
	err := s.m.Call(ctx, "signing.public_key", k, &out)
	return out, err
}

// Sign signs bytes for a context.
func (s *Signer) Sign(ctx context.Context, key KeyFile, domain string, data []byte) (Signature, error) {
	var out Signature
	err := s.m.Call(ctx, "signing.sign", map[string]any{"key": key, "context": domain, "payload": payload(data)}, &out)
	return out, err
}

// SignJSON signs the RFC 8785 canonical form of v.
func (s *Signer) SignJSON(ctx context.Context, key KeyFile, domain string, v any) (Signature, error) {
	var out Signature
	err := s.m.Call(ctx, "signing.sign", map[string]any{"key": key, "context": domain, "payload": map[string]any{"json": v}}, &out)
	return out, err
}

// Verify checks a signature set over bytes. A nil policy means one valid signature.
func (s *Signer) Verify(ctx context.Context, trust *TrustStore, domain string, data []byte, sigs []Signature, policy *VerifyPolicy) (*VerifyReport, error) {
	in := map[string]any{"trust": trust, "context": domain, "payload": payload(data), "signatures": sigs}
	if policy != nil {
		in["policy"] = policy
	}
	var out VerifyReport
	if err := s.m.Call(ctx, "signing.verify_set", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StagePolicy returns the verification policy for a migration stage.
func (s *Signer) StagePolicy(ctx context.Context, stage string) (*VerifyPolicy, error) {
	var out VerifyPolicy
	if err := s.m.Call(ctx, "signing.stage_policy", map[string]string{"stage": stage}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlanPolicy returns the policy a plan puts in force for a record signed at `at`.
func (s *Signer) PlanPolicy(ctx context.Context, plan Plan, at string) (*VerifyPolicy, error) {
	var out VerifyPolicy
	if err := s.m.Call(ctx, "signing.stage_policy", map[string]any{"plan": plan, "at": at}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ManifestSign signs a manifest of files (createdAt empty means now).
func (s *Signer) ManifestSign(ctx context.Context, subject, createdAt string, files []FileEntry, keys ...KeyFile) (*SignedManifest, error) {
	if createdAt == "" {
		createdAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	var out SignedManifest
	if err := s.m.Call(ctx, "signing.manifest_sign", map[string]any{"subject": subject, "created_at": createdAt, "files": files, "keys": keys}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ManifestVerify verifies signatures and, with observed files, compares contents.
func (s *Signer) ManifestVerify(ctx context.Context, sm *SignedManifest, trust *TrustStore, policy *VerifyPolicy, observed []FileEntry) (*ManifestReport, error) {
	in := map[string]any{"signed": sm, "trust": trust}
	if policy != nil {
		in["policy"] = policy
	}
	if observed != nil {
		in["observed"] = observed
	}
	var out ManifestReport
	if err := s.m.Call(ctx, "signing.manifest_verify", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ScanDir hashes every regular file under root (symlinks are skipped, as in the Rust core).
func ScanDir(root string) ([]FileEntry, error) {
	var out []FileEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		out = append(out, FileEntry{Path: filepath.ToSlash(rel), SHA256: hex.EncodeToString(h[:]), Size: uint64(len(b))})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

// LoadKey reads a key file.
func LoadKey(path string) (KeyFile, error) {
	var k KeyFile
	b, err := os.ReadFile(path)
	if err != nil {
		return k, err
	}
	err = json.Unmarshal(b, &k)
	return k, err
}
