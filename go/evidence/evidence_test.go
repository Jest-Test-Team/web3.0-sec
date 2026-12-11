package evidence

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type fixture struct {
	ChainID      uint64            `json:"chain_id"`
	Block        json.RawMessage   `json:"block"`
	RawTxs       []string          `json:"raw_txs"`
	Receipts     []json.RawMessage `json:"receipts"`
	TxHashes     []string          `json:"tx_hashes"`
	AccountProof json.RawMessage   `json:"account_proof"`
}

func load(t *testing.T) (fixture, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/anvil-block.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var b struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(f.Block, &b)
	return f, b.Hash
}

// testKey derives a ceg-signing Ed25519 key file (kid = hex(sha256("ed25519"||0||pub))[:16] is
// computed by the module; we obtain it via signing.keygen).
func testKey(t *testing.T, e *Engine) KeyFile {
	t.Helper()
	var kf KeyFile
	seed := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	if err := e.m.Call(context.Background(), "signing.keygen", map[string]string{"alg": "ed25519", "seed": seed}, &kf); err != nil {
		t.Fatal(err)
	}
	return kf
}

func TestBuildSignVerify(t *testing.T) {
	ctx := context.Background()
	e, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	f, hash := load(t)
	fin := uint64(1 << 40)
	in := BuildInput{
		ID: "go-1", Case: Case{CaseID: "C-GO", Title: "Go binding"}, Actor: "Analyst",
		Blocks:       []BlockInput{{Chain: "ethereum", ChainID: f.ChainID, Block: f.Block, Finalized: &fin}},
		Transactions: []TxInput{{Chain: "ethereum", ChainID: f.ChainID, BlockHash: hash, TxHash: f.TxHashes[0], RawTxs: f.RawTxs, Receipts: f.Receipts}},
		Accounts:     []AccountInput{{Chain: "ethereum", ChainID: f.ChainID, BlockHash: hash, Proof: f.AccountProof}},
		Intel:        []IntelInput{{Op: "risk_score", Data: map[string]any{"level": "high"}, Provenance: []Provenance{{Provider: "mock", Method: "risk_score", RetrievedAt: Now()}}}},
		Files:        []FileInput{{Name: "notes.txt", MediaType: "text/plain", Content: []byte("notes")}},
		Assertions: []AssertionInput{
			{Statement: "tx included", Basis: Fact, Confidence: 1, Supports: []string{"tx:" + f.TxHashes[0]}},
		},
	}
	b, err := e.Build(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t, e)
	b, err = e.Sign(ctx, b, key, "Analyst")
	if err != nil {
		t.Fatal(err)
	}
	b, err = e.Custody(ctx, b, "Lab B", "transferred", "courier", &key)
	if err != nil {
		t.Fatal(err)
	}
	pub := key
	pub.Secret = ""
	r, err := e.Verify(ctx, VerifyInput{
		Bundle: b, Anchors: []Anchor{{ChainID: f.ChainID, BlockHash: hash}}, TrustKeys: []KeyFile{pub},
		Files: map[string][]byte{"notes.txt": []byte("notes")}, RequireAnchor: true, RequireSignature: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Valid || !r.Anchored || !r.Signed {
		t.Fatalf("expected valid anchored signed: %+v", r.Failures())
	}
	if r.Facts != 1 || r.ObservedClaims != 1 {
		t.Fatalf("facts=%d observed=%d", r.Facts, r.ObservedClaims)
	}
	// tamper -> invalid
	tampered := []byte(strings.Replace(string(b), `"Go binding"`, `"Forged"`, 1))
	r, err = e.Verify(ctx, VerifyInput{Bundle: tampered, TrustKeys: []KeyFile{pub}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Valid {
		t.Fatal("tampered bundle verified")
	}
	if d, err := e.Digest(ctx, b); err != nil || len(d) != 64 {
		t.Fatalf("digest %q %v", d, err)
	}
	if doc, err := e.ExportCASE(ctx, b); err != nil || !strings.Contains(string(doc), "case-investigation:Investigation") {
		t.Fatalf("export: %v", err)
	}
	if h, err := e.HeaderHash(ctx, f.Block); err != nil || h != hash {
		t.Fatalf("header hash %s != %s (%v)", h, hash, err)
	}
}

func TestBuildRejectsInconsistentData(t *testing.T) {
	ctx := context.Background()
	e, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	f, hash := load(t)
	_, err = e.Build(ctx, BuildInput{
		ID: "x", Case: Case{CaseID: "c", Title: "t"}, Actor: "a",
		Blocks:       []BlockInput{{Chain: "ethereum", ChainID: f.ChainID, Block: f.Block}},
		Transactions: []TxInput{{Chain: "ethereum", ChainID: f.ChainID, BlockHash: hash, TxHash: f.TxHashes[0], RawTxs: f.RawTxs[1:], Receipts: f.Receipts}},
	})
	if err == nil || !strings.Contains(err.Error(), "transactionsRoot") {
		t.Fatalf("expected transactionsRoot error, got %v", err)
	}
}
