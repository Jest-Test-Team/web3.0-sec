package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/evidence"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

func ceg(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestHelpAndModules(t *testing.T) {
	if code, out, _ := ceg(t); code != 0 || !strings.Contains(out, "evidence") || !strings.Contains(out, "intel") {
		t.Fatalf("help: %d %s", code, out)
	}
	if code, _, _ := ceg(t, "nope"); code != 2 {
		t.Fatal("unknown module should exit 2")
	}
	if code, out, _ := ceg(t, "modules"); code != 0 || !strings.Contains(out, "N1") {
		t.Fatal(out)
	}
	if code, _, _ := ceg(t, "evidence"); code != 2 {
		t.Fatal("missing subcommand should exit 2")
	}
}

func TestIntelMockLookups(t *testing.T) {
	t.Setenv("CEG_INTEL_PROVIDERS", "mock")
	addr := mock.New().Find("sanctioned-entity")
	if addr == nil {
		t.Fatal("dataset has no sanctioned entity")
	}
	code, out, errOut := ceg(t, "intel", "risk", string(addr.Chain), addr.Address)
	if code != 0 {
		t.Fatal(errOut)
	}
	var r struct {
		Level      string `json:"level"`
		Sanctioned bool   `json:"sanctioned"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || !r.Sanctioned {
		t.Fatalf("%s %v", out, err)
	}
	if code, _, _ := ceg(t, "intel", "risk", "ethereum"); code != 2 {
		t.Fatal("bad args should exit 2")
	}
}

// Builds a bundle from the fixture with the library, then drives keygen/sign/custody/verify/
// digest/export-case through the CLI.
func TestEvidenceCLIOffline(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	raw, err := os.ReadFile("../evidence/testdata/anvil-block.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		ChainID  uint64            `json:"chain_id"`
		Block    json.RawMessage   `json:"block"`
		RawTxs   []string          `json:"raw_txs"`
		Receipts []json.RawMessage `json:"receipts"`
		TxHashes []string          `json:"tx_hashes"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	var hdr struct {
		Hash string `json:"hash"`
	}
	_ = json.Unmarshal(fx.Block, &hdr)
	eng, err := evidence.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)
	b, err := eng.Build(ctx, evidence.BuildInput{
		ID: "cli", Case: evidence.Case{CaseID: "C", Title: "cli"}, Actor: "a",
		Blocks:       []evidence.BlockInput{{Chain: "ethereum", ChainID: fx.ChainID, Block: fx.Block}},
		Transactions: []evidence.TxInput{{Chain: "ethereum", ChainID: fx.ChainID, BlockHash: hdr.Hash, TxHash: fx.TxHashes[0], RawTxs: fx.RawTxs, Receipts: fx.Receipts}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "b.json")
	if err := os.WriteFile(bundle, b, 0o644); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "k.json")
	if code, _, e := ceg(t, "evidence", "keygen", "-o", key); code != 0 {
		t.Fatal(e)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode().Perm())
	}
	if code, _, _ := ceg(t, "evidence", "keygen", "-o", key); code == 0 {
		t.Fatal("keygen must not overwrite an existing key")
	}
	pub := filepath.Join(dir, "k.pub.json")
	if pb, _ := os.ReadFile(pub); strings.Contains(string(pb), "secret") {
		t.Fatal("public key file contains the secret")
	}
	if code, _, e := ceg(t, "evidence", "sign", bundle, "-key", key, "-actor", "Analyst"); code != 0 {
		t.Fatal(e)
	}
	if code, _, e := ceg(t, "evidence", "custody", bundle, "-action", "transferred", "-actor", "Lab B", "-key", key); code != 0 {
		t.Fatal(e)
	}
	anchor := "31337:" + hdr.Hash
	code, out, e := ceg(t, "evidence", "verify", bundle, "-anchor", anchor, "-trust-key", pub, "-require-anchor", "-require-signature", "-json")
	if code != 0 {
		t.Fatalf("%s %s", out, e)
	}
	if code, _, _ := ceg(t, "evidence", "verify", bundle, "-strict", "-anchor", anchor, "-trust-key", pub); code != 1 {
		t.Fatal("strict without timestamp must fail")
	}
	code, d, _ := ceg(t, "evidence", "digest", bundle)
	if code != 0 || len(strings.TrimSpace(d)) != 64 {
		t.Fatal(d)
	}
	if code, out, _ := ceg(t, "evidence", "export-case", bundle); code != 0 || !strings.Contains(out, "uco-core") {
		t.Fatal(out)
	}
	// tamper
	bb, _ := os.ReadFile(bundle)
	_ = os.WriteFile(bundle, bytes.Replace(bb, []byte(`"cli"`), []byte(`"forged"`), 1), 0o644)
	if code, _, _ := ceg(t, "evidence", "verify", bundle, "-trust-key", pub); code != 1 {
		t.Fatal("tampered bundle must fail")
	}
	_ = os.WriteFile(bundle, []byte("{oops"), 0o644)
	if code, _, _ := ceg(t, "evidence", "verify", bundle); code != 1 {
		t.Fatal("malformed bundle must fail verification")
	}
}

func TestN8nWorkflowCopyMatchesPackage(t *testing.T) {
	want, err := os.ReadFile("../../packages/n8n-nodes-crypto-intel/examples/screen-addresses.workflow.json")
	if err != nil {
		t.Skip("package example not present:", err)
	}
	if !bytes.Equal(want, n8nWorkflow) {
		t.Fatal("go/ceg/assets/screen-addresses.workflow.json drifted from the package example; copy it again")
	}
}
