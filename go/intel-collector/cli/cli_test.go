package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector/evmtest"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

func TestOnceWithAllSources(t *testing.T) {
	dir := t.TempDir()
	ch := evmtest.New(1_700_000_000)
	srv := httptest.NewServer(ch)
	defer srv.Close()
	t.Setenv("TEST_RPC", srv.URL)
	t.Setenv("CEG_INTEL_PROVIDERS", "mock")
	ch.SetBalance("0x1111111111111111111111111111111111111111", bigWei(3))
	spend := filepath.Join(dir, "spend.jsonl")
	os.WriteFile(spend, []byte(`{"agent_id":"a1","destination":"0xabc","asset":"USDC","amount":"5"}`+"\n"), 0o600)
	e := mock.New().Find("sanctioned-entity")
	cfg := map[string]any{
		"state":  filepath.Join(dir, "state.json"),
		"output": filepath.Join(dir, "events.jsonl"),
		"intel":  map[string]any{"watch": []any{map[string]any{"chain": e.Chain, "address": e.Address}}},
		"evm": []any{map[string]any{"rpc_url_env": "TEST_RPC", "mainnet_stablecoins": true,
			"watch": []any{map[string]any{"address": "0x1111111111111111111111111111111111111111", "tags": []string{"treasury"}}}}},
		"ingest": []any{map[string]any{"path": spend, "kind": "agent.spend"}},
	}
	b, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "c.json")
	os.WriteFile(cfgPath, b, 0o600)
	var out, errb bytes.Buffer
	if code := Run(context.Background(), "intel-collector", []string{"-config", cfgPath, "-once"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	data, _ := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	kinds := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev collector.Event
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatal(err)
		}
		kinds[string(ev.Kind)]++
	}
	if kinds["intel.risk"] != 1 || kinds["intel.sanctions"] != 1 || kinds["balance"] != 1 || kinds["agent.spend"] != 1 {
		t.Fatalf("kinds %v", kinds)
	}
	out.Reset()
	if code := Run(context.Background(), "intel-collector", []string{"-validate", filepath.Join(dir, "events.jsonl")}, &out, &errb); code != 0 || !strings.Contains(out.String(), "0 invalid") {
		t.Fatalf("validate: %d %s %s", code, out.String(), errb.String())
	}
	// Second run: state prevents duplicates.
	if code := Run(context.Background(), "intel-collector", []string{"-config", cfgPath, "-once"}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	again, _ := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if len(again) != len(data) {
		t.Fatal("second run appended duplicate events")
	}
}

func TestConfigErrors(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown field": `{"intervl":"1s"}`,
		"bad op":        `{"intel":{"ops":["steal"],"watch":[{"chain":"ethereum","address":"0x1"}]}}`,
		"bad address":   `{"evm":[{"watch":[{"address":"nope"}]}]}`,
		"bad kind":      `{"ingest":[{"path":"x","kind":"weird"}]}`,
		"no sources":    `{}`,
		"missing env":   `{"evm":[{"rpc_url_env":"CEG_TEST_UNSET_RPC"}]}`,
	} {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(body), 0o600)
		var out, errb bytes.Buffer
		if code := Run(context.Background(), "intel-collector", []string{"-config", p, "-once"}, &out, &errb); code != 2 {
			t.Errorf("%s: exit %d (%s)", name, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if Run(context.Background(), "intel-collector", []string{"-kinds"}, &out, &errb) != 0 || !strings.Contains(out.String(), "chain.reorg") {
		t.Fatal("kinds")
	}
	bad := filepath.Join(dir, "bad.jsonl")
	os.WriteFile(bad, []byte(`{"spec_version":"ceg.event/1","id":"x","kind":"transfer","time":"2026-01-01T00:00:00Z","source":"s","data":{}}`+"\n"), 0o600)
	if Run(context.Background(), "intel-collector", []string{"-validate", bad}, &out, &errb) != 1 {
		t.Fatal("invalid event passed validation")
	}
}
