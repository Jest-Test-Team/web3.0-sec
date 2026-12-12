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
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(context.Background(), "siem-connector", args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRulesAndDemo(t *testing.T) {
	code, out, _ := run("-rules")
	if code != 0 || strings.Count(out, "\n") != 10 || !strings.Contains(out, "ChainReorgDetected") {
		t.Fatal(out)
	}
	code, out, errs := run("-demo", "-format", "ocsf")
	if code != 0 {
		t.Fatal(errs)
	}
	rules := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var f map[string]any
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			t.Fatal(err)
		}
		rules[f["finding_info"].(map[string]any)["analytic"].(map[string]any)["name"].(string)] = true
	}
	if len(rules) != 10 {
		t.Fatalf("demo rules %v", rules)
	}
}

func TestReplayAndCollect(t *testing.T) {
	dir := t.TempDir()
	// Events: a Safe threshold drop to 1 and a reorg.
	var lines []string
	one := uint64(1)
	for _, e := range []struct {
		kind collector.Kind
		p    any
	}{
		{collector.KindMultisigChange, collector.MultisigChange{Safe: "0xsafe", Change: "threshold_changed", Threshold: &one}},
		{collector.KindReorg, collector.Reorg{Depth: 5, ForkBlock: 10}},
	} {
		ev, _ := collector.NewEvent(e.kind, "t", collector.Now(), string(e.kind), e.p)
		b, _ := json.Marshal(ev)
		lines = append(lines, string(b))
	}
	evPath := filepath.Join(dir, "events.jsonl")
	os.WriteFile(evPath, []byte(strings.Join(lines, "\n")+"\n{bad\n"), 0o600)
	code, out, errs := run("-replay", evPath, "-format", "cef")
	if code != 1 || strings.Count(out, "CEF:0|") != 2 || !strings.Contains(errs, "1 invalid") {
		t.Fatalf("%d %s %s", code, out, errs)
	}

	// Full agent: collector config + rule pack file + JSONL output file, one cycle against a chain.
	ch := evmtest.New(1_700_000_000)
	srv := httptest.NewServer(ch)
	defer srv.Close()
	t.Setenv("SIEM_TEST_RPC", srv.URL)
	ch.Mine(evmtest.Log{Address: "0x4444444444444444444444444444444444444444", Topics: []string{collector.TopicUpgraded, evmtest.AddrTopic("0x7777777777777777777777777777777777777777")}})
	rulesPath := filepath.Join(dir, "rules.json")
	os.WriteFile(rulesPath, []byte(`{"ContractUpgradeDetected":{"expected":{"0x4444444444444444444444444444444444444444":["0x1111111111111111111111111111111111111111"]}}}`), 0o600)
	alertsPath := filepath.Join(dir, "alerts.jsonl")
	cfg := map[string]any{
		"collector": map[string]any{"state": filepath.Join(dir, "c.state"), "evm": []any{map[string]any{"rpc_url_env": "SIEM_TEST_RPC", "start_block": 1, "no_balances": true,
			"contracts": []any{map[string]any{"address": "0x4444444444444444444444444444444444444444", "tags": []string{"proxy"}}}}}},
		"rules_file":  rulesPath,
		"rules_state": filepath.Join(dir, "r.state"),
		"outputs":     []any{map[string]any{"type": "jsonl", "path": alertsPath}},
	}
	b, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "connector.json")
	os.WriteFile(cfgPath, b, 0o600)
	if code, _, errs := run("-config", cfgPath, "-once"); code != 0 {
		t.Fatal(errs)
	}
	got, _ := os.ReadFile(alertsPath)
	if !strings.Contains(string(got), `"rule":"ContractUpgradeDetected"`) || !strings.Contains(string(got), `"severity":"critical"`) {
		t.Fatal(string(got))
	}
	if _, err := os.Stat(filepath.Join(dir, "r.state")); err != nil {
		t.Fatal("rules state not saved")
	}
}

func TestConfigErrors(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown":       `{"collector":{},"outputz":[]}`,
		"bad output":    `{"collector":{"ingest":[{"path":"x"}]},"outputs":[{"type":"kafka"}]}`,
		"bad rules":     `{"collector":{"ingest":[{"path":"x"}]},"rules":{"disabled":["Nope"]}}`,
		"both rules":    `{"collector":{"ingest":[{"path":"x"}]},"rules":{},"rules_file":"r.json"}`,
		"bad collector": `{"collector":{"interval":"soon"}}`,
		"no sources":    `{"collector":{}}`,
	} {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(body), 0o600)
		if code, _, errs := run("-config", p, "-once"); code != 2 {
			t.Errorf("%s: exit %d %s", name, code, errs)
		}
	}
	if code, _, _ := run(); code != 2 {
		t.Fatal("no args should be a usage error")
	}
}
