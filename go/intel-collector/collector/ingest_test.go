package collector_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

func TestIngestSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spend.jsonl")
	write := func(s string, appendMode bool) {
		flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appendMode {
			flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(path, flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	src := &collector.IngestSource{Path: path, Kind: collector.KindAgentSpend, Label: "firewall"}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	// Missing file: no error, nothing emitted.
	if evs, err := c.Once(context.Background()); err != nil || len(evs) != 0 {
		t.Fatalf("missing file: %v %v", evs, err)
	}
	write(`{"agent_id":"agent-7","destination":"0xabc","asset":"USDC","amount":"12.5","time":"2026-12-01T10:00:00Z","tags":["agent:agent-7"]}
not json
{"agent_id":"agent-7","destination":"0xabc","asset":"USDC"}
{"agent_id":"agent-7","destination":"0xdef","asset":"USDC","amount":"900"`, false) // last line is partial
	evs, err := c.Once(context.Background())
	if err == nil {
		t.Fatal("invalid lines should be reported")
	}
	if len(evs) != 1 || src.Invalid != 2 {
		t.Fatalf("got %d events, %d invalid", len(evs), src.Invalid)
	}
	p, _ := collector.Payload[collector.AgentSpend](evs[0])
	if p.Amount != "12.5" || evs[0].Time != "2026-12-01T10:00:00Z" || evs[0].Source != "firewall" || evs[0].Tags[0] != "agent:agent-7" {
		t.Fatalf("event %+v %+v", evs[0], p)
	}
	write("}\n", true) // completes the partial line
	evs, err = c.Once(context.Background())
	if err != nil || len(evs) != 1 {
		t.Fatalf("completed line: %d %v", len(evs), err)
	}
	// A full event line passes through unchanged.
	full, _ := collector.NewEvent(collector.KindCustodyTx, "custody", collector.Now(), "tx-1",
		collector.CustodyTx{TxID: "tx-1", Wallet: "vault", Destination: "0x1", Asset: "BTC", Amount: "3"})
	line, _ := jsonLine(full)
	write(line, false) // rotation: file now shorter than the offset
	evs, err = c.Once(context.Background())
	if err != nil || len(evs) != 1 || evs[0].ID != full.ID || evs[0].Kind != collector.KindCustodyTx {
		t.Fatalf("full event after rotation: %v %v", evs, err)
	}
}
