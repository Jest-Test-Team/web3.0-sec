package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func at(min int) time.Time { return time.Date(2026, 12, 1, 10, min, 0, 0, time.UTC) }

func rules(as []Alert) string {
	var r []string
	for _, a := range as {
		r = append(r, a.Rule)
	}
	return strings.Join(r, ",")
}

func mustNew(t *testing.T) *Monitor {
	m, err := New(Config{LargeTransfer: map[string]string{"usdc": "1000"}})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func process(t *testing.T, m *Monitor, evs ...Event) []Alert {
	t.Helper()
	var out []Alert
	for _, e := range evs {
		a, err := m.Process(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, a...)
	}
	return out
}

func TestHappyPathIsSilent(t *testing.T) {
	m := mustNew(t)
	as := process(t, m,
		Event{Bridge: "b", Kind: Lock, TransferID: "1", Token: "USDC", Amount: "100", To: "0xa", DstChain: "arb", Time: at(0)},
		Event{Bridge: "b", Kind: Mint, TransferID: "1", Token: "USDC", Amount: "99.5", To: "0xA", Chain: "arb", Time: at(2)},
		Event{Bridge: "b", Kind: Burn, TransferID: "2", Token: "USDC", Amount: "40", Time: at(3)},
		Event{Bridge: "b", Kind: Release, TransferID: "2", Token: "USDC", Amount: "40", Time: at(5)})
	as = append(as, m.Sweep(at(90), true)...)
	if len(as) != 0 {
		t.Fatalf("unexpected: %s", rules(as))
	}
}

func TestDetections(t *testing.T) {
	m := mustNew(t)
	got := rules(process(t, m,
		Event{Bridge: "b", Kind: Mint, TransferID: "x", Token: "USDC", Amount: "500", Time: at(0)}, // unbacked + invariant
		Event{Bridge: "b", Kind: Lock, TransferID: "r", Token: "USDC", Amount: "5", Time: at(1)},
		Event{Bridge: "b", Kind: Mint, TransferID: "r", Token: "USDC", Amount: "5", Time: at(2)},
		Event{Bridge: "b", Kind: Mint, TransferID: "r", Token: "USDC", Amount: "5", Time: at(3)},    // replay
		Event{Bridge: "b", Kind: Lock, TransferID: "i", Token: "USDC", Amount: "5000", Time: at(4)}, // large
		Event{Bridge: "b", Kind: Mint, TransferID: "i", Token: "USDC", Amount: "6000", Time: at(5)}, // inflated
		Event{Bridge: "b", Kind: Lock, TransferID: "s", Token: "USDC", Amount: "10", Time: at(6)},
		Event{Bridge: "b", Kind: Mint, TransferID: "s", Token: "USDC", Amount: "8", Time: at(7)}, // shortfall 20%
		Event{Bridge: "b", Kind: Pause, Chain: "eth", Time: at(8)},
		Event{Bridge: "b", Kind: Lock, TransferID: "p", Token: "USDC", Amount: "1", Time: at(9)},
		Event{Bridge: "b", Kind: Mint, TransferID: "p", Token: "USDC", Amount: "1", Time: at(10)}, // while paused
		Event{Bridge: "b", Kind: ValidatorChange, Threshold: 2, OldThreshold: 5, Validators: 9, Time: at(11)},
	))
	for _, want := range []string{"SUPPLY_INVARIANT", "REPLAYED_MESSAGE", "LARGE_TRANSFER", "AMOUNT_INFLATED", "AMOUNT_SHORTFALL", "BRIDGE_PAUSED", "ACTIVITY_WHILE_PAUSED", "VALIDATOR_SET_CHANGED"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	// Breached by the unbacked mint, restored by the 5000 lock, breached again by the inflated mint.
	if strings.Count(got, "SUPPLY_INVARIANT") != 2 {
		t.Errorf("invariant should alert once per breach: %s", got)
	}
	sw := rules(m.Sweep(at(11), false))
	if strings.Contains(sw, "UNBACKED_MINT") {
		t.Fatal("unbacked before SLA in streaming mode")
	}
	if sw = rules(m.Sweep(at(45), false)); !strings.Contains(sw, "UNBACKED_MINT") {
		t.Fatalf("sweep: %s", sw)
	}
	if again := m.Sweep(at(90), true); len(again) != 0 {
		t.Fatal("sweep must alert once per transfer")
	}
}

func TestOutOfOrderLegsReconcile(t *testing.T) {
	m := mustNew(t)
	as := process(t, m,
		Event{Bridge: "b", Kind: Mint, TransferID: "1", Token: "USDC", Amount: "10", To: "0xb", Time: at(1)},
		Event{Bridge: "b", Kind: Lock, TransferID: "1", Token: "USDC", Amount: "10", To: "0xa", Time: at(0)})
	if !strings.Contains(rules(as), "RECIPIENT_MISMATCH") {
		t.Fatal(rules(as))
	}
}

func TestParseAndDecode(t *testing.T) {
	ev, err := ParseEvent("Transfer(address indexed from, address indexed to, uint256 value)")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Topic0 != "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" {
		t.Fatalf("topic0 %s", ev.Topic0)
	}
	if _, err := ParseEvent("X(string s)"); err == nil {
		t.Fatal("dynamic type accepted")
	}
	pad := func(h string) string { return "0x" + strings.Repeat("0", 64-len(h)) + h }
	vals, err := ev.Decode(Log{Topics: []string{ev.Topic0, pad("aa"), pad("bb")}, Data: pad("f4240")})
	if err != nil || vals["from"] != "0x00000000000000000000000000000000000000aa" || vals["value"] != "1000000" {
		t.Fatalf("%v %v", vals, err)
	}
}

// fakeChain serves eth_blockNumber, eth_getLogs and eth_getBlockByNumber.
func fakeChain(t *testing.T, logs []Log) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(b, &req)
		var res any
		switch req.Method {
		case "eth_blockNumber":
			res = "0x10"
		case "eth_getLogs":
			res = logs
		case "eth_getBlockByNumber":
			res = map[string]string{"timestamp": fmt.Sprintf("0x%x", at(0).Unix())}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
	}))
}

func TestPoller(t *testing.T) {
	sig := "Minted(bytes32 indexed id, address indexed to, uint256 amount)"
	ev, _ := ParseEvent(sig)
	pad := func(h string) string { return "0x" + strings.Repeat("0", 64-len(h)) + h }
	srv := fakeChain(t, []Log{{Topics: []string{ev.Topic0, pad("01"), pad("cc")}, Data: pad("989680"), BlockNumber: "0xe", TransactionHash: "0xabc"}})
	defer srv.Close()
	p, err := NewPoller(Source{Name: "m", Chain: "arbitrum", RPC: srv.URL, Bridge: "b", Contract: "0x1", Kind: Mint, Token: "USDC", Decimals: 6,
		Event: sig, Fields: map[string]string{"transfer_id": "id", "to": "to", "amount": "amount"}, StartBlock: 1}, 2)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := p.Poll(context.Background())
	if err != nil || len(evs) != 1 {
		t.Fatalf("%v %v", evs, err)
	}
	e := evs[0]
	if e.Amount != "10.000000" || e.TransferID != pad("01") || !e.Time.Equal(at(0)) || e.Kind != Mint {
		t.Fatalf("%+v", e)
	}
	if _, err := NewPoller(Source{Name: "bad", RPC: "x", Contract: "x", Bridge: "b", Kind: Mint, Event: sig, Fields: map[string]string{"amount": "nope"}}, 2); err == nil {
		t.Fatal("unknown field accepted")
	}
}
