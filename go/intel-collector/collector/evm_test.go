package collector_test

import (
	"context"
	"errors"
	"math/big"
	"net/http/httptest"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector/evmtest"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
)

const (
	wallet = "0x1111111111111111111111111111111111111111"
	other  = "0x2222222222222222222222222222222222222222"
	token  = "0x3333333333333333333333333333333333333333"
	proxy  = "0x4444444444444444444444444444444444444444"
	safe   = "0x5555555555555555555555555555555555555555"
	usdt   = "0x6666666666666666666666666666666666666666"
	impl   = "0x7777777777777777777777777777777777777777"
)

func transfer(tok, from, to string, amount int64) evmtest.Log {
	return evmtest.Log{Address: tok, Topics: []string{collector.TopicTransfer, evmtest.AddrTopic(from), evmtest.AddrTopic(to)},
		Data: evmtest.Data(evmtest.Word(big.NewInt(amount)))}
}

func setup(t *testing.T) (*evmtest.Chain, *collector.EVMSource) {
	t.Helper()
	ch := evmtest.New(1_700_000_000)
	ch.AddToken(token, "TKN", 6)
	srv := httptest.NewServer(ch)
	t.Cleanup(srv.Close)
	src := &collector.EVMSource{
		RPC:         &evm.RPC{URL: srv.URL},
		Watch:       []collector.Watch{{Address: wallet, Tags: []string{"treasury"}}},
		Contracts:   []collector.Watch{{Address: proxy, Tags: []string{"proxy"}}, {Address: safe, Tags: []string{"safe"}}},
		Stablecoins: []collector.Stablecoin{{Address: usdt, Symbol: "USDT", Decimals: 6}},
		StartBlock:  1,
	}
	return ch, src
}

func byKind(evs []collector.Event) map[collector.Kind][]collector.Event {
	m := map[collector.Kind][]collector.Event{}
	for _, e := range evs {
		m[e.Kind] = append(m[e.Kind], e)
	}
	return m
}

func TestTopicsAreKeccak(t *testing.T) {
	if collector.TopicTransfer != evm.TransferTopic {
		t.Fatalf("Transfer topic %s", collector.TopicTransfer)
	}
	// keccak256("Approval(address,address,uint256)") is well known.
	if collector.TopicApproval != "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925" {
		t.Fatalf("Approval topic %s", collector.TopicApproval)
	}
}

func TestEVMSourceDecodesEvents(t *testing.T) {
	ch, src := setup(t)
	ch.SetBalance(wallet, big.NewInt(2e18))
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	ch.Mine(
		transfer(token, other, wallet, 1_500_000), // 1.5 TKN in
		evmtest.Log{Address: token, Topics: []string{collector.TopicApproval, evmtest.AddrTopic(wallet), evmtest.AddrTopic(other)}, Data: evmtest.Data(evmtest.Word(max))},
		evmtest.Log{Address: proxy, Topics: []string{collector.TopicUpgraded, evmtest.AddrTopic(impl)}},
		evmtest.Log{Address: safe, Topics: []string{collector.TopicAddedOwner}, Data: evmtest.Data(evmtest.AddrWord(other))}, // Safe 1.3: not indexed
		evmtest.Log{Address: safe, Topics: []string{collector.TopicChangedThreshold}, Data: evmtest.Data(evmtest.Word(big.NewInt(1)))},
		evmtest.Log{Address: usdt, Topics: []string{collector.TopicAddedBlackList}, Data: evmtest.Data(evmtest.AddrWord(other))},
		evmtest.Log{Address: usdt, Topics: []string{collector.TopicPause}},
		evmtest.Log{Address: usdt, Topics: []string{collector.TopicIssue}, Data: evmtest.Data(evmtest.Word(big.NewInt(1e12)))},
		transfer(token, other, impl, 5), // unrelated: not emitted
	)
	sink := &collector.MemorySink{}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: sink}
	evs, err := c.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if err := e.Validate(); err != nil {
			t.Fatalf("%s: %v", e.Kind, err)
		}
	}
	k := byKind(evs)
	tr, _ := collector.Payload[collector.Transfer](k[collector.KindTransfer][0])
	if len(k[collector.KindTransfer]) != 1 || tr.Amount != "1.5" || tr.Asset != "TKN" || tr.Direction != "in" {
		t.Fatalf("transfer %+v", tr)
	}
	if got := k[collector.KindTransfer][0]; got.Subject.Address != wallet || got.Tags[0] != "treasury" || got.Block.Number != 1 {
		t.Fatalf("transfer envelope %+v", got)
	}
	ap, _ := collector.Payload[collector.Approval](k[collector.KindApproval][0])
	if !ap.Unlimited || ap.Spender != other {
		t.Fatalf("approval %+v", ap)
	}
	up, _ := collector.Payload[collector.ContractUpgrade](k[collector.KindContractUpgrade][0])
	if up.New != impl || up.Change != "implementation" {
		t.Fatalf("upgrade %+v", up)
	}
	ms := k[collector.KindMultisigChange]
	if len(ms) != 2 {
		t.Fatalf("multisig %d", len(ms))
	}
	m0, _ := collector.Payload[collector.MultisigChange](ms[0])
	m1, _ := collector.Payload[collector.MultisigChange](ms[1])
	if m0.Change != "owner_added" || m0.Account != other || m1.Change != "threshold_changed" || *m1.Threshold != 1 {
		t.Fatalf("multisig %+v %+v", m0, m1)
	}
	fr, _ := collector.Payload[collector.StablecoinFreeze](k[collector.KindStablecoinFreeze][0])
	if fr.Account != other || fr.Action != "frozen" || fr.Symbol != "USDT" {
		t.Fatalf("freeze %+v", fr)
	}
	if len(k[collector.KindStablecoinPause]) != 1 || len(k[collector.KindStablecoinSupply]) != 1 {
		t.Fatalf("pause/supply %v", k)
	}
	bal, _ := collector.Payload[collector.Balance](k[collector.KindBalance][0])
	if bal.Balance != "2" || bal.Previous != "" {
		t.Fatalf("balance %+v", bal)
	}

	// Nothing new: nothing emitted. Then a balance drop gives previous and delta.
	if evs, _ := c.Once(context.Background()); len(evs) != 0 {
		t.Fatalf("repeat poll emitted %d", len(evs))
	}
	ch.SetBalance(wallet, big.NewInt(5e17))
	ch.Mine(transfer(token, wallet, other, 250_000))
	evs, err = c.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k = byKind(evs)
	bal, _ = collector.Payload[collector.Balance](k[collector.KindBalance][0])
	tr, _ = collector.Payload[collector.Transfer](k[collector.KindTransfer][0])
	if bal.Delta != "-1.5" || bal.Previous != "2" || tr.Direction != "out" || tr.Amount != "0.25" {
		t.Fatalf("balance %+v transfer %+v", bal, tr)
	}
}

func TestEVMSourceDetectsReorg(t *testing.T) {
	ch, src := setup(t)
	src.NoBalances = true
	ch.Mine()
	ch.Mine(transfer(token, other, wallet, 1_000_000)) // block 2
	ch.Mine(transfer(token, other, wallet, 2_000_000)) // block 3
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	before, err := c.Once(context.Background())
	if err != nil || len(before) != 2 {
		t.Fatalf("before: %d %v", len(before), err)
	}
	// Blocks 2 and 3 are replaced by three blocks; only one carries a (different) transfer.
	ch.Reorg(2, nil, []evmtest.Log{transfer(token, other, wallet, 7_000_000)}, nil)
	evs, err := c.Once(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k := byKind(evs)
	if len(k[collector.KindReorg]) != 1 {
		t.Fatalf("no reorg event: %v", evs)
	}
	r, _ := collector.Payload[collector.Reorg](k[collector.KindReorg][0])
	if r.Depth != 2 || r.ForkBlock != 1 || len(r.Orphaned) != 2 || r.Orphaned[0].EventID != before[0].ID {
		t.Fatalf("reorg %+v", r)
	}
	tr, _ := collector.Payload[collector.Transfer](k[collector.KindTransfer][0])
	if len(k[collector.KindTransfer]) != 1 || tr.Amount != "7" || k[collector.KindTransfer][0].Block.Number != 3 {
		t.Fatalf("new branch %+v", k[collector.KindTransfer])
	}
}

func TestEVMSourceRespectsConfirmationsAndBatches(t *testing.T) {
	ch, src := setup(t)
	src.NoBalances, src.Confirmations, src.MaxBlocks = true, 2, 2
	for i := range 5 {
		ch.Mine(transfer(token, other, wallet, int64(i+1)))
	}
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: &collector.MemorySink{}}
	n := 0
	for range 4 {
		evs, err := c.Once(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		n += len(evs)
	}
	if n != 3 { // head 5, 2 confirmations: blocks 1..3
		t.Fatalf("emitted %d, want 3", n)
	}
}

func TestSinkFailureReplays(t *testing.T) {
	ch, src := setup(t)
	src.NoBalances = true
	ch.Mine(transfer(token, other, wallet, 1))
	fail := true
	var got []collector.Event
	sink := collector.SinkFunc(func(_ context.Context, evs []collector.Event) error {
		if fail {
			fail = false
			return errors.New("siem down")
		}
		got = append(got, evs...)
		return nil
	})
	c := &collector.Collector{Sources: []collector.Source{src}, Sink: sink}
	if _, err := c.Once(context.Background()); err == nil {
		t.Fatal("want sink error")
	}
	if _, err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || c.Stats().SinkErrors != 1 {
		t.Fatalf("replay got %d events", len(got))
	}
}
