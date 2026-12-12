package custody_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"sync"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/chain"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/custody"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
)

const (
	eth   = uint64(1e18)
	bob   = "0x1111111111111111111111111111111111111111"
	mixer = "0x8e301e91e25068d91864f743fe650695b64133ca"
)

type rig struct {
	svc   *custody.Service
	sim   *chain.Sim
	audit *faults.Audit
	mem   *custody.MemoryAudit
}

func newRig(t *testing.T, mutate func(*custody.Config)) *rig {
	t.Helper()
	ctx := context.Background()
	seed := sha256.Sum256([]byte("custody unit test hot wallet"))
	hot, err := signer.NewLocal(hex.EncodeToString(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{sim: chain.NewSim(31337, map[string]*big.Int{hot.Address(): new(big.Int).Mul(big.NewInt(50), new(big.Int).SetUint64(eth))}), mem: &custody.MemoryAudit{}}
	r.audit = &faults.Audit{Audit: r.mem, S: faults.NewSwitch("audit", 1)}
	cfg := custody.Config{
		Signer: hot, Chain: r.sim, Audit: r.audit,
		KYT:        custody.MapKYT{Levels: map[string]string{mixer: "severe"}},
		TravelRule: custody.MapTravelRule{},
		Approvers:  []custody.Approver{custody.NewKeyApprover("a1"), custody.NewKeyApprover("a2"), custody.NewKeyApprover("a3")},
		Quorum:     2,
		Gas: &custody.Tank{Reserve: new(big.Int).SetUint64(eth), Fund: func(_ context.Context, a string, v *big.Int) error {
			r.sim.Fund(a, v)
			return nil
		}},
		PerTxMax: 2 * eth, WindowMax: 5 * eth, TravelRuleThreshold: eth, Confirmations: 2,
		Accounts: map[string]uint64{"alice": 10 * eth},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if r.svc, err = custody.New(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) run(n int) {
	for range n {
		r.svc.Process(context.Background())
		r.sim.Mine()
	}
}

func TestWithdrawalLifecycle(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	w, err := r.svc.Submit(ctx, custody.Request{ID: "w1", Account: "alice", To: bob, Amount: eth / 2})
	if err != nil || w.Status != custody.Approved || len(w.Approvals) < 2 {
		t.Fatalf("%v %+v", err, w)
	}
	r.run(5)
	got := r.svc.Withdrawals()[0]
	if got.Status != custody.Confirmed || r.svc.Debited()["alice"] != eth/2 {
		t.Fatalf("%+v %v", got, r.svc.Debited())
	}
	if err := custody.VerifyChain(r.mem.Events()); err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range r.mem.Events() {
		types = append(types, e.Type)
	}
	want := []string{"requested", "approved", "signed", "broadcast", "confirmed"}
	if len(types) != len(want) {
		t.Fatalf("audit trail %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("audit trail %v", types)
		}
	}
}

func TestPolicy(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	for _, c := range []struct {
		req  custody.Request
		want custody.Status
	}{
		{custody.Request{ID: "over-tx", Account: "alice", To: bob, Amount: 3 * eth}, custody.Rejected},
		{custody.Request{ID: "sanctioned", Account: "alice", To: mixer, Amount: eth / 10}, custody.Rejected},
		{custody.Request{ID: "unknown-account", Account: "mallory", To: bob, Amount: 1}, custody.Rejected},
	} {
		if w, err := r.svc.Submit(ctx, c.req); err != nil || w.Status != c.want {
			t.Errorf("%s: %v %s %s", c.req.ID, err, w.Status, w.Reason)
		}
	}
}

// Duplicate and concurrent submissions of one ID create one withdrawal; parallel requests
// cannot exceed the window.
func TestIdempotentAndAtomic(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := "dup"
			if i%2 == 1 {
				id = "w" + string(rune('a'+i%26)) + string(rune('a'+i/26))
			}
			r.svc.Submit(ctx, custody.Request{ID: id, Account: "alice", To: bob, Amount: eth / 2})
		}()
	}
	wg.Wait()
	var reserved uint64
	n := 0
	for _, w := range r.svc.Withdrawals() {
		if w.ID == "dup" {
			n++
		}
		if w.Status != custody.Rejected {
			reserved += w.Amount
		}
	}
	if n != 1 || reserved > 5*eth {
		t.Fatalf("dup=%d reserved=%d", n, reserved)
	}
}

// With the audit backend down nothing is accepted; with it back the request goes through.
func TestAuditDownRefuses(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	r.audit.S.Set(faults.Spec{Mode: faults.Down})
	if _, err := r.svc.Submit(ctx, custody.Request{ID: "w1", Account: "alice", To: bob, Amount: eth / 2}); !errors.Is(err, custody.ErrUnavailable) {
		t.Fatalf("accepted without evidence: %v", err)
	}
	if len(r.svc.Withdrawals()) != 0 {
		t.Fatal("withdrawal recorded without evidence")
	}
	r.audit.S.Clear()
	if w, err := r.svc.Submit(ctx, custody.Request{ID: "w1", Account: "alice", To: bob, Amount: eth / 2}); err != nil || w.Status != custody.Approved {
		t.Fatalf("%v %+v", err, w)
	}
}

func TestConfigValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := custody.New(ctx, custody.Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	sim := chain.NewSim(1, nil)
	_, err := custody.New(ctx, custody.Config{Signer: mustSigner(t), Chain: sim, KYT: custody.MapKYT{}, Audit: &custody.MemoryAudit{},
		Gas: &custody.Tank{}, Approvers: []custody.Approver{custody.NewKeyApprover("a1")}, Quorum: 2})
	if err == nil {
		t.Fatal("quorum above approver count accepted")
	}
}

func mustSigner(t *testing.T) custody.Signer {
	s, err := signer.NewLocal(hex.EncodeToString(make([]byte, 31)) + "01")
	if err != nil {
		t.Fatal(err)
	}
	return s
}
