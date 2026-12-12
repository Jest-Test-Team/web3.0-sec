package chain

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/ethtx"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
)

func TestSimReorgDropsTransactions(t *testing.T) {
	ctx := context.Background()
	k, _, _ := signer.GenerateLocal()
	s := NewSim(31337, map[string]*big.Int{k.Address(): big.NewInt(1e18)})
	to, _ := evm.ParseAddress("0x00000000000000000000000000000000000000aa")
	gp, _ := s.GasPrice(ctx)
	tx, _ := ethtx.Sign(ctx, k, ethtx.Tx{Nonce: 0, GasPrice: gp, Gas: 21000, To: to, Value: big.NewInt(1000)}, 31337)
	if _, err := s.SendRaw(ctx, tx.Raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SendRaw(ctx, tx.Raw); !errors.Is(err, ErrAlreadyKnown) {
		t.Fatal(err)
	}
	s.Mine()
	s.Mine()
	if r, _ := s.Receipt(ctx, tx.Hash); r == nil || r.Block != 1 {
		t.Fatal("not mined")
	}
	if b, _ := s.Balance(ctx, "0x00000000000000000000000000000000000000aa"); b.Int64() != 1000 {
		t.Fatal(b)
	}
	s.Reorg(2)
	if r, _ := s.Receipt(ctx, tx.Hash); r != nil {
		t.Fatal("reorged tx still mined")
	}
	if b, _ := s.Balance(ctx, "0x00000000000000000000000000000000000000aa"); b.Sign() != 0 {
		t.Fatal(b)
	}
	// Rebroadcasting the same signed transaction lands it again, exactly once.
	if _, err := s.SendRaw(ctx, tx.Raw); err != nil {
		t.Fatal(err)
	}
	s.Mine()
	tr, _ := s.Transfers(ctx, 0, []string{k.Address()})
	if len(tr) != 1 || tr[0].Value.Int64() != 1000 {
		t.Fatalf("%+v", tr)
	}
	// A different transaction with the same nonce can no longer land.
	tx2, _ := ethtx.Sign(ctx, k, ethtx.Tx{Nonce: 0, GasPrice: gp, Gas: 21000, To: to, Value: big.NewInt(5)}, 31337)
	if _, err := s.SendRaw(ctx, tx2.Raw); !errors.Is(err, ErrNonceTooLow) {
		t.Fatal(err)
	}
}

type down struct{ Chain }

func (down) BlockNumber(context.Context) (uint64, error) { return 0, errors.New("connection refused") }

func TestPoolFailover(t *testing.T) {
	s := NewSim(1, nil)
	s.Mine()
	p := NewPool(Endpoint{"primary", down{s}}, Endpoint{"backup", s})
	n, err := p.BlockNumber(context.Background())
	if err != nil || n != 1 || p.Active() != "backup" || p.Failovers != 1 {
		t.Fatal(n, err, p.Active())
	}
	p2 := NewPool(Endpoint{"a", down{s}}, Endpoint{"b", down{s}})
	if _, err := p2.BlockNumber(context.Background()); err == nil {
		t.Fatal("all down succeeded")
	}
}
