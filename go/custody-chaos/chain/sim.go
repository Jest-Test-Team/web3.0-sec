package chain

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/ethtx"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// Sim is a deterministic in-memory EVM-like chain for value transfers. Blocks are mined
// explicitly; Reorg drops the latest blocks and their transactions (as anvil's evm_revert does),
// so a custody service has to notice and rebroadcast.
type Sim struct {
	mu       sync.Mutex
	id       uint64
	gasPrice *big.Int
	genesis  map[string]*big.Int
	blocks   []simBlock
	mempool  map[string]*ethtx.Signed
	bal      map[string]*big.Int
	nonce    map[string]uint64
	// Reorged counts transactions dropped by reorgs.
	Reorged int
}

type simBlock struct {
	num uint64
	txs []*ethtx.Signed
}

// NewSim creates a chain with the given funded accounts.
func NewSim(chainID uint64, funds map[string]*big.Int) *Sim {
	s := &Sim{id: chainID, gasPrice: big.NewInt(1_000_000_000), genesis: map[string]*big.Int{}, mempool: map[string]*ethtx.Signed{}}
	for a, v := range funds {
		s.genesis[strings.ToLower(a)] = new(big.Int).Set(v)
	}
	s.replay()
	return s
}

func key(a string) string { return strings.ToLower(a) }

func (s *Sim) replay() {
	s.bal, s.nonce = map[string]*big.Int{}, map[string]uint64{}
	for a, v := range s.genesis {
		s.bal[a] = new(big.Int).Set(v)
	}
	for _, b := range s.blocks {
		for _, t := range b.txs {
			s.apply(t)
		}
	}
}

func fee(t *ethtx.Signed) *big.Int {
	return new(big.Int).Mul(new(big.Int).SetUint64(21000), t.Tx.GasPrice)
}

func (s *Sim) balanceOf(a string) *big.Int {
	if b := s.bal[key(a)]; b != nil {
		return b
	}
	return new(big.Int)
}

func (s *Sim) canApply(t *ethtx.Signed) bool {
	cost := new(big.Int).Add(t.Tx.Value, fee(t))
	return t.Tx.Nonce == s.nonce[key(t.From)] && s.balanceOf(t.From).Cmp(cost) >= 0 && t.Tx.Gas >= 21000
}

func (s *Sim) apply(t *ethtx.Signed) {
	from, to := key(t.From), key(evm.Checksum(t.Tx.To))
	s.bal[from] = new(big.Int).Sub(s.balanceOf(from), new(big.Int).Add(t.Tx.Value, fee(t)))
	s.bal[to] = new(big.Int).Add(s.balanceOf(to), t.Tx.Value)
	s.nonce[from]++
}

// Mine produces one block from the mempool and returns its number.
func (s *Sim) Mine() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := make([]*ethtx.Signed, 0, len(s.mempool))
	for _, t := range s.mempool {
		pending = append(pending, t)
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].From != pending[j].From {
			return pending[i].From < pending[j].From
		}
		return pending[i].Tx.Nonce < pending[j].Tx.Nonce
	})
	b := simBlock{num: uint64(len(s.blocks)) + 1}
	for progress := true; progress; {
		progress = false
		for _, t := range pending {
			if _, ok := s.mempool[t.Hash]; ok && s.canApply(t) {
				s.apply(t)
				b.txs = append(b.txs, t)
				delete(s.mempool, t.Hash)
				progress = true
			}
		}
	}
	// Transactions whose nonce is now used by another transaction can never be mined.
	for h, t := range s.mempool {
		if t.Tx.Nonce < s.nonce[key(t.From)] {
			delete(s.mempool, h)
		}
	}
	s.blocks = append(s.blocks, b)
	return b.num
}

// Reorg removes the latest depth blocks; their transactions are dropped, not re-queued.
func (s *Sim) Reorg(depth int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if depth > len(s.blocks) {
		depth = len(s.blocks)
	}
	for _, b := range s.blocks[len(s.blocks)-depth:] {
		s.Reorged += len(b.txs)
	}
	s.blocks = s.blocks[:len(s.blocks)-depth]
	s.replay()
}

// SetGasPrice changes the gas price.
func (s *Sim) SetGasPrice(p *big.Int) {
	s.mu.Lock()
	s.gasPrice = new(big.Int).Set(p)
	s.mu.Unlock()
}

// Fund credits an account (a faucet or gas station top-up outside the custody flow).
func (s *Sim) Fund(addr string, v *big.Int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := key(addr)
	if s.genesis[a] == nil {
		s.genesis[a] = new(big.Int)
	}
	s.genesis[a].Add(s.genesis[a], v)
	s.replay()
}

func (s *Sim) ChainID(context.Context) (uint64, error) { return s.id, nil }
func (s *Sim) BlockNumber(context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.blocks)), nil
}
func (s *Sim) GasPrice(context.Context) (*big.Int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return new(big.Int).Set(s.gasPrice), nil
}
func (s *Sim) Balance(_ context.Context, a string) (*big.Int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return new(big.Int).Set(s.balanceOf(a)), nil
}

func (s *Sim) Nonce(_ context.Context, a string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.nonce[key(a)]
	for {
		found := false
		for _, t := range s.mempool {
			if key(t.From) == key(a) && t.Tx.Nonce == n {
				found = true
				break
			}
		}
		if !found {
			return n, nil
		}
		n++
	}
}

func (s *Sim) SendRaw(_ context.Context, raw []byte) (string, error) {
	t, err := ethtx.Decode(raw)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.ChainID != s.id {
		return "", fmt.Errorf("invalid chain id %d", t.ChainID)
	}
	if _, ok := s.mempool[t.Hash]; ok || s.mined(t.Hash) != nil {
		return t.Hash, ErrAlreadyKnown
	}
	if t.Tx.Nonce < s.nonce[key(t.From)] {
		return t.Hash, ErrNonceTooLow
	}
	s.mempool[t.Hash] = t
	return t.Hash, nil
}

func (s *Sim) mined(h string) *Receipt {
	for _, b := range s.blocks {
		for _, t := range b.txs {
			if t.Hash == h {
				return &Receipt{Hash: h, Block: b.num, Status: 1, GasUsed: 21000, GasPrice: new(big.Int).Set(t.Tx.GasPrice)}
			}
		}
	}
	return nil
}

func (s *Sim) Receipt(_ context.Context, h string) (*Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mined(strings.ToLower(h)), nil
}

// Transfers lists canonical transfers from addrs since block from.
func (s *Sim) Transfers(_ context.Context, from uint64, addrs []string) ([]Transfer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, a := range addrs {
		want[key(a)] = true
	}
	var out []Transfer
	for _, b := range s.blocks {
		if b.num < from {
			continue
		}
		for _, t := range b.txs {
			if want[key(t.From)] {
				out = append(out, Transfer{Hash: t.Hash, From: t.From, To: evm.Checksum(t.Tx.To), Value: new(big.Int).Set(t.Tx.Value), Fee: fee(t), Block: b.num})
			}
		}
	}
	return out, nil
}

// MempoolSize is the number of pending transactions.
func (s *Sim) MempoolSize() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.mempool)
}
