// Package chain is the custody service's view of an EVM chain: a deterministic in-memory chain
// with reorgs (Sim), a JSON-RPC client for anvil or any node (RPC), and a failover Pool.
package chain

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Receipt of a mined transaction.
type Receipt struct {
	Hash     string
	Block    uint64
	Status   uint64
	GasUsed  uint64
	GasPrice *big.Int
}

// Chain is what a custody service needs from a node.
type Chain interface {
	ChainID(ctx context.Context) (uint64, error)
	BlockNumber(ctx context.Context) (uint64, error)
	// Nonce is the pending nonce of addr.
	Nonce(ctx context.Context, addr string) (uint64, error)
	GasPrice(ctx context.Context) (*big.Int, error)
	Balance(ctx context.Context, addr string) (*big.Int, error)
	// SendRaw broadcasts a signed transaction and returns its hash.
	SendRaw(ctx context.Context, raw []byte) (string, error)
	// Receipt returns the canonical receipt, or nil when the transaction is not mined.
	Receipt(ctx context.Context, hash string) (*Receipt, error)
}

// Transfer is a canonical value transfer.
type Transfer struct {
	Hash  string   `json:"hash"`
	From  string   `json:"from"`
	To    string   `json:"to"`
	Value *big.Int `json:"value"`
	Fee   *big.Int `json:"fee"`
	Block uint64   `json:"block"`
}

// Scanner lists canonical transfers sent from addrs since block from.
type Scanner interface {
	Transfers(ctx context.Context, from uint64, addrs []string) ([]Transfer, error)
}

var (
	// ErrAlreadyKnown: the node already has this exact transaction.
	ErrAlreadyKnown = errors.New("already known")
	// ErrNonceTooLow: the nonce is already used on chain (by this or another transaction).
	ErrNonceTooLow = errors.New("nonce too low")
)

// Classify maps node error messages to ErrAlreadyKnown / ErrNonceTooLow.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	m := strings.ToLower(err.Error())
	switch {
	case strings.Contains(m, "already known"), strings.Contains(m, "already imported"), strings.Contains(m, "alreadyknown"):
		return fmt.Errorf("%w: %v", ErrAlreadyKnown, err)
	case strings.Contains(m, "nonce too low"):
		return fmt.Errorf("%w: %v", ErrNonceTooLow, err)
	}
	return err
}

// Endpoint is a named node.
type Endpoint struct {
	Name string
	C    Chain
}

// Pool fails over between endpoints in order: a transport error moves to the next one.
// Node verdicts (already known, nonce too low, reverted) are not failed over.
type Pool struct {
	Endpoints []Endpoint
	// Timeout bounds each call to one endpoint (0: none).
	Timeout   time.Duration
	mu        sync.Mutex
	active    int
	Failovers int
}

// NewPool builds a pool.
func NewPool(eps ...Endpoint) *Pool { return &Pool{Endpoints: eps} }

// Active is the endpoint currently preferred.
func (p *Pool) Active() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.Endpoints[p.active].Name
}

func do[T any](ctx context.Context, p *Pool, f func(context.Context, Chain) (T, error)) (T, error) {
	p.mu.Lock()
	start := p.active
	p.mu.Unlock()
	var errs []error
	var zero T
	for i := range p.Endpoints {
		idx := (start + i) % len(p.Endpoints)
		c, cancel := ctx, context.CancelFunc(func() {})
		if p.Timeout > 0 {
			c, cancel = context.WithTimeout(ctx, p.Timeout)
		}
		v, err := f(c, p.Endpoints[idx].C)
		cancel()
		if err == nil || errors.Is(Classify(err), ErrAlreadyKnown) || errors.Is(Classify(err), ErrNonceTooLow) {
			if idx != start {
				p.mu.Lock()
				p.active = idx
				p.Failovers++
				p.mu.Unlock()
			}
			return v, Classify(err)
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", p.Endpoints[idx].Name, err))
	}
	return zero, fmt.Errorf("chain: all endpoints failed: %w", errors.Join(errs...))
}

func (p *Pool) ChainID(ctx context.Context) (uint64, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (uint64, error) { return c.ChainID(ctx) })
}
func (p *Pool) BlockNumber(ctx context.Context) (uint64, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (uint64, error) { return c.BlockNumber(ctx) })
}
func (p *Pool) Nonce(ctx context.Context, a string) (uint64, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (uint64, error) { return c.Nonce(ctx, a) })
}
func (p *Pool) GasPrice(ctx context.Context) (*big.Int, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (*big.Int, error) { return c.GasPrice(ctx) })
}
func (p *Pool) Balance(ctx context.Context, a string) (*big.Int, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (*big.Int, error) { return c.Balance(ctx, a) })
}
func (p *Pool) SendRaw(ctx context.Context, raw []byte) (string, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (string, error) { return c.SendRaw(ctx, raw) })
}
func (p *Pool) Receipt(ctx context.Context, h string) (*Receipt, error) {
	return do(ctx, p, func(ctx context.Context, c Chain) (*Receipt, error) { return c.Receipt(ctx, h) })
}
