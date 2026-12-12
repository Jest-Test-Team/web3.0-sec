// Package store keeps the payment firewall's state: reservations against budgets, rate limits,
// idempotency keys and single-use nonces. Every check-and-reserve happens atomically, so parallel
// payments can never spend past a limit. Implementations: in-memory (single process) and
// Postgres (shared by gateway replicas).
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Status of a payment record.
type Status string

const (
	Pending  Status = "pending"  // reserved; counts against budgets
	Settled  Status = "settled"  // paid
	Released Status = "released" // failed or refused downstream; refunded to the budget
)

// Budget is a limit over all non-released payments that carry Scope and were created at or after
// Since. A nil Limit means no amount limit; MaxCount 0 means no count limit.
type Budget struct {
	Scope    string
	Limit    *big.Int
	MaxCount int64
	Since    time.Time
}

// ReserveRequest asks to reserve Amount for one payment.
type ReserveRequest struct {
	Agent         string
	Key           string // idempotency key, unique per agent
	RequestHash   string // what the key was used for; a different request under the same key conflicts
	Amount        *big.Int
	Budgets       []Budget
	RatePerMinute int // 0 = unlimited
	Now           time.Time
}

// Record is a stored payment.
type Record struct {
	ID          string          `json:"id"`
	Agent       string          `json:"agent"`
	Key         string          `json:"key"`
	RequestHash string          `json:"request_hash"`
	Amount      *big.Int        `json:"amount"`
	Scopes      []string        `json:"scopes"`
	Status      Status          `json:"status"`
	CreatedAt   time.Time       `json:"created_at"`
	Result      json.RawMessage `json:"result,omitempty"`
}

// Errors returned by Reserve and UseNonce.
var (
	ErrBudget   = errors.New("budget exceeded")
	ErrRate     = errors.New("rate limit exceeded")
	ErrConflict = errors.New("idempotency key reused for a different payment")
	ErrReplay   = errors.New("nonce already used")
	ErrNotFound = errors.New("payment not found")
	ErrState    = errors.New("payment is not pending")
)

// BudgetError says which budget a reservation would break.
type BudgetError struct {
	Scope  string
	Limit  *big.Int
	Used   *big.Int
	Count  int64
	Amount *big.Int
}

func (e *BudgetError) Error() string {
	if e.Limit == nil {
		return fmt.Sprintf("budget %s: %d payments already used", e.Scope, e.Count)
	}
	return fmt.Sprintf("budget %s: %s used + %s requested > %s", e.Scope, e.Used, e.Amount, e.Limit)
}
func (e *BudgetError) Unwrap() error { return ErrBudget }

// DuplicateError is returned when the key was already used for the same request and the record
// is pending or settled: the caller replays Record instead of paying twice.
type DuplicateError struct{ Record *Record }

func (e *DuplicateError) Error() string {
	return "duplicate payment " + e.Record.ID + " (" + string(e.Record.Status) + ")"
}

// Store is the firewall's state.
type Store interface {
	// Reserve atomically checks the idempotency key, rate and budgets and records a pending payment.
	Reserve(ctx context.Context, r ReserveRequest) (*Record, error)
	// Attach stores the outcome of a pending payment (for example the signed payment) for replays.
	Attach(ctx context.Context, id string, result json.RawMessage) error
	// Finish moves a pending payment to settled or released (released no longer counts).
	Finish(ctx context.Context, id string, status Status, result json.RawMessage) error
	// Get returns a payment by agent and idempotency key, or by ID when key is empty.
	Get(ctx context.Context, agent, key, id string) (*Record, error)
	// Usage sums non-released payments carrying scope since a time.
	Usage(ctx context.Context, scope string, since time.Time) (*big.Int, int64, error)
	// Pending lists pending payments created before a time, oldest first (for reconciliation).
	Pending(ctx context.Context, before time.Time, limit int) ([]*Record, error)
	// UseNonce records a single-use nonce; ErrReplay if it was seen before.
	UseNonce(ctx context.Context, scope, nonce string, expires time.Time) error
	Close()
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "pay_" + hex.EncodeToString(b)
}

func scopes(bs []Budget) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, b.Scope)
	}
	return out
}

func validate(r ReserveRequest) error {
	if r.Agent == "" || r.Key == "" || r.RequestHash == "" {
		return errors.New("store: agent, key and request hash are required")
	}
	if r.Amount == nil || r.Amount.Sign() < 0 {
		return errors.New("store: amount must be non-negative")
	}
	if r.Now.IsZero() {
		return errors.New("store: now is required")
	}
	return nil
}

func check(b Budget, used *big.Int, count int64, amount *big.Int) error {
	if b.MaxCount > 0 && count+1 > b.MaxCount {
		return &BudgetError{Scope: b.Scope, Count: count, Amount: amount}
	}
	if b.Limit != nil && new(big.Int).Add(used, amount).Cmp(b.Limit) > 0 {
		return &BudgetError{Scope: b.Scope, Limit: b.Limit, Used: used, Count: count, Amount: amount}
	}
	return nil
}
