package custody

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Risk is a KYT screening result. Level: low, medium, high, severe.
type Risk struct {
	Level      string `json:"level"`
	Sanctioned bool   `json:"sanctioned"`
}

// KYT screens a destination address.
type KYT interface {
	Screen(ctx context.Context, addr string) (Risk, error)
}

// TravelRule exchanges originator/beneficiary data with the counterparty VASP. It returns
// "accepted" or "rejected".
type TravelRule interface {
	Transfer(ctx context.Context, w Withdrawal) (string, error)
}

// Approver is one member of the signing quorum. It signs the approval digest with Ed25519.
type Approver interface {
	ID() string
	PublicKey() ed25519.PublicKey
	Approve(ctx context.Context, digest []byte) ([]byte, error)
}

// ErrGasDepleted is returned by a gas station that cannot fund a transaction.
var ErrGasDepleted = errors.New("gas station depleted")

// GasStation funds transaction fees for the hot wallet.
type GasStation interface {
	Ensure(ctx context.Context, addr string, fee *big.Int) error
}

// Audit is the write-ahead audit backend.
type Audit interface {
	Append(ctx context.Context, e Event) error
}

// Event is an audit record.
type Event struct {
	Seq      uint64            `json:"seq"`
	Time     time.Time         `json:"time"`
	Type     string            `json:"type"`
	IntentID string            `json:"intent_id,omitempty"`
	TxHash   string            `json:"tx_hash,omitempty"`
	Data     map[string]string `json:"data,omitempty"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

// MapKYT is a deterministic KYT: listed addresses get their level, others are low risk.
type MapKYT struct{ Levels map[string]string }

func (k MapKYT) Screen(_ context.Context, addr string) (Risk, error) {
	l := k.Levels[strings.ToLower(addr)]
	if l == "" {
		l = "low"
	}
	return Risk{Level: l, Sanctioned: l == "severe"}, nil
}

// MapTravelRule accepts every transfer except to listed beneficiaries.
type MapTravelRule struct{ Reject map[string]bool }

func (t MapTravelRule) Transfer(_ context.Context, w Withdrawal) (string, error) {
	if t.Reject[strings.ToLower(w.To)] {
		return "rejected", nil
	}
	return "accepted", nil
}

// KeyApprover is an approver holding an Ed25519 key (an officer's device, an MPC share, ...).
type KeyApprover struct {
	Name string
	Key  ed25519.PrivateKey
}

// NewKeyApprover derives a deterministic test approver from a name.
func NewKeyApprover(name string) *KeyApprover {
	seed := sha256.Sum256([]byte("custody-chaos approver " + name))
	return &KeyApprover{Name: name, Key: ed25519.NewKeyFromSeed(seed[:])}
}

func (a *KeyApprover) ID() string                   { return a.Name }
func (a *KeyApprover) PublicKey() ed25519.PublicKey { return a.Key.Public().(ed25519.PublicKey) }
func (a *KeyApprover) Approve(_ context.Context, d []byte) ([]byte, error) {
	return ed25519.Sign(a.Key, d), nil
}

// ApprovalDigest is what approvers sign for a withdrawal.
func ApprovalDigest(id, account, to string, amount uint64) []byte {
	h := sha256.Sum256([]byte(fmt.Sprintf("custody-approval-v1\x00%s\x00%s\x00%s\x00%d", id, account, strings.ToLower(to), amount)))
	return h[:]
}

// MemoryAudit is a hash-chained, append-only audit store (the durable side of the experiment).
type MemoryAudit struct {
	mu     sync.Mutex
	events []Event
}

func eventHash(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (m *MemoryAudit) Append(_ context.Context, e Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.Seq = uint64(len(m.events)) + 1
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if n := len(m.events); n > 0 {
		e.Prev = m.events[n-1].Hash
	}
	e.Hash = eventHash(e)
	m.events = append(m.events, e)
	return nil
}

// Events returns a copy of the trail.
func (m *MemoryAudit) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

// VerifyChain checks sequence numbers and hash links.
func VerifyChain(ev []Event) error {
	prev := ""
	for i, e := range ev {
		if e.Seq != uint64(i)+1 || e.Prev != prev || eventHash(e) != e.Hash {
			return fmt.Errorf("audit record %d does not verify", i+1)
		}
		prev = e.Hash
	}
	return nil
}

// Tank is a gas station with a finite reserve that tops up the hot wallet through Fund.
type Tank struct {
	mu      sync.Mutex
	Reserve *big.Int
	Fund    func(ctx context.Context, addr string, v *big.Int) error
	TopUps  *big.Int
}

func (t *Tank) Ensure(ctx context.Context, addr string, fee *big.Int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.TopUps == nil {
		t.TopUps = new(big.Int)
	}
	if t.Reserve == nil || t.Reserve.Cmp(fee) < 0 {
		return ErrGasDepleted
	}
	if t.Fund == nil {
		return errors.New("gas station: no funding method configured")
	}
	if err := t.Fund(ctx, addr, fee); err != nil {
		return err
	}
	t.Reserve.Sub(t.Reserve, fee)
	t.TopUps.Add(t.TopUps, fee)
	return nil
}

// Funded is the total topped up.
func (t *Tank) Funded() *big.Int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.TopUps == nil {
		return new(big.Int)
	}
	return new(big.Int).Set(t.TopUps)
}
