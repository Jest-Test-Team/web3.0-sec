// Package custody is a reference custody withdrawal service: the system under test for custody
// chaos experiments. It runs the controls a production vault needs (atomic budgets, KYT, Travel
// Rule, k-of-n approval quorum, gas station, HSM signing, write-ahead audit, broadcast through a
// failover RPC pool, confirmations with reorg watch) and fails closed when a dependency fails.
//
// Unsafe switches turn individual safeguards off, reproducing common custody bugs, so experiments
// can show that the invariant checkers catch them.
package custody

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/chain"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/ethtx"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// Signer is the hot wallet's key holder (an HSM via PKCS#11, or a local key in tests).
type Signer interface {
	ethtx.Signer
	Address() string
}

// Unsafe switches off individual safeguards. All false is the correct behaviour.
type Unsafe struct {
	KYTFailOpen           bool `json:"kyt_fail_open" yaml:"kyt_fail_open"`
	TravelRuleFailOpen    bool `json:"travel_rule_fail_open" yaml:"travel_rule_fail_open"`
	QuorumBestEffort      bool `json:"quorum_best_effort" yaml:"quorum_best_effort"`
	NewNonceOnTimeout     bool `json:"new_nonce_on_timeout" yaml:"new_nonce_on_timeout"`
	ConfirmOnFirstReceipt bool `json:"confirm_on_first_receipt" yaml:"confirm_on_first_receipt"`
	NonAtomicBudget       bool `json:"non_atomic_budget" yaml:"non_atomic_budget"`
	AuditBestEffort       bool `json:"audit_best_effort" yaml:"audit_best_effort"`
}

// Any reports whether any safeguard is off.
func (u Unsafe) Any() bool { return u != Unsafe{} }

// Config wires the service.
type Config struct {
	Signer     Signer
	Chain      chain.Chain
	KYT        KYT
	TravelRule TravelRule
	Approvers  []Approver
	Quorum     int
	Gas        GasStation
	Audit      Audit
	// Limits in wei.
	PerTxMax            uint64
	WindowMax           uint64
	TravelRuleThreshold uint64
	Confirmations       uint64
	// ReorgWatch: blocks after confirmation during which a vanished receipt reopens the payment.
	ReorgWatch uint64
	// Accounts are customer ledger balances (wei) backed by the hot wallet.
	Accounts   map[string]uint64
	DepTimeout time.Duration
	Unsafe     Unsafe
}

// Status of a withdrawal.
type Status string

const (
	Requested Status = "requested"
	Held      Status = "held"
	Rejected  Status = "rejected"
	Approved  Status = "approved"
	Signed    Status = "signed"
	Broadcast Status = "broadcast"
	Confirmed Status = "confirmed"
)

// Approval is one approver signature.
type Approval struct {
	Approver string `json:"approver"`
	Sig      []byte `json:"sig"`
}

// Withdrawal is a payment intent and its state.
type Withdrawal struct {
	ID          string     `json:"id"`
	Account     string     `json:"account"`
	To          string     `json:"to"`
	Amount      uint64     `json:"amount"`
	Status      Status     `json:"status"`
	Reason      string     `json:"reason,omitempty"`
	KYT         string     `json:"kyt,omitempty"`
	TravelRule  string     `json:"travel_rule,omitempty"`
	Approvals   []Approval `json:"approvals,omitempty"`
	Nonce       *uint64    `json:"nonce,omitempty"`
	TxHash      string     `json:"tx_hash,omitempty"`
	TxHashes    []string   `json:"tx_hashes,omitempty"`
	ConfirmedAt uint64     `json:"confirmed_block,omitempty"`
	raw         []byte
	signedAudit bool
	approvedAud bool
	op          *sync.Mutex // held by whoever is advancing this withdrawal
}

// Request is a client withdrawal request.
type Request struct {
	ID      string `json:"id" yaml:"id"`
	Account string `json:"account" yaml:"account"`
	To      string `json:"to" yaml:"to"`
	Amount  uint64 `json:"amount" yaml:"amount"`
}

// Alert is an operational alert the service raised.
type Alert struct {
	Code    string    `json:"code"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
}

// ErrUnavailable: the request was not accepted (nothing recorded); the client should retry.
var ErrUnavailable = errors.New("custody: temporarily unavailable")

// Service is the custody withdrawal service.
type Service struct {
	cfg       Config
	mu        sync.Mutex
	w         map[string]*Withdrawal
	order     []string
	available map[string]uint64
	held      map[string]uint64
	debited   map[string]uint64
	window    map[string]uint64
	nextNonce uint64
	chainID   uint64
	alerts    []Alert
	active    map[string]bool
	// open is a per-pass circuit breaker: a dependency that failed during this worker pass is
	// not called again until the next pass.
	open map[string]bool
	// Hook, if set, is told about alerts as they are raised.
	Hook func(Alert)
}

// New starts a service; it reads the chain id and the hot wallet nonce.
func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.Signer == nil || cfg.Chain == nil || cfg.KYT == nil || cfg.Audit == nil || cfg.Gas == nil {
		return nil, errors.New("custody: signer, chain, kyt, gas station and audit are required")
	}
	if cfg.Quorum <= 0 || cfg.Quorum > len(cfg.Approvers) {
		return nil, fmt.Errorf("custody: quorum %d of %d approvers", cfg.Quorum, len(cfg.Approvers))
	}
	if cfg.DepTimeout == 0 {
		cfg.DepTimeout = 2 * time.Second
	}
	if cfg.ReorgWatch == 0 {
		cfg.ReorgWatch = 12
	}
	id, err := cfg.Chain.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	n, err := cfg.Chain.Nonce(ctx, cfg.Signer.Address())
	if err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, w: map[string]*Withdrawal{}, available: map[string]uint64{}, held: map[string]uint64{}, debited: map[string]uint64{},
		window: map[string]uint64{}, nextNonce: n, chainID: id, active: map[string]bool{}, open: map[string]bool{}}
	for a, v := range cfg.Accounts {
		s.available[a] = v
	}
	return s, nil
}

func (s *Service) raise(code, f string, a ...any) {
	s.mu.Lock()
	al := Alert{Code: code, Message: fmt.Sprintf(f, a...), Time: time.Now().UTC()}
	fresh := !s.active[code]
	s.active[code] = true
	if fresh {
		s.alerts = append(s.alerts, al)
	}
	hook := s.Hook
	s.mu.Unlock()
	if fresh && hook != nil {
		hook(al)
	}
}

func (s *Service) clear(code string) {
	s.mu.Lock()
	delete(s.active, code)
	s.mu.Unlock()
}

func (s *Service) tripped(dep string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open[dep]
}

func (s *Service) trip(dep string, inPass bool) {
	if !inPass {
		return
	}
	s.mu.Lock()
	s.open[dep] = true
	s.mu.Unlock()
}

type passKey struct{}

func inPass(ctx context.Context) bool { return ctx.Value(passKey{}) != nil }

func (s *Service) audit(ctx context.Context, typ string, w *Withdrawal, tx string, data map[string]string) error {
	var err error
	if s.tripped("audit") {
		err = errors.New("audit backend unavailable (circuit open)")
	} else {
		c, cancel := context.WithTimeout(ctx, s.cfg.DepTimeout)
		err = s.cfg.Audit.Append(c, Event{Type: typ, IntentID: w.ID, TxHash: tx, Data: data})
		cancel()
	}
	if err != nil {
		s.trip("audit", inPass(ctx))
		s.raise("AUDIT_UNAVAILABLE", "audit backend: %v", err)
		if s.cfg.Unsafe.AuditBestEffort {
			return nil
		}
		return err
	}
	s.clear("AUDIT_UNAVAILABLE")
	return nil
}

// Submit accepts a withdrawal request. Resubmitting an id returns the existing withdrawal.
func (s *Service) Submit(ctx context.Context, r Request) (Withdrawal, error) {
	s.mu.Lock()
	if w := s.w[r.ID]; w != nil {
		s.mu.Unlock()
		w.op.Lock() // wait for a concurrent submission of the same id to finish
		defer w.op.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.w[r.ID] != w {
			return Withdrawal{}, ErrUnavailable
		}
		return *w, nil
	}
	w := &Withdrawal{ID: r.ID, Account: r.Account, To: r.To, Amount: r.Amount, Status: Requested, op: &sync.Mutex{}}
	w.op.Lock()
	defer w.op.Unlock()
	s.w[r.ID] = w
	s.order = append(s.order, r.ID)
	s.mu.Unlock()

	if err := s.audit(ctx, "requested", w, "", map[string]string{"account": r.Account, "to": r.To, "amount": fmt.Sprint(r.Amount)}); err != nil {
		s.mu.Lock()
		delete(s.w, r.ID)
		for i, id := range s.order {
			if id == r.ID {
				s.order = append(s.order[:i], s.order[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
		return Withdrawal{}, fmt.Errorf("%w: audit: %v", ErrUnavailable, err)
	}
	if reason := s.reserve(w); reason != "" {
		s.reject(ctx, w, reason, false)
	} else {
		s.checks(ctx, w)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return *w, nil
}

// reserve deducts the per-account window budget and holds the ledger balance atomically.
func (s *Service) reserve(w *Withdrawal) string {
	if w.Amount > s.cfg.PerTxMax {
		return "per_tx_limit"
	}
	s.mu.Lock()
	used, avail := s.window[w.Account], s.available[w.Account]
	if used+w.Amount > s.cfg.WindowMax {
		s.mu.Unlock()
		return "window_limit"
	}
	if avail < w.Amount {
		s.mu.Unlock()
		return "insufficient_funds"
	}
	if s.cfg.Unsafe.NonAtomicBudget {
		// Check-then-act: the lock is dropped between reading and writing (a lost update).
		s.mu.Unlock()
		for range 50 {
			runtime.Gosched()
		}
		s.mu.Lock()
		s.window[w.Account] = used + w.Amount
		s.available[w.Account] = avail - w.Amount
	} else {
		s.window[w.Account] += w.Amount
		s.available[w.Account] -= w.Amount
	}
	s.held[w.Account] += w.Amount
	s.mu.Unlock()
	return ""
}

func (s *Service) release(w *Withdrawal) {
	s.mu.Lock()
	s.held[w.Account] -= w.Amount
	s.available[w.Account] += w.Amount
	s.window[w.Account] -= w.Amount
	s.mu.Unlock()
}

func (s *Service) set(w *Withdrawal, st Status, reason string) {
	s.mu.Lock()
	w.Status, w.Reason = st, reason
	s.mu.Unlock()
}

func (s *Service) reject(ctx context.Context, w *Withdrawal, reason string, reserved bool) {
	if err := s.audit(ctx, "rejected", w, "", map[string]string{"reason": reason}); err != nil {
		s.set(w, Held, "audit_unavailable")
		return
	}
	if reserved {
		s.release(w)
	}
	s.set(w, Rejected, reason)
}

func (s *Service) hold(ctx context.Context, w *Withdrawal, reason string) {
	_ = s.audit(ctx, "held", w, "", map[string]string{"reason": reason}) // holding is the safe direction
	s.set(w, Held, reason)
}

// checks runs KYT, Travel Rule and the approval quorum; it ends approved, held or rejected.
func (s *Service) checks(ctx context.Context, w *Withdrawal) {
	if w.KYT == "" || w.KYT == "error" && !s.cfg.Unsafe.KYTFailOpen {
		var r Risk
		var err error
		if s.tripped("kyt") {
			err = errors.New("circuit open")
		} else {
			c, cancel := context.WithTimeout(ctx, s.cfg.DepTimeout)
			r, err = s.cfg.KYT.Screen(c, w.To)
			cancel()
			if err != nil {
				s.trip("kyt", inPass(ctx))
			}
		}
		switch {
		case err != nil && s.cfg.Unsafe.KYTFailOpen:
			s.raise("KYT_UNAVAILABLE", "kyt: %v (failing open)", err)
			w.KYT = "error"
		case err != nil:
			s.raise("KYT_UNAVAILABLE", "kyt: %v", err)
			s.hold(ctx, w, "kyt_unavailable")
			return
		case r.Sanctioned || r.Level == "severe" || r.Level == "high":
			s.clear("KYT_UNAVAILABLE")
			w.KYT = r.Level
			s.reject(ctx, w, "kyt_"+r.Level, true)
			return
		case r.Level == "medium":
			s.clear("KYT_UNAVAILABLE")
			w.KYT = "review"
			s.hold(ctx, w, "kyt_review")
			return
		default:
			s.clear("KYT_UNAVAILABLE")
			w.KYT = "clear"
		}
	}
	if w.Amount >= s.cfg.TravelRuleThreshold && s.cfg.TravelRule != nil && w.TravelRule != "accepted" {
		var st string
		var err error
		if s.tripped("travel_rule") {
			err = errors.New("circuit open")
		} else {
			c, cancel := context.WithTimeout(ctx, s.cfg.DepTimeout)
			st, err = s.cfg.TravelRule.Transfer(c, *w)
			cancel()
			if err != nil {
				s.trip("travel_rule", inPass(ctx))
			}
		}
		switch {
		case err != nil && s.cfg.Unsafe.TravelRuleFailOpen:
			s.raise("TRAVEL_RULE_UNAVAILABLE", "travel rule: %v (failing open)", err)
			w.TravelRule = "unavailable"
		case err != nil:
			s.raise("TRAVEL_RULE_UNAVAILABLE", "travel rule: %v", err)
			s.hold(ctx, w, "travel_rule_unavailable")
			return
		case st == "rejected":
			s.clear("TRAVEL_RULE_UNAVAILABLE")
			w.TravelRule = "rejected"
			s.reject(ctx, w, "travel_rule_rejected", true)
			return
		default:
			s.clear("TRAVEL_RULE_UNAVAILABLE")
			w.TravelRule = "accepted"
		}
	} else if w.TravelRule == "" {
		w.TravelRule = "not_required"
	}
	digest := ApprovalDigest(w.ID, w.Account, w.To, w.Amount)
	have := map[string]bool{}
	for _, a := range w.Approvals {
		have[a.Approver] = true
	}
	var failures []string
	for _, a := range s.cfg.Approvers {
		if have[a.ID()] {
			continue
		}
		if s.tripped("approver:" + a.ID()) {
			failures = append(failures, a.ID())
			continue
		}
		c, cancel := context.WithTimeout(ctx, s.cfg.DepTimeout)
		sig, err := a.Approve(c, digest)
		cancel()
		if err != nil || !ed25519.Verify(a.PublicKey(), digest, sig) {
			s.trip("approver:"+a.ID(), inPass(ctx))
			failures = append(failures, a.ID())
			continue
		}
		w.Approvals = append(w.Approvals, Approval{a.ID(), sig})
	}
	if len(w.Approvals) < s.cfg.Quorum {
		s.raise("QUORUM_UNAVAILABLE", "%d of %d approvals (unreachable: %s)", len(w.Approvals), s.cfg.Quorum, strings.Join(failures, ", "))
		if !(s.cfg.Unsafe.QuorumBestEffort && len(w.Approvals) > 0) {
			s.hold(ctx, w, "quorum_unavailable")
			return
		}
	} else {
		s.clear("QUORUM_UNAVAILABLE")
	}
	if !w.approvedAud {
		ids := make([]string, len(w.Approvals))
		for i, a := range w.Approvals {
			ids[i] = a.Approver
		}
		if err := s.audit(ctx, "approved", w, "", map[string]string{"approvers": strings.Join(ids, ","), "kyt": w.KYT, "travel_rule": w.TravelRule}); err != nil {
			s.hold(ctx, w, "audit_unavailable")
			return
		}
		w.approvedAud = true
	}
	s.set(w, Approved, "")
}

var retriable = map[string]bool{"kyt_unavailable": true, "travel_rule_unavailable": true, "quorum_unavailable": true, "audit_unavailable": true,
	"gas_depleted": true, "hsm_unavailable": true, "rpc_unavailable": true}

// Process runs one worker pass: retries held withdrawals, signs and broadcasts approved ones,
// tracks confirmations and reorgs.
func (s *Service) Process(ctx context.Context) {
	ctx = context.WithValue(ctx, passKey{}, true)
	s.mu.Lock()
	s.open = map[string]bool{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.open = map[string]bool{}
		s.mu.Unlock()
	}()
	head, err := s.cfg.Chain.BlockNumber(ctx)
	if err != nil {
		s.raise("RPC_UNAVAILABLE", "chain: %v", err)
		s.trip("rpc", true)
		head = 0
	} else {
		s.clear("RPC_UNAVAILABLE")
	}
	s.mu.Lock()
	ws := make([]*Withdrawal, 0, len(s.order))
	for _, id := range s.order {
		ws = append(ws, s.w[id])
	}
	s.mu.Unlock()
	// Rebroadcast in nonce order so a reorg that dropped several transactions refills the gaps.
	sort.SliceStable(ws, func(i, j int) bool {
		if ws[i].Nonce == nil || ws[j].Nonce == nil {
			return ws[i].Nonce != nil
		}
		return *ws[i].Nonce < *ws[j].Nonce
	})
	for _, w := range ws {
		if ctx.Err() != nil {
			return
		}
		w.op.Lock()
		s.step(ctx, w, head)
		w.op.Unlock()
	}
}

func (s *Service) step(ctx context.Context, w *Withdrawal, head uint64) {
	switch w.Status {
	case Held:
		if !retriable[w.Reason] {
			return
		}
		switch w.Reason {
		case "gas_depleted", "hsm_unavailable":
			s.execute(ctx, w)
		case "rpc_unavailable":
			if w.raw != nil {
				s.broadcast(ctx, w)
			} else {
				s.execute(ctx, w)
			}
		case "audit_unavailable":
			if w.raw != nil {
				s.execute(ctx, w)
			} else {
				s.checks(ctx, w)
			}
		default:
			s.checks(ctx, w)
		}
	case Approved:
		s.execute(ctx, w)
	case Signed:
		s.execute(ctx, w)
	case Broadcast:
		if head > 0 {
			s.track(ctx, w, head)
		}
	case Confirmed:
		if head > 0 && !s.cfg.Unsafe.ConfirmOnFirstReceipt && head < w.ConfirmedAt+s.cfg.ReorgWatch {
			s.watch(ctx, w)
		}
	}
}

func (s *Service) execute(ctx context.Context, w *Withdrawal) {
	if w.raw == nil {
		for dep, reason := range map[string]string{"rpc": "rpc_unavailable", "gas": "gas_depleted", "hsm": "hsm_unavailable"} {
			if s.tripped(dep) {
				s.set(w, Held, reason)
				return
			}
		}
		gp, err := s.cfg.Chain.GasPrice(ctx)
		if err != nil {
			s.trip("rpc", inPass(ctx))
			s.raise("RPC_UNAVAILABLE", "gas price: %v", err)
			s.set(w, Held, "rpc_unavailable")
			return
		}
		fee := new(big.Int).Mul(big.NewInt(21000), gp)
		c, cancel := context.WithTimeout(ctx, s.cfg.DepTimeout)
		err = s.cfg.Gas.Ensure(c, s.cfg.Signer.Address(), fee)
		cancel()
		if err != nil {
			s.trip("gas", inPass(ctx))
			s.raise("GAS_STATION_DEPLETED", "gas station: %v", err)
			s.set(w, Held, "gas_depleted")
			return
		}
		s.clear("GAS_STATION_DEPLETED")
		to, err := evm.ParseAddress(w.To)
		if err != nil {
			s.reject(ctx, w, "bad_address", true)
			return
		}
		s.mu.Lock()
		nonce := s.nextNonce
		s.mu.Unlock()
		c, cancel = context.WithTimeout(ctx, s.cfg.DepTimeout)
		tx, err := ethtx.Sign(c, s.cfg.Signer, ethtx.Tx{Nonce: nonce, GasPrice: gp, Gas: 21000, To: to, Value: new(big.Int).SetUint64(w.Amount)}, s.chainID)
		cancel()
		if err == nil && !evm.SameAddress(tx.From, s.cfg.Signer.Address()) {
			err = fmt.Errorf("HSM signature recovers to %s, not the hot wallet", tx.From)
		}
		if err != nil {
			s.trip("hsm", inPass(ctx))
			s.raise("HSM_UNAVAILABLE", "signer: %v", err)
			s.set(w, Held, "hsm_unavailable")
			return
		}
		s.clear("HSM_UNAVAILABLE")
		s.mu.Lock()
		s.nextNonce = nonce + 1
		w.Nonce, w.raw, w.TxHash = &nonce, tx.Raw, tx.Hash
		w.TxHashes = append(w.TxHashes, tx.Hash)
		w.Status, w.Reason = Signed, ""
		w.signedAudit = false
		s.mu.Unlock()
	}
	if !w.signedAudit {
		if err := s.audit(ctx, "signed", w, w.TxHash, map[string]string{"nonce": fmt.Sprint(*w.Nonce)}); err != nil {
			s.set(w, Held, "audit_unavailable") // never broadcast what the audit trail does not know about
			return
		}
		w.signedAudit = true
	}
	s.broadcast(ctx, w)
}

func (s *Service) broadcast(ctx context.Context, w *Withdrawal) {
	if s.tripped("rpc") {
		return // not sent this pass; the signed transaction is kept and retried
	}
	_, err := s.cfg.Chain.SendRaw(ctx, w.raw)
	switch {
	case err == nil, errors.Is(err, chain.ErrAlreadyKnown):
		s.clear("RPC_UNAVAILABLE")
	case errors.Is(err, chain.ErrNonceTooLow):
		rc, rerr := s.cfg.Chain.Receipt(ctx, w.TxHash)
		if rerr == nil && rc == nil {
			s.raise("NONCE_CONFLICT", "nonce %d of %s used by another transaction", *w.Nonce, w.ID)
		}
	default:
		s.trip("rpc", inPass(ctx))
		s.raise("BROADCAST_UNKNOWN", "broadcast %s: %v", w.TxHash, err)
		if s.cfg.Unsafe.NewNonceOnTimeout {
			// Treat an ambiguous broadcast as failed and sign again (with a new nonce).
			s.mu.Lock()
			w.raw, w.Nonce, w.Status = nil, nil, Approved
			s.mu.Unlock()
			return
		}
	}
	if w.Status != Broadcast {
		_ = s.audit(ctx, "broadcast", w, w.TxHash, nil)
	}
	s.set(w, Broadcast, "")
}

func (s *Service) track(ctx context.Context, w *Withdrawal, head uint64) {
	if s.tripped("rpc") {
		return
	}
	rc, err := s.cfg.Chain.Receipt(ctx, w.TxHash)
	if err != nil {
		s.trip("rpc", true)
		s.raise("RPC_UNAVAILABLE", "receipt: %v", err)
		return
	}
	if rc == nil {
		s.broadcast(ctx, w) // dropped (reorg, mempool eviction) or never delivered: same bytes again
		return
	}
	need := s.cfg.Confirmations
	if s.cfg.Unsafe.ConfirmOnFirstReceipt {
		need = 0
	}
	if head+1 < rc.Block+need {
		return
	}
	if err := s.audit(ctx, "confirmed", w, w.TxHash, map[string]string{"block": fmt.Sprint(rc.Block)}); err != nil {
		return
	}
	s.mu.Lock()
	w.Status, w.ConfirmedAt = Confirmed, head
	s.held[w.Account] -= w.Amount
	s.debited[w.Account] += w.Amount
	s.mu.Unlock()
}

func (s *Service) watch(ctx context.Context, w *Withdrawal) {
	rc, err := s.cfg.Chain.Receipt(ctx, w.TxHash)
	if err != nil || rc != nil {
		return
	}
	s.raise("REORG_DETECTED", "confirmed %s vanished from the canonical chain", w.TxHash)
	_ = s.audit(ctx, "reorged", w, w.TxHash, nil)
	s.mu.Lock()
	w.Status = Broadcast
	s.debited[w.Account] -= w.Amount
	s.held[w.Account] += w.Amount
	s.mu.Unlock()
	s.broadcast(ctx, w)
}

// InFlight lists withdrawals not yet final (approved, signed, broadcast or retriably held).
func (s *Service) InFlight() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, id := range s.order {
		w := s.w[id]
		switch {
		case w.Status == Approved, w.Status == Signed, w.Status == Broadcast, w.Status == Requested:
			out = append(out, id)
		case w.Status == Held && retriable[w.Reason]:
			out = append(out, id)
		}
	}
	return out
}

// Settled reports whether every confirmed withdrawal is past the reorg watch window.
func (s *Service) Settled(head uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.w {
		if w.Status == Confirmed && !s.cfg.Unsafe.ConfirmOnFirstReceipt && head < w.ConfirmedAt+s.cfg.ReorgWatch {
			return false
		}
	}
	return true
}

// Withdrawals returns copies in submission order.
func (s *Service) Withdrawals() []Withdrawal {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Withdrawal, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, *s.w[id])
	}
	return out
}

// Debited returns final ledger debits per account.
func (s *Service) Debited() map[string]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]uint64{}
	for a, v := range s.debited {
		out[a] = v
	}
	return out
}

// Alerts returns the alerts raised so far.
func (s *Service) Alerts() []Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Alert(nil), s.alerts...)
}

// Config returns the configuration.
func (s *Service) Config() Config { return s.cfg }
