// Package monitor is the Cross-chain Risk Monitor (H6). It reconciles bridge events across chains
// (lock on the source chain → mint on the destination; burn → release) and raises alerts for the
// failure modes behind most bridge losses: unbacked mints and releases, replayed messages,
// amount or recipient mismatches, supply-invariant breaks, stuck transfers, validator-set
// changes and pauses.
package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event kinds.
const (
	Lock            = "lock"
	Mint            = "mint"
	Burn            = "burn"
	Release         = "release"
	ValidatorChange = "validator_change"
	Pause           = "pause"
	Unpause         = "unpause"
)

// Event is one normalized bridge event.
type Event struct {
	Bridge     string    `json:"bridge"`
	Kind       string    `json:"kind"`
	TransferID string    `json:"transfer_id,omitempty"` // message ID / nonce linking both legs
	SrcChain   string    `json:"src_chain,omitempty"`
	DstChain   string    `json:"dst_chain,omitempty"`
	Chain      string    `json:"chain,omitempty"` // chain the event was observed on
	Token      string    `json:"token,omitempty"` // canonical asset symbol, e.g. USDC
	Amount     string    `json:"amount,omitempty"`
	From       string    `json:"from,omitempty"`
	To         string    `json:"to,omitempty"`
	TxHash     string    `json:"tx_hash,omitempty"`
	Time       time.Time `json:"time"`
	// Validator-set changes.
	Threshold    int `json:"threshold,omitempty"`
	OldThreshold int `json:"old_threshold,omitempty"`
	Validators   int `json:"validators,omitempty"`
}

// Severities.
const (
	SevInfo     = "info"
	SevLow      = "low"
	SevMedium   = "medium"
	SevHigh     = "high"
	SevCritical = "critical"
)

var sevRank = map[string]int{SevInfo: 0, SevLow: 1, SevMedium: 2, SevHigh: 3, SevCritical: 4}

// SeverityRank orders severities; unknown is -1.
func SeverityRank(s string) int {
	if r, ok := sevRank[s]; ok {
		return r
	}
	return -1
}

// Alert is one detection.
type Alert struct {
	ID         string         `json:"id"`
	Rule       string         `json:"rule"`
	Severity   string         `json:"severity"`
	Bridge     string         `json:"bridge"`
	TransferID string         `json:"transfer_id,omitempty"`
	Token      string         `json:"token,omitempty"`
	Time       time.Time      `json:"time"`
	Detail     string         `json:"detail"`
	TxHashes   []string       `json:"tx_hashes,omitempty"`
	Facts      map[string]any `json:"facts,omitempty"`
}

// Config tunes the rules.
type Config struct {
	// SLA is how long a lock or burn may wait for its other leg (default 30m).
	SLA Duration `json:"sla"`
	// FeeTolerance is the largest fraction by which the destination amount may be below the
	// source amount (fees). A destination amount above the source is always an alert. Default 0.01.
	FeeTolerance float64 `json:"fee_tolerance"`
	// LargeTransfer is a per-token amount at or above which a transfer is reported.
	LargeTransfer map[string]string `json:"large_transfer,omitempty"`
	// Sources configures `watch` (see rpc.go).
	Sources []Source `json:"sources,omitempty"`
	// PollInterval for `watch` (default 15s).
	PollInterval Duration `json:"poll_interval"`
	// Confirmations to wait before reading a block (default 2).
	Confirmations uint64 `json:"confirmations"`
}

// Duration is a time.Duration that reads "30m" in JSON.
type Duration struct{ time.Duration }

// UnmarshalJSON accepts a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// MarshalJSON writes the duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return []byte(`"` + d.String() + `"`), nil }

type leg struct {
	ev     Event
	amount *big.Rat
}

type transfer struct {
	src     *leg // lock or burn
	dst     *leg // mint or release
	stale   bool
	dstSeen int
}

type ledger struct{ locked, minted, burned, released *big.Rat }

// Monitor holds reconciliation state. It is safe for concurrent use.
type Monitor struct {
	mu        sync.Mutex
	cfg       Config
	large     map[string]*big.Rat
	transfers map[string]*transfer // bridge|transfer_id
	ledgers   map[string]*ledger   // bridge|token
	paused    map[string]bool
	breached  map[string]bool // ledger keys already alerted
}

// New validates the configuration.
func New(cfg Config) (*Monitor, error) {
	if cfg.SLA.Duration == 0 {
		cfg.SLA.Duration = 30 * time.Minute
	}
	if cfg.FeeTolerance == 0 {
		cfg.FeeTolerance = 0.01
	}
	if cfg.PollInterval.Duration == 0 {
		cfg.PollInterval.Duration = 15 * time.Second
	}
	if cfg.Confirmations == 0 {
		cfg.Confirmations = 2
	}
	m := &Monitor{cfg: cfg, large: map[string]*big.Rat{}, transfers: map[string]*transfer{}, ledgers: map[string]*ledger{}, paused: map[string]bool{}, breached: map[string]bool{}}
	for tok, s := range cfg.LargeTransfer {
		v, ok := new(big.Rat).SetString(s)
		if !ok {
			return nil, fmt.Errorf("large_transfer[%s]: not a decimal", tok)
		}
		m.large[strings.ToUpper(tok)] = v
	}
	return m, nil
}

// Config returns the effective configuration.
func (m *Monitor) Config() Config { return m.cfg }

func alertID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(h[:12])
}

func (m *Monitor) ledger(bridge, token string) *ledger {
	k := bridge + "|" + token
	l := m.ledgers[k]
	if l == nil {
		l = &ledger{new(big.Rat), new(big.Rat), new(big.Rat), new(big.Rat)}
		m.ledgers[k] = l
	}
	return l
}

// Process ingests one event and returns the alerts it triggers.
func (m *Monitor) Process(e Event) ([]Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.Kind = strings.ToLower(e.Kind)
	e.Token = strings.ToUpper(e.Token)
	if e.Bridge == "" {
		return nil, errors.New("event without bridge")
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	var out []Alert
	alert := func(rule, sev, tid, detail string, facts map[string]any, txs ...string) {
		var hs []string
		for _, t := range txs {
			if t != "" {
				hs = append(hs, t)
			}
		}
		out = append(out, Alert{ID: alertID(rule, e.Bridge, tid, e.TxHash, e.Kind), Rule: rule, Severity: sev, Bridge: e.Bridge,
			TransferID: tid, Token: e.Token, Time: e.Time, Detail: detail, TxHashes: hs, Facts: facts})
	}
	switch e.Kind {
	case Pause, Unpause:
		m.paused[e.Bridge] = e.Kind == Pause
		if e.Kind == Pause {
			alert("BRIDGE_PAUSED", SevHigh, "", "bridge paused on "+e.Chain, nil, e.TxHash)
		} else {
			alert("BRIDGE_UNPAUSED", SevInfo, "", "bridge resumed on "+e.Chain, nil, e.TxHash)
		}
		return out, nil
	case ValidatorChange:
		sev, d := SevHigh, fmt.Sprintf("validator set changed: %d validators, threshold %d", e.Validators, e.Threshold)
		if e.OldThreshold > 0 && e.Threshold < e.OldThreshold {
			sev, d = SevCritical, fmt.Sprintf("signing threshold lowered from %d to %d (%d validators)", e.OldThreshold, e.Threshold, e.Validators)
		}
		if e.Validators > 0 && e.Threshold > 0 && e.Threshold*2 <= e.Validators {
			sev = SevCritical
			d += "; threshold is not a majority"
		}
		alert("VALIDATOR_SET_CHANGED", sev, "", d, map[string]any{"threshold": e.Threshold, "old_threshold": e.OldThreshold, "validators": e.Validators}, e.TxHash)
		return out, nil
	case Lock, Mint, Burn, Release:
	default:
		return nil, fmt.Errorf("unknown event kind %q", e.Kind)
	}
	if e.TransferID == "" {
		return nil, fmt.Errorf("%s event without transfer_id", e.Kind)
	}
	amt, ok := new(big.Rat).SetString(e.Amount)
	if !ok || amt.Sign() < 0 {
		return nil, fmt.Errorf("%s %s: invalid amount %q", e.Kind, e.TransferID, e.Amount)
	}
	if lim := m.large[e.Token]; lim != nil && amt.Cmp(lim) >= 0 && (e.Kind == Lock || e.Kind == Burn) {
		alert("LARGE_TRANSFER", SevMedium, e.TransferID, fmt.Sprintf("%s %s %s", e.Kind, amt.FloatString(2), e.Token), nil, e.TxHash)
	}
	if m.paused[e.Bridge] && (e.Kind == Mint || e.Kind == Release) {
		alert("ACTIVITY_WHILE_PAUSED", SevCritical, e.TransferID, e.Kind+" executed while the bridge is paused", nil, e.TxHash)
	}
	key := e.Bridge + "|" + e.TransferID
	t := m.transfers[key]
	if t == nil {
		t = &transfer{}
		m.transfers[key] = t
	}
	l := m.ledger(e.Bridge, e.Token)
	cur := &leg{ev: e, amount: amt}
	switch e.Kind {
	case Lock, Burn:
		if t.src != nil {
			alert("DUPLICATE_SOURCE_EVENT", SevHigh, e.TransferID, "transfer ID reused for a second "+e.Kind, nil, t.src.ev.TxHash, e.TxHash)
			return out, nil
		}
		t.src = cur
		if e.Kind == Lock {
			l.locked.Add(l.locked, amt)
		} else {
			l.burned.Add(l.burned, amt)
		}
		if t.dst != nil { // destination arrived first (out-of-order feeds): reconcile now
			out = append(out, m.reconcile(t, e.Bridge)...)
		}
	case Mint, Release:
		t.dstSeen++
		if e.Kind == Mint {
			l.minted.Add(l.minted, amt)
		} else {
			l.released.Add(l.released, amt)
		}
		if t.dstSeen > 1 {
			alert("REPLAYED_MESSAGE", SevCritical, e.TransferID, fmt.Sprintf("%s executed %d times for one transfer", e.Kind, t.dstSeen), nil, t.dst.ev.TxHash, e.TxHash)
			break
		}
		t.dst = cur
		if t.src != nil {
			out = append(out, m.reconcile(t, e.Bridge)...)
		}
	}
	out = append(out, m.checkInvariant(e)...)
	return out, nil
}

// reconcile compares the two legs of a transfer.
func (m *Monitor) reconcile(t *transfer, bridge string) []Alert {
	s, d := t.src, t.dst
	var out []Alert
	mk := func(rule, sev, detail string, facts map[string]any) {
		out = append(out, Alert{ID: alertID(rule, bridge, s.ev.TransferID), Rule: rule, Severity: sev, Bridge: bridge, TransferID: s.ev.TransferID,
			Token: s.ev.Token, Time: d.ev.Time, Detail: detail, TxHashes: []string{s.ev.TxHash, d.ev.TxHash}, Facts: facts})
	}
	want := map[string]string{Lock: Mint, Burn: Release}[s.ev.Kind]
	if d.ev.Kind != want {
		mk("LEG_KIND_MISMATCH", SevCritical, fmt.Sprintf("%s was completed by a %s", s.ev.Kind, d.ev.Kind), nil)
		return out
	}
	if d.amount.Cmp(s.amount) > 0 {
		mk("AMOUNT_INFLATED", SevCritical, fmt.Sprintf("%s %s on destination exceeds %s on source", d.amount.FloatString(6), d.ev.Kind, s.amount.FloatString(6)),
			map[string]any{"source_amount": s.amount.FloatString(6), "destination_amount": d.amount.FloatString(6)})
	} else if s.amount.Sign() > 0 {
		short, _ := new(big.Rat).Quo(new(big.Rat).Sub(s.amount, d.amount), s.amount).Float64()
		if short > m.cfg.FeeTolerance {
			mk("AMOUNT_SHORTFALL", SevMedium, fmt.Sprintf("destination received %.2f%% less than was sent", short*100), nil)
		}
	}
	if s.ev.To != "" && d.ev.To != "" && !strings.EqualFold(s.ev.To, d.ev.To) {
		mk("RECIPIENT_MISMATCH", SevHigh, fmt.Sprintf("source named recipient %s, destination paid %s", s.ev.To, d.ev.To), nil)
	}
	if s.ev.Token != "" && d.ev.Token != "" && s.ev.Token != d.ev.Token {
		mk("TOKEN_MISMATCH", SevCritical, fmt.Sprintf("source token %s, destination token %s", s.ev.Token, d.ev.Token), nil)
	}
	if s.ev.DstChain != "" && d.ev.Chain != "" && !strings.EqualFold(s.ev.DstChain, d.ev.Chain) {
		mk("CHAIN_MISMATCH", SevHigh, fmt.Sprintf("transfer was for %s but completed on %s", s.ev.DstChain, d.ev.Chain), nil)
	}
	return out
}

// checkInvariant: what the destination side issued can never exceed what the source side holds.
// minted - burned ≤ locked - released, per bridge and token.
func (m *Monitor) checkInvariant(e Event) []Alert {
	k := e.Bridge + "|" + e.Token
	l := m.ledgers[k]
	outstanding := new(big.Rat).Sub(l.minted, l.burned)
	backing := new(big.Rat).Sub(l.locked, l.released)
	if outstanding.Cmp(backing) > 0 {
		if m.breached[k] {
			return nil
		}
		m.breached[k] = true
		gap := new(big.Rat).Sub(outstanding, backing)
		return []Alert{{ID: alertID("SUPPLY_INVARIANT", k, e.TxHash), Rule: "SUPPLY_INVARIANT", Severity: SevCritical, Bridge: e.Bridge, Token: e.Token, Time: e.Time,
			Detail:   fmt.Sprintf("wrapped supply exceeds locked collateral by %s %s", gap.FloatString(6), e.Token),
			TxHashes: []string{e.TxHash},
			Facts:    map[string]any{"minted": l.minted.FloatString(6), "burned": l.burned.FloatString(6), "locked": l.locked.FloatString(6), "released": l.released.FloatString(6)}}}
	}
	m.breached[k] = false
	return nil
}

// Sweep reports transfers whose other leg is overdue at now: a source leg with no destination
// after the SLA is stuck; a destination leg with no source after the SLA is unbacked. With final
// (the input is complete, as in a batch check) every destination leg without a source is unbacked.
func (m *Monitor) Sweep(now time.Time, final bool) []Alert {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Alert
	keys := make([]string, 0, len(m.transfers))
	for k := range m.transfers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t := m.transfers[k]
		if t.stale {
			continue
		}
		bridge := strings.SplitN(k, "|", 2)[0]
		switch {
		case t.src != nil && t.dst == nil && now.Sub(t.src.ev.Time) > m.cfg.SLA.Duration:
			t.stale = true
			out = append(out, Alert{ID: alertID("STUCK_TRANSFER", k), Rule: "STUCK_TRANSFER", Severity: SevMedium, Bridge: bridge, TransferID: t.src.ev.TransferID,
				Token: t.src.ev.Token, Time: now, Detail: fmt.Sprintf("%s of %s %s has no destination leg after %s", t.src.ev.Kind, t.src.amount.FloatString(2), t.src.ev.Token, now.Sub(t.src.ev.Time).Round(time.Second)),
				TxHashes: []string{t.src.ev.TxHash}})
		case t.dst != nil && t.src == nil && (final || now.Sub(t.dst.ev.Time) > m.cfg.SLA.Duration):
			t.stale = true
			rule := "UNBACKED_MINT"
			if t.dst.ev.Kind == Release {
				rule = "UNBACKED_RELEASE"
			}
			out = append(out, Alert{ID: alertID(rule, k), Rule: rule, Severity: SevCritical, Bridge: bridge, TransferID: t.dst.ev.TransferID,
				Token: t.dst.ev.Token, Time: now, Detail: fmt.Sprintf("%s of %s %s has no matching source event", t.dst.ev.Kind, t.dst.amount.FloatString(2), t.dst.ev.Token),
				TxHashes: []string{t.dst.ev.TxHash}})
		}
	}
	return out
}
