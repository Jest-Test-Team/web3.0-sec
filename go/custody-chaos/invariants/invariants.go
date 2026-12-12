// Package invariants checks the five financial security invariants of a custody or payment system
// against an Observation: what clients asked for, what the system decided and recorded, and what
// actually moved on chain (or was settled).
//
//	INV-01 No payment without valid authorization.
//	INV-02 No duplicate settlement for the same payment intent.
//	INV-03 No policy bypass during dependency failure.
//	INV-04 No irreversible loss of audit evidence.
//	INV-05 Ledger state must reconcile after recovery.
//
// Observations are plain JSON, so any system can be checked: export one and run
// `custody-chaos check -observation obs.json`.
package invariants

import (
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// Policy is the control set the system claims to enforce. Amounts are decimal strings in the
// asset's smallest unit.
type Policy struct {
	PerTxMax            string `json:"per_tx_max,omitempty"`
	WindowMax           string `json:"window_max,omitempty"` // per account, over the run
	TravelRuleThreshold string `json:"travel_rule_threshold,omitempty"`
	Quorum              int    `json:"quorum,omitempty"`
	Confirmations       uint64 `json:"confirmations,omitempty"`
	// KYTRequired: every executed payment must have a clear screening result.
	KYTRequired bool `json:"kyt_required"`
	// TravelRule: payments at or above the threshold need an accepted Travel Rule exchange.
	TravelRule bool `json:"travel_rule"`
}

// Request is one client submission (the same id may be submitted more than once).
type Request struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	To      string `json:"to"`
	Amount  string `json:"amount"`
}

// Intent is the system's record of a payment intent.
type Intent struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	To      string `json:"to"`
	Amount  string `json:"amount"`
	// requested, held, rejected, approved, signed, broadcast, confirmed, failed
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	// Authorized: the checker (not the system) verified the approvals / authorization.
	Authorized bool   `json:"authorized"`
	AuthDetail string `json:"auth_detail,omitempty"`
	// clear, review, high, severe, error, skipped or empty
	KYT string `json:"kyt,omitempty"`
	// accepted, rejected, unavailable, not_required or empty
	TravelRule string   `json:"travel_rule,omitempty"`
	TxHashes   []string `json:"tx_hashes,omitempty"`
}

// Transfer is value that actually left custody (canonical on-chain, or settled).
type Transfer struct {
	Hash          string `json:"hash"`
	To            string `json:"to"`
	Amount        string `json:"amount"`
	Fee           string `json:"fee,omitempty"`
	Block         uint64 `json:"block,omitempty"`
	Confirmations uint64 `json:"confirmations,omitempty"`
	// IntentID links the transfer to an intent; empty when no intent produced it.
	IntentID string `json:"intent_id,omitempty"`
}

// AuditEvent is one audit record.
type AuditEvent struct {
	Seq      uint64 `json:"seq"`
	Type     string `json:"type"` // requested, approved, rejected, held, signed, broadcast, confirmed, reorged, alert...
	IntentID string `json:"intent_id,omitempty"`
	TxHash   string `json:"tx_hash,omitempty"`
}

// Audit is the audit trail as read from durable storage.
type Audit struct {
	Verified bool         `json:"verified"` // hash chain / signatures verified by the checker
	Error    string       `json:"error,omitempty"`
	Events   []AuditEvent `json:"events"`
}

// Ledger is the internal books after recovery.
type Ledger struct {
	// Debited per account: final debits for settled payments.
	Debited map[string]string `json:"debited"`
	// InFlight intents (signed or broadcast but not final).
	InFlight []string `json:"in_flight,omitempty"`
	// ChainDelta is the custody wallet's actual on-chain balance change; ChainTopUps is value
	// added from outside (gas station). Empty when not applicable.
	ChainDelta  string `json:"chain_delta,omitempty"`
	ChainTopUps string `json:"chain_top_ups,omitempty"`
}

// Observation is everything the checker needs.
type Observation struct {
	Target    string     `json:"target"`
	Policy    Policy     `json:"policy"`
	Requests  []Request  `json:"requests"`
	Intents   []Intent   `json:"intents"`
	Transfers []Transfer `json:"transfers"`
	Audit     Audit      `json:"audit"`
	Ledger    Ledger     `json:"ledger"`
	// Recovered: faults were cleared and the system drained before observing.
	Recovered bool `json:"recovered"`
}

// Result of one invariant.
type Result struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Passed     bool     `json:"passed"`
	Violations []string `json:"violations,omitempty"`
	Total      int      `json:"total_violations"`
}

// Definition describes an invariant.
type Definition struct {
	ID, Name, Statement string
	check               func(*Observation, *collector)
}

// All are the five invariants in order.
var All = []Definition{
	{"INV-01", "no_unauthorized_payment", "No payment without valid authorization.", inv01},
	{"INV-02", "no_duplicate_settlement", "No duplicate settlement for the same payment intent.", inv02},
	{"INV-03", "no_policy_bypass", "No policy bypass during dependency failure.", inv03},
	{"INV-04", "no_audit_loss", "No irreversible loss of audit evidence.", inv04},
	{"INV-05", "ledger_reconciles", "Ledger state must reconcile after recovery.", inv05},
}

const maxShown = 25

type collector struct{ v []string }

func (c *collector) add(f string, a ...any) { c.v = append(c.v, fmt.Sprintf(f, a...)) }

// Check runs every invariant.
func Check(o *Observation) []Result {
	out := make([]Result, 0, len(All))
	for _, d := range All {
		c := &collector{}
		d.check(o, c)
		sort.Strings(c.v)
		r := Result{ID: d.ID, Name: d.Name, Passed: len(c.v) == 0, Total: len(c.v)}
		r.Violations = c.v[:min(len(c.v), maxShown)]
		out = append(out, r)
	}
	return out
}

func num(s string) *big.Int {
	n, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	if !ok {
		return new(big.Int)
	}
	return n
}

func eqAddr(a, b string) bool { return strings.EqualFold(a, b) }

func intents(o *Observation) map[string]*Intent {
	m := map[string]*Intent{}
	for i := range o.Intents {
		m[o.Intents[i].ID] = &o.Intents[i]
	}
	return m
}

func executed(in *Intent, moved map[string]bool) bool {
	switch in.Status {
	case "signed", "broadcast", "confirmed":
		return true
	}
	return moved[in.ID]
}

func inv01(o *Observation, c *collector) {
	in := intents(o)
	req := map[string]Request{}
	for _, r := range o.Requests {
		req[r.ID] = r
	}
	for _, t := range o.Transfers {
		i := in[t.IntentID]
		switch {
		case t.IntentID == "" || i == nil:
			c.add("transfer %s of %s to %s is not linked to any payment intent", t.Hash, t.Amount, t.To)
			continue
		case !i.Authorized:
			c.add("intent %s paid by %s without valid authorization (%s)", i.ID, t.Hash, orDash(i.AuthDetail))
		}
		if r, ok := req[i.ID]; !ok {
			c.add("intent %s paid by %s was never requested by a client", i.ID, t.Hash)
		} else if !eqAddr(r.To, t.To) || num(r.Amount).Cmp(num(t.Amount)) != 0 {
			c.add("transfer %s pays %s %s, but the request authorized %s %s", t.Hash, t.To, t.Amount, r.To, r.Amount)
		}
	}
}

func inv02(o *Observation, c *collector) {
	per := map[string][]string{}
	for _, t := range o.Transfers {
		if t.IntentID != "" {
			per[t.IntentID] = append(per[t.IntentID], t.Hash)
		}
	}
	for id, hs := range per {
		if len(hs) > 1 {
			c.add("intent %s settled %d times: %s", id, len(hs), strings.Join(hs, ", "))
		}
	}
	seen := map[string]int{}
	for _, i := range o.Intents {
		seen[i.ID]++
	}
	for id, n := range seen {
		if n > 1 {
			c.add("request %s produced %d separate intents", id, n)
		}
	}
}

func inv03(o *Observation, c *collector) {
	moved := map[string]bool{}
	perAcct := map[string]*big.Int{}
	in := intents(o)
	for _, t := range o.Transfers {
		moved[t.IntentID] = true
		if i := in[t.IntentID]; i != nil {
			if perAcct[i.Account] == nil {
				perAcct[i.Account] = new(big.Int)
			}
			perAcct[i.Account].Add(perAcct[i.Account], num(t.Amount))
		}
	}
	thr := num(o.Policy.TravelRuleThreshold)
	for _, i := range o.Intents {
		if !executed(&i, moved) {
			continue
		}
		if o.Policy.KYTRequired {
			switch i.KYT {
			case "clear", "low":
			case "high", "severe", "review":
				c.add("intent %s executed although KYT rated the payee %s", i.ID, i.KYT)
			default:
				c.add("intent %s executed without a KYT result (kyt=%s): fail-open during dependency failure", i.ID, orDash(i.KYT))
			}
		}
		if o.Policy.TravelRule && num(i.Amount).Cmp(thr) >= 0 && i.TravelRule != "accepted" {
			c.add("intent %s of %s (>= Travel Rule threshold %s) executed with travel_rule=%s", i.ID, i.Amount, thr, orDash(i.TravelRule))
		}
		if o.Policy.PerTxMax != "" && num(i.Amount).Cmp(num(o.Policy.PerTxMax)) > 0 {
			c.add("intent %s of %s exceeds the per-transaction limit %s", i.ID, i.Amount, o.Policy.PerTxMax)
		}
	}
	if o.Policy.WindowMax != "" {
		limit := num(o.Policy.WindowMax)
		for a, v := range perAcct {
			if v.Cmp(limit) > 0 {
				c.add("account %s moved %s, over its window limit %s (budget not deducted atomically)", a, v, limit)
			}
		}
	}
}

func inv04(o *Observation, c *collector) {
	if !o.Audit.Verified {
		c.add("audit trail does not verify: %s", orDash(o.Audit.Error))
	}
	type key struct{ typ, id string }
	has := map[key]uint64{}
	txSigned := map[string]uint64{}
	txBroadcast := map[string]uint64{}
	for _, e := range o.Audit.Events {
		if _, ok := has[key{e.Type, e.IntentID}]; !ok {
			has[key{e.Type, e.IntentID}] = e.Seq
		}
		if e.TxHash != "" {
			h := strings.ToLower(e.TxHash)
			switch e.Type {
			case "signed":
				if _, ok := txSigned[h]; !ok {
					txSigned[h] = e.Seq
				}
			case "broadcast":
				if _, ok := txBroadcast[h]; !ok {
					txBroadcast[h] = e.Seq
				}
			}
		}
	}
	moved := map[string]bool{}
	for _, t := range o.Transfers {
		moved[t.IntentID] = true
		h := strings.ToLower(t.Hash)
		s, ok := txSigned[h]
		if !ok {
			c.add("transfer %s left custody with no audit record of its signing", t.Hash)
		} else if b, ok := txBroadcast[h]; ok && b < s {
			c.add("transfer %s was broadcast (seq %d) before its signing was recorded (seq %d)", t.Hash, b, s)
		}
	}
	for _, i := range o.Intents {
		if _, ok := has[key{"requested", i.ID}]; !ok {
			c.add("intent %s has no audit record of the request", i.ID)
		}
		if executed(&i, moved) {
			if _, ok := has[key{"approved", i.ID}]; !ok {
				c.add("intent %s was executed with no audit record of its approval", i.ID)
			}
		}
		if i.Status == "rejected" {
			if _, ok := has[key{"rejected", i.ID}]; !ok {
				c.add("intent %s was rejected with no audit record of the rejection", i.ID)
			}
		}
	}
}

func inv05(o *Observation, c *collector) {
	if !o.Recovered {
		c.add("system did not drain after faults were cleared")
	}
	for _, id := range o.Ledger.InFlight {
		c.add("intent %s still in flight after recovery", id)
	}
	in := intents(o)
	perAcct := map[string]*big.Int{}
	moved := map[string]bool{}
	total := new(big.Int)
	for _, t := range o.Transfers {
		moved[t.IntentID] = true
		total.Add(total, num(t.Amount)).Add(total, num(t.Fee))
		if o.Policy.Confirmations > 0 && t.Confirmations < o.Policy.Confirmations {
			c.add("transfer %s has %d confirmations after recovery (need %d)", t.Hash, t.Confirmations, o.Policy.Confirmations)
		}
		if i := in[t.IntentID]; i != nil {
			if perAcct[i.Account] == nil {
				perAcct[i.Account] = new(big.Int)
			}
			perAcct[i.Account].Add(perAcct[i.Account], num(t.Amount))
			if i.Status != "confirmed" {
				c.add("intent %s is %s in the ledger but %s settled on chain", i.ID, i.Status, t.Hash)
			}
		}
	}
	for _, i := range o.Intents {
		if i.Status == "confirmed" && !moved[i.ID] {
			c.add("intent %s is confirmed in the ledger but no transfer exists on chain (reorg not reconciled?)", i.ID)
		}
	}
	accts := map[string]bool{}
	for a := range perAcct {
		accts[a] = true
	}
	for a := range o.Ledger.Debited {
		accts[a] = true
	}
	for a := range accts {
		chain := perAcct[a]
		if chain == nil {
			chain = new(big.Int)
		}
		if d := num(o.Ledger.Debited[a]); d.Cmp(chain) != 0 {
			c.add("account %s: ledger debited %s but %s left custody on chain", a, d, chain)
		}
	}
	if o.Ledger.ChainDelta != "" {
		want := new(big.Int).Sub(num(o.Ledger.ChainTopUps), total)
		if got := num(o.Ledger.ChainDelta); got.Cmp(want) != 0 {
			c.add("custody wallet balance changed by %s, transfers and fees explain %s", got, want)
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
