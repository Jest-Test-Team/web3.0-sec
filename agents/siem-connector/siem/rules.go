package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

// Rule names (the rule pack from the ChainEvidence Guard design).
const (
	RuleWalletBalanceAnomaly     = "WalletBalanceAnomaly"
	RuleSuspiciousCounterparty   = "SuspiciousCounterparty"
	RuleUnexpectedTokenApproval  = "UnexpectedTokenApproval"
	RuleMultisigConfigChanged    = "MultisigConfigChanged"
	RuleContractUpgradeDetected  = "ContractUpgradeDetected"
	RuleCustodyPolicyViolation   = "CustodyPolicyViolation"
	RuleStablecoinFreezeEvent    = "StablecoinFreezeEvent"
	RuleAgentSpendAnomaly        = "AgentSpendAnomaly"
	RuleIntelligenceLabelChanged = "IntelligenceLabelChanged"
	RuleChainReorgDetected       = "ChainReorgDetected"
)

// RuleNames lists every rule.
var RuleNames = []string{RuleWalletBalanceAnomaly, RuleSuspiciousCounterparty, RuleUnexpectedTokenApproval,
	RuleMultisigConfigChanged, RuleContractUpgradeDetected, RuleCustodyPolicyViolation, RuleStablecoinFreezeEvent,
	RuleAgentSpendAnomaly, RuleIntelligenceLabelChanged, RuleChainReorgDetected}

// RuleInfo describes a rule for documentation and `siem-connector -rules`.
var RuleInfo = map[string]string{
	RuleWalletBalanceAnomaly:     "Sudden balance drop or rise of a watched wallet, or outflow above a per-asset limit within a window",
	RuleSuspiciousCounterparty:   "Transfer to or from an address whose intelligence risk is at or above a level, or that is sanctioned",
	RuleUnexpectedTokenApproval:  "Unlimited or operator-wide token approval, or an approval to a spender that is not allowlisted",
	RuleMultisigConfigChanged:    "Safe owner added or removed, threshold changed (lowered is high), module enabled, guard changed",
	RuleContractUpgradeDetected:  "EIP-1967 proxy implementation, admin or beacon changed (unexpected target is critical)",
	RuleCustodyPolicyViolation:   "Custody transaction breaking treasury controls: destination allowlist, per-tx and daily limits, approvals, hours",
	RuleStablecoinFreezeEvent:    "Stablecoin issuer froze or destroyed funds of an address, or paused the contract",
	RuleAgentSpendAnomaly:        "AI agent spend over budget or rate, to a new destination, statistically unusual, or repeatedly denied",
	RuleIntelligenceLabelChanged: "Risk labels added or removed, risk level raised, or sanctions status changed for a watched address",
	RuleChainReorgDetected:       "Chain reorganization replaced blocks; events from orphaned blocks may have changed state",
}

// Duration is a JSON duration string ("1h", "30m").
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Amounts maps an asset symbol to a decimal amount in whole units; "*" applies to every asset.
type Amounts map[string]string

func (a Amounts) limit(asset string) (*big.Rat, bool) {
	v, ok := a[asset]
	if !ok {
		v, ok = a[strings.ToUpper(asset)]
	}
	if !ok {
		v, ok = a["*"]
	}
	if !ok {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(v)
	return r, ok
}

func rat(s string) *big.Rat {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(s))
	if !ok {
		return new(big.Rat)
	}
	return r
}

func ratStr(r *big.Rat) string {
	s := r.FloatString(8)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "" || s == "-" {
		return "0"
	}
	return s
}

// Config is the rule pack configuration. Zero values select defaults; Disabled turns rules off.
type Config struct {
	Disabled []string `json:"disabled,omitempty"`
	// MinSeverity drops alerts below this level (default info).
	MinSeverity Severity `json:"min_severity,omitempty"`

	Balance struct {
		DropPct     float64  `json:"drop_pct,omitempty"`     // default 30
		RisePct     float64  `json:"rise_pct,omitempty"`     // 0 disables rise alerts
		MinPrevious string   `json:"min_previous,omitempty"` // ignore wallets below this balance (default 0)
		Window      Duration `json:"window,omitzero"`        // outflow window (default 1h)
		MaxOutflow  Amounts  `json:"max_outflow,omitempty"`
		Tags        []string `json:"tags,omitempty"` // only wallets with one of these tags; empty = all
	} `json:"WalletBalanceAnomaly"`

	Counterparty struct {
		MinLevel t.RiskLevel `json:"min_level,omitempty"` // default high
		Lookup   bool        `json:"lookup,omitempty"`    // query the intel client for unknown counterparties
	} `json:"SuspiciousCounterparty"`

	Approval struct {
		SpenderAllowlist []string `json:"spender_allowlist,omitempty"`
		AllowUnlimited   bool     `json:"allow_unlimited,omitempty"` // do not flag unlimited approvals to allowlisted spenders
	} `json:"UnexpectedTokenApproval"`

	Upgrade struct {
		// Expected maps proxy address to allowed new implementation/admin/beacon addresses.
		Expected map[string][]string `json:"expected,omitempty"`
	} `json:"ContractUpgradeDetected"`

	Custody struct {
		DestinationAllowlist []string `json:"destination_allowlist,omitempty"`
		MaxAmount            Amounts  `json:"max_amount,omitempty"`
		DailyLimit           Amounts  `json:"daily_limit,omitempty"`
		MinApprovals         int      `json:"min_approvals,omitempty"`
		AllowedHoursUTC      []int    `json:"allowed_hours_utc,omitempty"` // [start, end) e.g. [8, 20]
	} `json:"CustodyPolicyViolation"`

	Agent struct {
		Window             Duration `json:"window,omitzero"` // default 1h
		MaxSpend           Amounts  `json:"max_spend,omitempty"`
		MaxCount           int      `json:"max_count,omitempty"`
		ZScore             float64  `json:"zscore,omitempty"`      // default 4
		MinHistory         int      `json:"min_history,omitempty"` // default 10
		FlagNewDestination bool     `json:"flag_new_destination,omitempty"`
		MaxDenied          int      `json:"max_denied,omitempty"` // denied attempts per window, default 3
	} `json:"AgentSpendAnomaly"`

	Labels struct {
		HighCategories []string `json:"high_categories,omitempty"`
	} `json:"IntelligenceLabelChanged"`

	Reorg struct {
		HighDepth uint64 `json:"high_depth,omitempty"` // default 3
	} `json:"ChainReorgDetected"`
}

// DefaultHighCategories are label categories whose appearance is high severity.
var DefaultHighCategories = []string{"sanctions", "sanctioned", "phishing", "mixing", "mixer", "ransomware", "darknet",
	"darknet_market", "scam", "hack", "stolen_funds", "exploit", "terrorist_financing", "fraud"}

// ParseConfig decodes a rule pack, rejecting unknown fields and rule names.
func ParseConfig(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return &c, c.check()
}

// LoadConfig reads a rule pack file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(b)
}

func (c *Config) check() error {
	for _, d := range c.Disabled {
		if _, ok := RuleInfo[d]; !ok {
			return fmt.Errorf("rules: unknown rule %q in disabled", d)
		}
	}
	if c.MinSeverity != "" && c.MinSeverity.Rank() == 0 {
		return fmt.Errorf("rules: unknown min_severity %q", c.MinSeverity)
	}
	if c.Counterparty.MinLevel != "" && c.Counterparty.MinLevel.Rank() < 0 {
		return fmt.Errorf("rules: unknown min_level %q", c.Counterparty.MinLevel)
	}
	if h := c.Custody.AllowedHoursUTC; len(h) != 0 && (len(h) != 2 || h[0] < 0 || h[1] > 24 || h[0] >= h[1]) {
		return fmt.Errorf("rules: allowed_hours_utc must be [start, end) with 0 <= start < end <= 24")
	}
	for _, am := range []Amounts{c.Balance.MaxOutflow, c.Custody.MaxAmount, c.Custody.DailyLimit, c.Agent.MaxSpend} {
		for k, v := range am {
			if _, ok := new(big.Rat).SetString(v); !ok {
				return fmt.Errorf("rules: amount %q for %s is not a decimal", v, k)
			}
		}
	}
	return nil
}

func (c *Config) defaults() {
	if c.Balance.DropPct == 0 {
		c.Balance.DropPct = 30
	}
	if c.Balance.Window.Duration == 0 {
		c.Balance.Window.Duration = time.Hour
	}
	if c.Counterparty.MinLevel == "" {
		c.Counterparty.MinLevel = t.RiskHigh
	}
	if c.Agent.Window.Duration == 0 {
		c.Agent.Window.Duration = time.Hour
	}
	if c.Agent.ZScore == 0 {
		c.Agent.ZScore = 4
	}
	if c.Agent.MinHistory == 0 {
		c.Agent.MinHistory = 10
	}
	if c.Agent.MaxDenied == 0 {
		c.Agent.MaxDenied = 3
	}
	if len(c.Labels.HighCategories) == 0 {
		c.Labels.HighCategories = DefaultHighCategories
	}
	if c.Reorg.HighDepth == 0 {
		c.Reorg.HighDepth = 3
	}
}

// RiskLookup resolves counterparty risk (an intel.Client satisfies it through RiskScore).
type RiskLookup interface {
	RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error)
}

// windowEntry is an amount at a time, for rolling windows.
type windowEntry struct {
	At     int64  `json:"at"`
	Amount string `json:"amount"`
}

// State is the engine memory: rolling windows and learned facts. It serializes to JSON so the
// agent can persist it between runs.
type State struct {
	Outflows     map[string][]windowEntry `json:"outflows"`      // subject|asset
	CustodyDay   map[string]string        `json:"custody_day"`   // wallet|asset|yyyy-mm-dd -> total
	AgentSpend   map[string][]windowEntry `json:"agent_spend"`   // agent|asset
	AgentHistory map[string][]float64     `json:"agent_history"` // agent|asset -> recent amounts
	AgentDenied  map[string][]int64       `json:"agent_denied"`
	AgentDests   map[string]bool          `json:"agent_dests"` // agent|destination
	Thresholds   map[string]uint64        `json:"thresholds"`  // safe -> last threshold
	Risk         map[string]t.RiskLevel   `json:"risk"`        // chain|address -> level
	Sanctioned   map[string]bool          `json:"sanctioned"`
}

func newState() *State {
	return &State{Outflows: map[string][]windowEntry{}, CustodyDay: map[string]string{}, AgentSpend: map[string][]windowEntry{},
		AgentHistory: map[string][]float64{}, AgentDenied: map[string][]int64{}, AgentDests: map[string]bool{},
		Thresholds: map[string]uint64{}, Risk: map[string]t.RiskLevel{}, Sanctioned: map[string]bool{}}
}

// Engine evaluates events against the rule pack.
type Engine struct {
	cfg      Config
	disabled map[string]bool
	lookup   RiskLookup
	mu       sync.Mutex
	st       *State
	// Fired counts alerts by rule.
	Fired map[string]int
}

// NewEngine builds an engine. lookup may be nil.
func NewEngine(cfg Config, lookup RiskLookup) *Engine {
	cfg.defaults()
	e := &Engine{cfg: cfg, disabled: map[string]bool{}, lookup: lookup, st: newState(), Fired: map[string]int{}}
	for _, d := range cfg.Disabled {
		e.disabled[d] = true
	}
	return e
}

// Config returns the effective configuration (with defaults).
func (e *Engine) Config() Config { return e.cfg }

// SaveState writes the engine memory as JSON.
func (e *Engine) SaveState() ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return json.Marshal(e.st)
}

// LoadState restores engine memory.
func (e *Engine) LoadState(b []byte) error {
	st := newState()
	if err := json.Unmarshal(b, st); err != nil {
		return err
	}
	e.mu.Lock()
	e.st = st
	e.mu.Unlock()
	return nil
}

// Evaluate runs every enabled rule against an event and returns the alerts, in rule order.
func (e *Engine) Evaluate(ctx context.Context, ev collector.Event) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Alert
	emit := func(a Alert) {
		if e.disabled[a.Rule] {
			return
		}
		if e.cfg.MinSeverity != "" && a.Severity.Rank() < e.cfg.MinSeverity.Rank() {
			return
		}
		e.Fired[a.Rule]++
		out = append(out, a)
	}
	switch ev.Kind {
	case collector.KindBalance:
		e.balance(ev, emit)
	case collector.KindTransfer:
		e.outflow(ev, emit)
		e.counterparty(ctx, ev, emit)
	case collector.KindApproval:
		e.approval(ev, emit)
	case collector.KindMultisigChange:
		e.multisig(ev, emit)
	case collector.KindContractUpgrade:
		e.upgrade(ev, emit)
	case collector.KindCustodyTx:
		e.custody(ctx, ev, emit)
	case collector.KindStablecoinFreeze, collector.KindStablecoinPause:
		e.stablecoin(ev, emit)
	case collector.KindAgentSpend:
		e.agent(ev, emit)
	case collector.KindIntelRisk, collector.KindIntelLabels, collector.KindIntelSanctions:
		e.intelChange(ev, emit)
	case collector.KindReorg:
		e.reorg(ev, emit)
	}
	return out
}

func hasTag(tags, want []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, a := range tags {
		for _, b := range want {
			if strings.EqualFold(a, b) {
				return true
			}
		}
	}
	return false
}

func addrKey(c t.Chain, a string) string { return string(c) + "|" + strings.ToLower(a) }

func pruneWindow(es []windowEntry, now time.Time, w time.Duration) []windowEntry {
	cut := now.Add(-w).Unix()
	out := es[:0]
	for _, x := range es {
		if x.At > cut {
			out = append(out, x)
		}
	}
	return out
}

func sumWindow(es []windowEntry) *big.Rat {
	s := new(big.Rat)
	for _, x := range es {
		s.Add(s, rat(x.Amount))
	}
	return s
}

// 1. WalletBalanceAnomaly ----------------------------------------------------------------------

func (e *Engine) balance(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.Balance](ev)
	if err != nil || p.Previous == "" || !hasTag(ev.Tags, e.cfg.Balance.Tags) {
		return
	}
	prev, cur := rat(p.Previous), rat(p.Balance)
	if prev.Sign() <= 0 || prev.Cmp(rat(e.cfg.Balance.MinPrevious)) < 0 {
		return
	}
	change := new(big.Rat).Sub(cur, prev)
	pctR := new(big.Rat).Quo(new(big.Rat).Mul(change, big.NewRat(100, 1)), prev)
	pct, _ := pctR.Float64()
	facts := map[string]any{"asset": p.Asset, "previous": p.Previous, "balance": p.Balance, "delta": ratStr(change), "change_pct": math.Round(pct*100) / 100}
	switch {
	case pct <= -e.cfg.Balance.DropPct:
		sev := SevHigh
		if pct <= -90 {
			sev = SevCritical
		}
		emit(newAlert(RuleWalletBalanceAnomaly, sev, ev, ev.ID, fmt.Sprintf("%s balance dropped %.1f%%", p.Asset, -pct),
			fmt.Sprintf("Balance of %s fell from %s to %s %s.", p.Address, p.Previous, p.Balance, p.Asset), facts))
	case e.cfg.Balance.RisePct > 0 && pct >= e.cfg.Balance.RisePct:
		emit(newAlert(RuleWalletBalanceAnomaly, SevMedium, ev, ev.ID, fmt.Sprintf("%s balance rose %.1f%%", p.Asset, pct),
			fmt.Sprintf("Balance of %s rose from %s to %s %s.", p.Address, p.Previous, p.Balance, p.Asset), facts))
	}
}

func (e *Engine) outflow(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.Transfer](ev)
	if err != nil || p.Direction != "out" || ev.Subject == nil || !hasTag(ev.Tags, e.cfg.Balance.Tags) {
		return
	}
	limit, ok := e.cfg.Balance.MaxOutflow.limit(p.Asset)
	if !ok {
		return
	}
	at := ev.TimeValue()
	k := addrKey(ev.Subject.Chain, ev.Subject.Address) + "|" + p.Asset
	w := pruneWindow(e.st.Outflows[k], at, e.cfg.Balance.Window.Duration)
	before := sumWindow(w)
	w = append(w, windowEntry{At: at.Unix(), Amount: p.Amount})
	e.st.Outflows[k] = w
	total := sumWindow(w)
	// Fire once when the window total crosses the limit.
	if total.Cmp(limit) > 0 && before.Cmp(limit) <= 0 {
		emit(newAlert(RuleWalletBalanceAnomaly, SevHigh, ev, ev.ID, fmt.Sprintf("%s outflow above limit", p.Asset),
			fmt.Sprintf("%s sent %s %s within %s (limit %s).", ev.Subject.Address, ratStr(total), p.Asset, e.cfg.Balance.Window.Duration, ratStr(limit)),
			map[string]any{"asset": p.Asset, "window_total": ratStr(total), "limit": ratStr(limit), "window": e.cfg.Balance.Window.String(), "transfers": len(w)}))
	}
}

// 2. SuspiciousCounterparty --------------------------------------------------------------------

func (e *Engine) counterparty(ctx context.Context, ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.Transfer](ev)
	if err != nil || ev.Subject == nil {
		return
	}
	other := p.To
	if p.Direction == "in" {
		other = p.From
	}
	if p.Direction == "self" || other == "" {
		return
	}
	a := t.Address{Chain: ev.Subject.Chain, Address: other}
	k := addrKey(a.Chain, a.Address)
	level, known := e.st.Risk[k]
	sanctioned := e.st.Sanctioned[k]
	var labels []t.Label
	var prov *t.SourceProvenance
	if !known && e.cfg.Counterparty.Lookup && e.lookup != nil {
		if r, err := e.lookup.RiskScore(ctx, a); err == nil {
			level, sanctioned, labels, known = r.Level, r.Sanctioned, r.Labels, true
			e.st.Risk[k], e.st.Sanctioned[k] = r.Level, r.Sanctioned
			pv := r.Provenance
			prov = &pv
		}
	}
	if !known && !sanctioned {
		return
	}
	if !sanctioned && level.Rank() < e.cfg.Counterparty.MinLevel.Rank() {
		return
	}
	sev := SevHigh
	if sanctioned || level == t.RiskSevere {
		sev = SevCritical
	}
	verb := map[string]string{"in": "received from", "out": "sent to"}[p.Direction]
	facts := map[string]any{"counterparty": other, "risk_level": level, "sanctioned": sanctioned, "direction": p.Direction, "asset": p.Asset, "amount": p.Amount}
	var cats []string
	seenCat := map[string]bool{}
	for _, l := range labels {
		if !seenCat[l.Category] {
			seenCat[l.Category] = true
			cats = append(cats, l.Category)
		}
	}
	if len(cats) > 0 {
		facts["counterparty_categories"] = cats
	}
	al := newAlert(RuleSuspiciousCounterparty, sev, ev, ev.ID, fmt.Sprintf("Funds %s %s-risk address", verb, level),
		fmt.Sprintf("%s %s %s %s %s (risk %s, sanctioned %v).", ev.Subject.Address, verb, other, p.Amount, p.Asset, level, sanctioned), facts)
	if prov != nil {
		al.Provenance = prov
	}
	emit(al)
}

// 3. UnexpectedTokenApproval -------------------------------------------------------------------

func (e *Engine) approval(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.Approval](ev)
	if err != nil || p.Revoked {
		return
	}
	allowed := false
	for _, s := range e.cfg.Approval.SpenderAllowlist {
		allowed = allowed || strings.EqualFold(s, p.Spender)
	}
	var sev Severity
	var why string
	switch {
	case !allowed && (p.Unlimited || p.ForAll):
		sev, why = SevHigh, "unlimited approval to a spender that is not allowlisted"
	case !allowed:
		sev, why = SevMedium, "approval to a spender that is not allowlisted"
	case p.Unlimited && !e.cfg.Approval.AllowUnlimited:
		sev, why = SevLow, "unlimited approval to an allowlisted spender"
	default:
		return
	}
	kind := "allowance"
	if p.ForAll {
		kind = "operator (ApprovalForAll)"
	}
	emit(newAlert(RuleUnexpectedTokenApproval, sev, ev, ev.ID, "Unexpected token approval",
		fmt.Sprintf("%s granted %s %s on token %s: %s.", p.Owner, p.Spender, kind, p.Token, why),
		map[string]any{"owner": p.Owner, "spender": p.Spender, "token": p.Token, "unlimited": p.Unlimited, "for_all": p.ForAll, "amount": p.Amount, "allowlisted": allowed}))
}

// 4. MultisigConfigChanged ---------------------------------------------------------------------

func (e *Engine) multisig(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.MultisigChange](ev)
	if err != nil {
		return
	}
	sev := SevMedium
	facts := map[string]any{"safe": p.Safe, "change": p.Change}
	desc := fmt.Sprintf("Safe %s: %s", p.Safe, strings.ReplaceAll(p.Change, "_", " "))
	switch p.Change {
	case "owner_added", "module_enabled", "guard_changed":
		sev = SevHigh
	case "owner_removed", "module_disabled":
		sev = SevMedium
	case "threshold_changed":
		k := strings.ToLower(p.Safe)
		if p.Threshold != nil {
			facts["threshold"] = *p.Threshold
			if prev, ok := e.st.Thresholds[k]; ok {
				facts["previous_threshold"] = prev
				if *p.Threshold < prev {
					sev = SevHigh
					desc += fmt.Sprintf(" lowered from %d to %d", prev, *p.Threshold)
				}
			}
			if *p.Threshold <= 1 {
				sev = SevCritical
				desc += " (single signer can now move funds)"
			}
			e.st.Thresholds[k] = *p.Threshold
		}
	}
	if p.Account != "" {
		facts["account"] = p.Account
		desc += " " + p.Account
	}
	emit(newAlert(RuleMultisigConfigChanged, sev, ev, ev.ID, "Multisig configuration changed", desc+".", facts))
}

// 5. ContractUpgradeDetected -------------------------------------------------------------------

func (e *Engine) upgrade(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.ContractUpgrade](ev)
	if err != nil {
		return
	}
	sev := SevHigh
	expected := false
	for proxy, allowed := range e.cfg.Upgrade.Expected {
		if strings.EqualFold(proxy, p.Proxy) {
			for _, a := range allowed {
				expected = expected || strings.EqualFold(a, p.New)
			}
			if !expected {
				sev = SevCritical
			}
		}
	}
	if expected {
		sev = SevLow
	}
	emit(newAlert(RuleContractUpgradeDetected, sev, ev, ev.ID, "Proxy contract upgraded",
		fmt.Sprintf("Proxy %s changed %s to %s (expected: %v).", p.Proxy, p.Change, p.New, expected),
		map[string]any{"proxy": p.Proxy, "change": p.Change, "new": p.New, "old": p.Old, "expected": expected}))
}

// 6. CustodyPolicyViolation --------------------------------------------------------------------

func (e *Engine) custody(_ context.Context, ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.CustodyTx](ev)
	if err != nil || p.Status == "rejected" {
		return
	}
	c := e.cfg.Custody
	var violations []string
	sev := SevMedium
	if len(c.DestinationAllowlist) > 0 {
		ok := false
		for _, d := range c.DestinationAllowlist {
			ok = ok || strings.EqualFold(d, p.Destination)
		}
		if !ok {
			violations = append(violations, "destination_not_allowlisted")
			sev = SevHigh
		}
	}
	amt := rat(p.Amount)
	if lim, ok := c.MaxAmount.limit(p.Asset); ok && amt.Cmp(lim) > 0 {
		violations = append(violations, "per_tx_limit_exceeded")
		sev = SevHigh
	}
	at := ev.TimeValue()
	if lim, ok := c.DailyLimit.limit(p.Asset); ok {
		k := strings.ToLower(p.Wallet) + "|" + p.Asset + "|" + at.Format("2006-01-02")
		before := rat(e.st.CustodyDay[k])
		total := new(big.Rat).Add(before, amt)
		e.st.CustodyDay[k] = ratStr(total)
		if total.Cmp(lim) > 0 {
			violations = append(violations, "daily_limit_exceeded")
			sev = SevHigh
		}
	}
	required := max(c.MinApprovals, p.RequiredApps)
	if required > 0 && len(p.Approvers) < required && (p.Status == "" || p.Status == "signed" || p.Status == "broadcast" || p.Status == "approved") {
		violations = append(violations, "insufficient_approvals")
		sev = SevCritical
	}
	for _, a := range p.Approvers {
		if p.Initiator != "" && strings.EqualFold(a, p.Initiator) {
			violations = append(violations, "initiator_self_approved")
			sev = SevCritical
		}
	}
	if h := c.AllowedHoursUTC; len(h) == 2 {
		if hr := at.UTC().Hour(); hr < h[0] || hr >= h[1] {
			violations = append(violations, "outside_allowed_hours")
		}
	}
	if len(violations) == 0 {
		return
	}
	emit(newAlert(RuleCustodyPolicyViolation, sev, ev, ev.ID, "Custody policy violation",
		fmt.Sprintf("Custody transaction %s from %s to %s (%s %s) violates: %s.", p.TxID, p.Wallet, p.Destination, p.Amount, p.Asset, strings.Join(violations, ", ")),
		map[string]any{"tx_id": p.TxID, "wallet": p.Wallet, "destination": p.Destination, "asset": p.Asset, "amount": p.Amount,
			"violations": violations, "approvals": len(p.Approvers), "required_approvals": required}))
}

// 7. StablecoinFreezeEvent ---------------------------------------------------------------------

func (e *Engine) stablecoin(ev collector.Event, emit func(Alert)) {
	if ev.Kind == collector.KindStablecoinPause {
		p, err := collector.Payload[collector.StablecoinPause](ev)
		if err != nil {
			return
		}
		sev, what := SevHigh, "paused"
		if !p.Paused {
			sev, what = SevMedium, "unpaused"
		}
		emit(newAlert(RuleStablecoinFreezeEvent, sev, ev, ev.ID, fmt.Sprintf("%s contract %s", orAddr(p.Symbol, p.Token), what),
			fmt.Sprintf("Stablecoin %s (%s) was %s by its issuer; transfers are affected for all holders.", orAddr(p.Symbol, p.Token), p.Token, what),
			map[string]any{"token": p.Token, "symbol": p.Symbol, "paused": p.Paused}))
		return
	}
	p, err := collector.Payload[collector.StablecoinFreeze](ev)
	if err != nil {
		return
	}
	// A freeze of an address we watch (or have risk intel on) matters more than a random one.
	k := addrKey(ev.Chain, p.Account)
	_, knownRisk := e.st.Risk[k]
	watched := len(ev.Tags) > 0 && hasTag(ev.Tags, []string{"treasury", "hot-wallet", "counterparty", "customer", "vault"})
	sev := SevMedium
	switch {
	case p.Action == "funds_destroyed":
		sev = SevHigh
	case p.Action == "unfrozen":
		sev = SevLow
	}
	if watched || knownRisk {
		sev = SevCritical
		if p.Action == "unfrozen" {
			sev = SevMedium
		}
	}
	emit(newAlert(RuleStablecoinFreezeEvent, sev, ev, ev.ID, fmt.Sprintf("%s %s address", orAddr(p.Symbol, p.Token), p.Action),
		fmt.Sprintf("%s issuer action %q on %s.", orAddr(p.Symbol, p.Token), p.Action, p.Account),
		map[string]any{"token": p.Token, "symbol": p.Symbol, "account": p.Account, "action": p.Action, "amount": p.Amount, "watched": watched}))
}

func orAddr(sym, addr string) string {
	if sym != "" {
		return sym
	}
	return addr
}

// 8. AgentSpendAnomaly -------------------------------------------------------------------------

func meanStd(xs []float64) (float64, float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	return m, math.Sqrt(v / float64(len(xs)))
}

func (e *Engine) agent(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.AgentSpend](ev)
	if err != nil {
		return
	}
	c := e.cfg.Agent
	at := ev.TimeValue()
	ka := p.AgentID + "|" + p.Asset
	var reasons []string
	sev := SevMedium
	facts := map[string]any{"agent_id": p.AgentID, "destination": p.Destination, "asset": p.Asset, "amount": p.Amount, "verdict": p.Verdict}

	if p.Verdict == "deny" || p.Verdict == "denied" || p.Verdict == "rejected" {
		d := e.st.AgentDenied[p.AgentID]
		cut := at.Add(-c.Window.Duration).Unix()
		kept := d[:0]
		for _, x := range d {
			if x > cut {
				kept = append(kept, x)
			}
		}
		kept = append(kept, at.Unix())
		e.st.AgentDenied[p.AgentID] = kept
		if len(kept) == c.MaxDenied {
			reasons = append(reasons, fmt.Sprintf("%d denied payment attempts within %s (possible prompt injection or compromised agent)", len(kept), c.Window.Duration))
			sev = SevHigh
			facts["denied_in_window"] = len(kept)
		}
		if len(reasons) > 0 {
			emit(newAlert(RuleAgentSpendAnomaly, sev, ev, ev.ID, "AI agent spend anomaly", fmt.Sprintf("Agent %s: %s.", p.AgentID, strings.Join(reasons, "; ")), facts))
		}
		return // denied attempts do not count as spend
	}
	amt := rat(p.Amount)
	w := pruneWindow(e.st.AgentSpend[ka], at, c.Window.Duration)
	before := sumWindow(w)
	w = append(w, windowEntry{At: at.Unix(), Amount: p.Amount})
	e.st.AgentSpend[ka] = w
	total := sumWindow(w)
	if lim, ok := c.MaxSpend.limit(p.Asset); ok && total.Cmp(lim) > 0 && before.Cmp(lim) <= 0 {
		reasons = append(reasons, fmt.Sprintf("spent %s %s within %s (budget %s)", ratStr(total), p.Asset, c.Window.Duration, ratStr(lim)))
		sev = SevHigh
		facts["window_total"], facts["budget"] = ratStr(total), ratStr(lim)
	}
	if c.MaxCount > 0 && len(w) == c.MaxCount+1 {
		reasons = append(reasons, fmt.Sprintf("%d payments within %s (limit %d)", len(w), c.Window.Duration, c.MaxCount))
		sev = SevHigh
		facts["window_count"] = len(w)
	}
	kd := p.AgentID + "|" + strings.ToLower(p.Destination)
	hist := e.st.AgentHistory[ka]
	if c.FlagNewDestination && !e.st.AgentDests[kd] && len(hist) >= c.MinHistory {
		reasons = append(reasons, "first payment to a new destination")
		facts["new_destination"] = true
	}
	e.st.AgentDests[kd] = true
	f, _ := amt.Float64()
	if len(hist) >= c.MinHistory {
		m, sd := meanStd(hist)
		if sd == 0 {
			sd = math.Max(m*0.01, 1e-9)
		}
		if z := (f - m) / sd; z >= c.ZScore {
			reasons = append(reasons, fmt.Sprintf("amount %.4g is %.1f standard deviations above the agent's mean %.4g", f, z, m))
			sev = SevHigh
			facts["zscore"] = math.Round(z*10) / 10
		}
	}
	hist = append(hist, f)
	if len(hist) > 200 {
		hist = hist[len(hist)-200:]
	}
	e.st.AgentHistory[ka] = hist
	if len(reasons) == 0 {
		return
	}
	facts["reasons"] = reasons
	emit(newAlert(RuleAgentSpendAnomaly, sev, ev, ev.ID, "AI agent spend anomaly", fmt.Sprintf("Agent %s: %s.", p.AgentID, strings.Join(reasons, "; ")), facts))
}

// 9. IntelligenceLabelChanged ------------------------------------------------------------------

func (e *Engine) highCategory(cat string) bool {
	for _, c := range e.cfg.Labels.HighCategories {
		if strings.EqualFold(c, cat) {
			return true
		}
	}
	return false
}

func (e *Engine) intelChange(ev collector.Event, emit func(Alert)) {
	if ev.Subject == nil {
		return
	}
	k := addrKey(ev.Subject.Chain, ev.Subject.Address)
	switch ev.Kind {
	case collector.KindIntelRisk:
		p, err := collector.Payload[collector.IntelRisk](ev)
		if err != nil {
			return
		}
		e.st.Risk[k] = p.Level
		if p.Sanctioned {
			e.st.Sanctioned[k] = true
		}
		if p.Initial || p.Previous == nil || p.Level.Rank() <= p.Previous.Level.Rank() {
			return
		}
		sev := SevMedium
		if p.Level.Rank() >= t.RiskHigh.Rank() {
			sev = SevHigh
		}
		emit(newAlert(RuleIntelligenceLabelChanged, sev, ev, ev.ID, fmt.Sprintf("Risk level raised to %s", p.Level),
			fmt.Sprintf("Intelligence risk for %s rose from %s (%.0f) to %s (%.0f).", ev.Subject.Address, p.Previous.Level, p.Previous.Score, p.Level, p.Score),
			map[string]any{"previous_level": p.Previous.Level, "level": p.Level, "previous_score": p.Previous.Score, "score": p.Score}))
	case collector.KindIntelSanctions:
		p, err := collector.Payload[collector.IntelSanctions](ev)
		if err != nil {
			return
		}
		e.st.Sanctioned[k] = p.Sanctioned
		if p.Initial && !p.Sanctioned || p.Previous != nil && *p.Previous == p.Sanctioned {
			return
		}
		sev, title := SevCritical, "Address became sanctioned"
		if !p.Sanctioned {
			sev, title = SevMedium, "Address removed from sanctions lists"
		}
		var lists []string
		for _, h := range p.Hits {
			lists = append(lists, h.List+":"+h.EntryID)
		}
		emit(newAlert(RuleIntelligenceLabelChanged, sev, ev, ev.ID, title,
			fmt.Sprintf("Sanctions status of %s is now %v (%s).", ev.Subject.Address, p.Sanctioned, strings.Join(lists, ", ")),
			map[string]any{"sanctioned": p.Sanctioned, "hits": lists, "initial": p.Initial}))
	case collector.KindIntelLabels:
		p, err := collector.Payload[collector.IntelLabels](ev)
		if err != nil || p.Initial || len(p.Added)+len(p.Removed) == 0 {
			return
		}
		sev := SevLow
		var added, removed []string
		for _, l := range p.Added {
			added = append(added, l.Category+":"+l.Name)
			if e.highCategory(l.Category) {
				sev = SevHigh
			} else if sev.Rank() < SevMedium.Rank() {
				sev = SevMedium
			}
		}
		for _, l := range p.Removed {
			removed = append(removed, l.Category+":"+l.Name)
		}
		sort.Strings(added)
		sort.Strings(removed)
		emit(newAlert(RuleIntelligenceLabelChanged, sev, ev, ev.ID, "Intelligence labels changed",
			fmt.Sprintf("Labels of %s changed: added [%s], removed [%s].", ev.Subject.Address, strings.Join(added, ", "), strings.Join(removed, ", ")),
			map[string]any{"added": added, "removed": removed}))
	}
}

// 10. ChainReorgDetected -----------------------------------------------------------------------

func (e *Engine) reorg(ev collector.Event, emit func(Alert)) {
	p, err := collector.Payload[collector.Reorg](ev)
	if err != nil {
		return
	}
	sev := SevMedium
	if p.Depth >= e.cfg.Reorg.HighDepth || len(p.Orphaned) > 0 {
		sev = SevHigh
	}
	var txs []string
	for _, o := range p.Orphaned {
		if o.TxHash != "" {
			txs = append(txs, o.TxHash)
		}
	}
	desc := fmt.Sprintf("%s reorganized %d block(s) after block %d (old head %s, new head %s).", ev.Chain, p.Depth, p.ForkBlock, p.OldHead.Hash, p.NewHead.Hash)
	if len(txs) > 0 {
		desc += fmt.Sprintf(" %d previously reported transaction(s) were in orphaned blocks and must be re-checked.", len(txs))
	}
	emit(newAlert(RuleChainReorgDetected, sev, ev, ev.ID, fmt.Sprintf("Chain reorganization depth %d", p.Depth), desc,
		map[string]any{"depth": p.Depth, "fork_block": p.ForkBlock, "old_head": p.OldHead, "new_head": p.NewHead, "orphaned_txs": txs, "orphaned_events": len(p.Orphaned)}))
}
