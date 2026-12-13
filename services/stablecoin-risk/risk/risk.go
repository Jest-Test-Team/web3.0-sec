// Package risk is the Stablecoin Risk Engine (H4). It scores a point-in-time snapshot of a
// stablecoin: market price against the peg across several sources, oracle agreement, reserve
// coverage and quality, attestation freshness, supply growth and mint concentration, and issuer
// controls (freezes, contract pause, redemption pause). Every amount is an exact decimal string.
//
// The result is a 0–100 score, a level and a list of coded findings, each with the points it
// contributed, so a score can always be explained.
package risk

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// Levels.
const (
	None   = "none"
	Low    = "low"
	Medium = "medium"
	High   = "high"
	Severe = "severe"
)

var levelRank = map[string]int{None: 0, Low: 1, Medium: 2, High: 3, Severe: 4}

// LevelRank orders levels; unknown is -1.
func LevelRank(l string) int {
	if r, ok := levelRank[l]; ok {
		return r
	}
	return -1
}

// Snapshot is the input.
type Snapshot struct {
	Asset    string        `json:"asset"`
	Peg      Peg           `json:"peg"`
	At       time.Time     `json:"at"`
	Decimals int           `json:"decimals"` // token base-unit decimals, used for event amounts
	Prices   []Price       `json:"prices"`
	Reserves *Reserves     `json:"reserves,omitempty"`
	Supply   []ChainSupply `json:"supply"`
	// Mints and burns in the lookback window (whole tokens).
	Mints  []Movement `json:"mints,omitempty"`
	Burns  []Movement `json:"burns,omitempty"`
	Freeze []Freeze   `json:"freezes,omitempty"`
	// Paused is a contract-wide transfer pause.
	Paused bool `json:"paused,omitempty"`
	// RedemptionsPaused is an issuer-side halt of redemptions.
	RedemptionsPaused bool `json:"redemptions_paused,omitempty"`
}

// Peg is the reference value.
type Peg struct {
	Currency string `json:"currency"`
	Target   string `json:"target"` // e.g. "1"
}

// Price is one market or oracle observation.
type Price struct {
	Source string    `json:"source"`
	Price  string    `json:"price"`
	At     time.Time `json:"at"`
}

// Reserves is the latest reserve attestation.
type Reserves struct {
	TotalUSD    string      `json:"total_usd"`
	AttestedAt  time.Time   `json:"attested_at"`
	Attester    string      `json:"attester,omitempty"`
	Composition []Component `json:"composition,omitempty"`
}

// Component is one reserve asset class: cash, tbill, repo, mmf (high quality), commercial_paper,
// corporate_bond, secured_loan, crypto, other.
type Component struct {
	Type string `json:"type"`
	USD  string `json:"usd"`
}

// ChainSupply is circulating supply on one chain (whole tokens).
type ChainSupply struct {
	Chain       string `json:"chain"`
	Circulating string `json:"circulating"`
}

// Movement is a mint or burn (whole tokens).
type Movement struct {
	Account string    `json:"account,omitempty"`
	Amount  string    `json:"amount"`
	At      time.Time `json:"at,omitempty"`
}

// Freeze is an issuer freeze action.
type Freeze struct {
	Account string    `json:"account"`
	Action  string    `json:"action"` // frozen | unfrozen | funds_destroyed
	At      time.Time `json:"at,omitempty"`
}

// Finding is one coded signal.
type Finding struct {
	Code     string         `json:"code"`
	Severity string         `json:"severity"`
	Points   int            `json:"points"`
	Detail   string         `json:"detail"`
	Facts    map[string]any `json:"facts,omitempty"`
}

// Assessment is the output.
type Assessment struct {
	Asset    string         `json:"asset"`
	At       string         `json:"at"`
	Score    int            `json:"score"`
	Level    string         `json:"level"`
	Findings []Finding      `json:"findings"`
	Metrics  map[string]any `json:"metrics"`
}

// Thresholds tune the engine; zero values take the defaults below.
type Thresholds struct {
	DepegBps          [3]float64    // medium, high, severe (default 50, 100, 300)
	OracleSpreadBps   float64       // default 50
	PriceMaxAge       time.Duration // default 1h
	CoverageMin       float64       // below this ratio = undercollateralized (default 1.0)
	CoverageThin      float64       // below this = thin buffer (default 1.005)
	HQShareMin        [2]float64    // high-quality share: medium below 0.8, high below 0.5
	AttestationMaxAge [2]time.Duration
	SupplyGrowth      [2]float64 // net mint / supply: medium 0.05, high 0.10
	MintConcentration float64    // top recipient share of mints (default 0.8)
}

func (t *Thresholds) defaults() {
	if t.DepegBps == [3]float64{} {
		t.DepegBps = [3]float64{50, 100, 300}
	}
	if t.OracleSpreadBps == 0 {
		t.OracleSpreadBps = 50
	}
	if t.PriceMaxAge == 0 {
		t.PriceMaxAge = time.Hour
	}
	if t.CoverageMin == 0 {
		t.CoverageMin = 1
	}
	if t.CoverageThin == 0 {
		t.CoverageThin = 1.005
	}
	if t.HQShareMin == [2]float64{} {
		t.HQShareMin = [2]float64{0.8, 0.5}
	}
	if t.AttestationMaxAge == [2]time.Duration{} {
		t.AttestationMaxAge = [2]time.Duration{35 * 24 * time.Hour, 95 * 24 * time.Hour}
	}
	if t.SupplyGrowth == [2]float64{} {
		t.SupplyGrowth = [2]float64{0.05, 0.10}
	}
	if t.MintConcentration == 0 {
		t.MintConcentration = 0.8
	}
}

var highQuality = map[string]bool{"cash": true, "tbill": true, "repo": true, "mmf": true}

func dec(s, field string) (*big.Rat, error) {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(s))
	if !ok {
		return nil, fmt.Errorf("%s: not a decimal: %q", field, s)
	}
	return r, nil
}

func f(r *big.Rat) float64 { v, _ := r.Float64(); return v }

// Assess scores a snapshot.
func Assess(s Snapshot, th Thresholds) (*Assessment, error) {
	th.defaults()
	if s.Asset == "" {
		return nil, errors.New("asset is required")
	}
	if s.At.IsZero() {
		s.At = time.Now().UTC()
	}
	if s.Peg.Target == "" {
		s.Peg.Target = "1"
	}
	target, err := dec(s.Peg.Target, "peg.target")
	if err != nil {
		return nil, err
	}
	if target.Sign() <= 0 {
		return nil, errors.New("peg.target must be positive")
	}
	a := &Assessment{Asset: s.Asset, At: s.At.UTC().Format(time.RFC3339), Findings: []Finding{}, Metrics: map[string]any{}}
	add := func(code, sev string, pts int, detail string, facts map[string]any) {
		a.Findings = append(a.Findings, Finding{Code: code, Severity: sev, Points: pts, Detail: detail, Facts: facts})
	}

	// --- Price and oracles -------------------------------------------------------------
	var fresh []float64
	for i, p := range s.Prices {
		v, err := dec(p.Price, fmt.Sprintf("prices[%d].price", i))
		if err != nil {
			return nil, err
		}
		if !p.At.IsZero() && s.At.Sub(p.At) > th.PriceMaxAge {
			add("STALE_PRICE", Low, 3, fmt.Sprintf("%s price is %s old", p.Source, s.At.Sub(p.At).Round(time.Minute)), map[string]any{"source": p.Source})
			continue
		}
		fresh = append(fresh, f(v))
	}
	if len(fresh) == 0 {
		add("NO_PRICE", High, 20, "no fresh price observation", nil)
	} else {
		sort.Float64s(fresh)
		med := median(fresh)
		tg := f(target)
		bps := (med - tg) / tg * 10000
		a.Metrics["median_price"] = round(med, 6)
		a.Metrics["deviation_bps"] = round(bps, 1)
		abs := bps
		if abs < 0 {
			abs = -abs
		}
		switch {
		case abs >= th.DepegBps[2]:
			add("DEPEG", Severe, 50, fmt.Sprintf("median price %.4f is %.0f bps from the peg", med, bps), nil)
		case abs >= th.DepegBps[1]:
			add("DEPEG", High, 30, fmt.Sprintf("median price %.4f is %.0f bps from the peg", med, bps), nil)
		case abs >= th.DepegBps[0]:
			add("DEPEG", Medium, 15, fmt.Sprintf("median price %.4f is %.0f bps from the peg", med, bps), nil)
		}
		if len(fresh) >= 2 {
			spread := (fresh[len(fresh)-1] - fresh[0]) / tg * 10000
			a.Metrics["oracle_spread_bps"] = round(spread, 1)
			if spread >= th.OracleSpreadBps {
				add("ORACLE_DIVERGENCE", Medium, 10, fmt.Sprintf("price sources disagree by %.0f bps", spread), nil)
			}
		} else {
			add("SINGLE_PRICE_SOURCE", Low, 3, "only one fresh price source; depeg detection cannot be cross-checked", nil)
		}
	}

	// --- Supply ------------------------------------------------------------------------
	supply := new(big.Rat)
	for i, c := range s.Supply {
		v, err := dec(c.Circulating, fmt.Sprintf("supply[%d].circulating", i))
		if err != nil {
			return nil, err
		}
		if v.Sign() < 0 {
			return nil, fmt.Errorf("supply[%d]: negative", i)
		}
		supply.Add(supply, v)
	}
	a.Metrics["total_supply"] = supply.FloatString(2)

	// --- Reserves ----------------------------------------------------------------------
	if s.Reserves == nil {
		add("NO_ATTESTATION", High, 25, "no reserve attestation provided", nil)
	} else {
		r := s.Reserves
		total, err := dec(r.TotalUSD, "reserves.total_usd")
		if err != nil {
			return nil, err
		}
		if supply.Sign() > 0 {
			// Coverage compares reserves with the supply valued at the peg.
			liab := new(big.Rat).Mul(supply, target)
			cov := f(new(big.Rat).Quo(total, liab))
			a.Metrics["reserve_coverage"] = round(cov, 4)
			switch {
			case cov < th.CoverageMin:
				add("UNDERCOLLATERALIZED", Severe, 40, fmt.Sprintf("reserves cover %.2f%% of supply", cov*100), map[string]any{"shortfall_usd": new(big.Rat).Sub(liab, total).FloatString(2)})
			case cov < th.CoverageThin:
				add("THIN_RESERVE_BUFFER", Low, 5, fmt.Sprintf("reserves cover %.2f%% of supply", cov*100), nil)
			}
		}
		if len(r.Composition) > 0 {
			sum, hq := new(big.Rat), new(big.Rat)
			for i, c := range r.Composition {
				v, err := dec(c.USD, fmt.Sprintf("reserves.composition[%d].usd", i))
				if err != nil {
					return nil, err
				}
				sum.Add(sum, v)
				if highQuality[strings.ToLower(c.Type)] {
					hq.Add(hq, v)
				}
			}
			if sum.Sign() > 0 {
				share := f(new(big.Rat).Quo(hq, sum))
				a.Metrics["high_quality_share"] = round(share, 4)
				switch {
				case share < th.HQShareMin[1]:
					add("LOW_RESERVE_QUALITY", High, 20, fmt.Sprintf("only %.1f%% of reserves are cash, T-bills, repo or MMF", share*100), nil)
				case share < th.HQShareMin[0]:
					add("LOW_RESERVE_QUALITY", Medium, 10, fmt.Sprintf("only %.1f%% of reserves are cash, T-bills, repo or MMF", share*100), nil)
				}
				diff := f(new(big.Rat).Sub(sum, total))
				if diff > 0.005*f(total) || diff < -0.005*f(total) {
					add("ATTESTATION_INCONSISTENT", Medium, 10, "reserve composition does not add up to total_usd", map[string]any{"composition_usd": sum.FloatString(2)})
				}
			}
		}
		if r.AttestedAt.IsZero() {
			add("ATTESTATION_UNDATED", Medium, 10, "attestation has no date", nil)
		} else {
			age := s.At.Sub(r.AttestedAt)
			a.Metrics["attestation_age_days"] = round(age.Hours()/24, 1)
			switch {
			case age > th.AttestationMaxAge[1]:
				add("ATTESTATION_STALE", High, 20, fmt.Sprintf("last attestation is %.0f days old", age.Hours()/24), nil)
			case age > th.AttestationMaxAge[0]:
				add("ATTESTATION_STALE", Medium, 10, fmt.Sprintf("last attestation is %.0f days old", age.Hours()/24), nil)
			case age < 0:
				add("ATTESTATION_FUTURE_DATED", Medium, 10, "attestation is dated after the snapshot", nil)
			}
		}
	}

	// --- Mint/burn flow ----------------------------------------------------------------
	minted, burned := new(big.Rat), new(big.Rat)
	byAcct := map[string]*big.Rat{}
	for i, m := range s.Mints {
		v, err := dec(m.Amount, fmt.Sprintf("mints[%d].amount", i))
		if err != nil {
			return nil, err
		}
		minted.Add(minted, v)
		if byAcct[m.Account] == nil {
			byAcct[m.Account] = new(big.Rat)
		}
		byAcct[m.Account].Add(byAcct[m.Account], v)
	}
	for i, b := range s.Burns {
		v, err := dec(b.Amount, fmt.Sprintf("burns[%d].amount", i))
		if err != nil {
			return nil, err
		}
		burned.Add(burned, v)
	}
	if supply.Sign() > 0 && minted.Sign() > 0 {
		net := f(new(big.Rat).Quo(new(big.Rat).Sub(minted, burned), supply))
		a.Metrics["net_mint_share"] = round(net, 4)
		switch {
		case net >= th.SupplyGrowth[1]:
			add("SUPPLY_SURGE", High, 20, fmt.Sprintf("net minting of %.1f%% of supply in the window", net*100), nil)
		case net >= th.SupplyGrowth[0]:
			add("SUPPLY_SURGE", Medium, 10, fmt.Sprintf("net minting of %.1f%% of supply in the window", net*100), nil)
		}
		top, topAcct := 0.0, ""
		for acct, v := range byAcct {
			if sh := f(new(big.Rat).Quo(v, minted)); sh > top || (sh == top && acct < topAcct) {
				top, topAcct = sh, acct
			}
		}
		if len(s.Mints) >= 2 && top >= th.MintConcentration && f(new(big.Rat).Quo(minted, supply)) >= 0.01 {
			add("MINT_CONCENTRATION", Medium, 8, fmt.Sprintf("%.0f%% of new supply went to one account", top*100), map[string]any{"account": topAcct})
		}
	}

	// --- Issuer controls ---------------------------------------------------------------
	frozen, destroyed := 0, 0
	for _, fz := range s.Freeze {
		switch fz.Action {
		case "frozen":
			frozen++
		case "funds_destroyed":
			destroyed++
		}
	}
	if frozen+destroyed > 0 {
		a.Metrics["freezes"] = frozen
		a.Metrics["funds_destroyed"] = destroyed
		pts, sev := 2, Low
		if frozen+destroyed >= 10 {
			pts, sev = 5, Medium
		}
		add("FREEZE_ACTIVITY", sev, pts, fmt.Sprintf("%d freeze and %d destroy actions in the window", frozen, destroyed), nil)
	}
	if s.Paused {
		add("CONTRACT_PAUSED", High, 30, "token transfers are paused", nil)
	}
	if s.RedemptionsPaused {
		add("REDEMPTIONS_PAUSED", High, 30, "issuer redemptions are paused", nil)
	}

	for _, x := range a.Findings {
		a.Score += x.Points
	}
	if a.Score > 100 {
		a.Score = 100
	}
	a.Level = levelFor(a.Score, a.Findings)
	sort.SliceStable(a.Findings, func(i, j int) bool { return a.Findings[i].Points > a.Findings[j].Points })
	return a, nil
}

// levelFor maps the score to a level; a single severe finding is always at least high.
func levelFor(score int, fs []Finding) string {
	l := None
	switch {
	case score >= 70:
		l = Severe
	case score >= 40:
		l = High
	case score >= 20:
		l = Medium
	case score > 0:
		l = Low
	}
	for _, x := range fs {
		if x.Severity == Severe && LevelRank(l) < LevelRank(High) {
			l = High
		}
	}
	return l
}

func median(v []float64) float64 {
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

func round(v float64, places int) float64 {
	p := 1.0
	for range places {
		p *= 10
	}
	if v < 0 {
		return -float64(int64(-v*p+0.5)) / p
	}
	return float64(int64(v*p+0.5)) / p
}

// MergeEvents folds crypto-intel-collector (E4) stablecoin events for the snapshot's token into
// it: stablecoin.supply (mint/burn), stablecoin.freeze and stablecoin.pause. Amounts in events are
// base units and are scaled by Snapshot.Decimals. token matches the event's token or symbol.
func MergeEvents(s *Snapshot, jsonl []byte, token string) (int, error) {
	n := 0
	scale := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(s.Decimals)), nil))
	sc := bufio.NewScanner(bytes.NewReader(jsonl))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var pauseAt time.Time
	for line := 1; sc.Scan(); line++ {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 || b[0] == '#' {
			continue
		}
		var ev struct {
			Kind string          `json:"kind"`
			Time time.Time       `json:"time"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(b, &ev); err != nil {
			return n, fmt.Errorf("events line %d: %w", line, err)
		}
		var d struct {
			Token, Symbol, Action, Amount, Account string
			Paused                                 bool
		}
		if !strings.HasPrefix(ev.Kind, "stablecoin.") {
			continue
		}
		if err := json.Unmarshal(ev.Data, &d); err != nil {
			return n, fmt.Errorf("events line %d: %w", line, err)
		}
		if token != "" && !strings.EqualFold(d.Token, token) && !strings.EqualFold(d.Symbol, token) {
			continue
		}
		switch ev.Kind {
		case "stablecoin.supply":
			v, err := dec(d.Amount, fmt.Sprintf("events line %d amount", line))
			if err != nil {
				return n, err
			}
			m := Movement{Account: d.Account, Amount: new(big.Rat).Quo(v, scale).FloatString(s.Decimals), At: ev.Time}
			if d.Action == "burn" {
				s.Burns = append(s.Burns, m)
			} else {
				s.Mints = append(s.Mints, m)
			}
		case "stablecoin.freeze":
			s.Freeze = append(s.Freeze, Freeze{Account: d.Account, Action: d.Action, At: ev.Time})
		case "stablecoin.pause":
			if !ev.Time.Before(pauseAt) { // the latest pause/unpause wins
				pauseAt, s.Paused = ev.Time, d.Paused
			}
		default:
			continue
		}
		n++
	}
	return n, sc.Err()
}
