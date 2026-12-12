package siem

import (
	"context"
	"testing"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

var base = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func ev(tt *testing.T, kind collector.Kind, at time.Time, key string, subject string, tags []string, payload any) collector.Event {
	tt.Helper()
	e, err := collector.NewEvent(kind, "test", at, key, payload)
	if err != nil {
		tt.Fatal(err)
	}
	e.Chain = t.ChainEthereum
	if subject != "" {
		e.Subject = &t.Address{Chain: t.ChainEthereum, Address: subject}
	}
	e.Tags = tags
	if err := e.Validate(); err != nil {
		tt.Fatal(err)
	}
	return e
}

func one(tt *testing.T, as []Alert, rule string) Alert {
	tt.Helper()
	var got []Alert
	for _, a := range as {
		if a.Rule == rule {
			got = append(got, a)
		}
	}
	if len(got) != 1 {
		tt.Fatalf("want one %s alert, got %d: %v", rule, len(got), as)
	}
	return got[0]
}

func none(tt *testing.T, as []Alert) {
	tt.Helper()
	if len(as) != 0 {
		tt.Fatalf("want no alerts, got %v", as)
	}
}

type fakeLookup map[string]t.RiskAssessment

func (f fakeLookup) RiskScore(_ context.Context, a t.Address) (*t.RiskAssessment, error) {
	r, ok := f[a.Address]
	if !ok {
		r = t.RiskAssessment{Subject: a, Level: t.RiskLow, Score: 5}
	}
	return &r, nil
}

func TestBalanceAndOutflow(tt *testing.T) {
	var c Config
	c.Balance.MaxOutflow = Amounts{"USDC": "1000"}
	e := NewEngine(c, nil)
	ctx := context.Background()
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindBalance, base, "b1", "0xw", nil, collector.Balance{Address: "0xw", Asset: "ETH", Balance: "10"})))
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindBalance, base, "b2", "0xw", nil, collector.Balance{Address: "0xw", Asset: "ETH", Balance: "9", Previous: "10"})))
	a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindBalance, base, "b3", "0xw", nil, collector.Balance{Address: "0xw", Asset: "ETH", Balance: "0.5", Previous: "10"})), RuleWalletBalanceAnomaly)
	if a.Severity != SevCritical || a.Facts["change_pct"] != -95.0 {
		tt.Fatalf("%+v", a)
	}
	out := func(key string, at time.Time, amt string) []Alert {
		return e.Evaluate(ctx, ev(tt, collector.KindTransfer, at, key, "0xw", nil, collector.Transfer{From: "0xw", To: "0xz", Asset: "USDC", Amount: amt, Direction: "out"}))
	}
	none(tt, out("t1", base, "600"))
	a = one(tt, out("t2", base.Add(10*time.Minute), "500"), RuleWalletBalanceAnomaly)
	if a.Facts["window_total"] != "1100" {
		tt.Fatalf("%+v", a.Facts)
	}
	none(tt, out("t3", base.Add(20*time.Minute), "1")) // already over: fires once per crossing
	none(tt, out("t4", base.Add(3*time.Hour), "900"))  // window rolled
}

func TestCounterparty(tt *testing.T) {
	var c Config
	c.Counterparty.Lookup = true
	look := fakeLookup{"0xbad": {Level: t.RiskSevere, Score: 95, Labels: []t.Label{{Name: "x", Category: "mixing"}}}, "0xsanc": {Level: t.RiskMedium, Sanctioned: true}}
	e := NewEngine(c, look)
	ctx := context.Background()
	tr := func(key, other, dir string) []Alert {
		p := collector.Transfer{From: "0xw", To: other, Asset: "ETH", Amount: "1", Direction: dir}
		if dir == "in" {
			p.From, p.To = other, "0xw"
		}
		return e.Evaluate(ctx, ev(tt, collector.KindTransfer, base, key, "0xw", nil, p))
	}
	a := one(tt, tr("1", "0xbad", "out"), RuleSuspiciousCounterparty)
	if a.Severity != SevCritical || a.Facts["counterparty"] != "0xbad" {
		tt.Fatalf("%+v", a)
	}
	if one(tt, tr("2", "0xsanc", "in"), RuleSuspiciousCounterparty).Severity != SevCritical {
		tt.Fatal("sanctioned should be critical")
	}
	none(tt, tr("3", "0xok", "out"))
	// Learned from intel events without a lookup.
	e2 := NewEngine(Config{}, nil)
	e2.Evaluate(ctx, ev(tt, collector.KindIntelRisk, base, "r", "0xhigh", nil, collector.IntelRisk{Score: 80, Level: t.RiskHigh, Initial: true}))
	one(tt, e2.Evaluate(ctx, ev(tt, collector.KindTransfer, base, "x", "0xw", nil, collector.Transfer{From: "0xw", To: "0xhigh", Asset: "ETH", Amount: "1", Direction: "out"})), RuleSuspiciousCounterparty)
}

func TestApprovalMultisigUpgrade(tt *testing.T) {
	var c Config
	c.Approval.SpenderAllowlist = []string{"0xok"}
	c.Upgrade.Expected = map[string][]string{"0xproxy": {"0ximpl1"}}
	e := NewEngine(c, nil)
	ctx := context.Background()
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindApproval, base, "a1", "0xw", nil, collector.Approval{Owner: "0xw", Spender: "0xevil", Token: "0xt", Unlimited: true})), RuleUnexpectedTokenApproval); a.Severity != SevHigh {
		tt.Fatal(a)
	}
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindApproval, base, "a2", "0xw", nil, collector.Approval{Owner: "0xw", Spender: "0xok", Token: "0xt", Unlimited: true})), RuleUnexpectedTokenApproval); a.Severity != SevLow {
		tt.Fatal(a)
	}
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindApproval, base, "a3", "0xw", nil, collector.Approval{Owner: "0xw", Spender: "0xok", Token: "0xt", Amount: "5"})))
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindApproval, base, "a4", "0xw", nil, collector.Approval{Owner: "0xw", Spender: "0xevil", Token: "0xt", Revoked: true})))

	th := func(key string, n uint64) Alert {
		return one(tt, e.Evaluate(ctx, ev(tt, collector.KindMultisigChange, base, key, "0xsafe", nil, collector.MultisigChange{Safe: "0xsafe", Change: "threshold_changed", Threshold: &n})), RuleMultisigConfigChanged)
	}
	if a := th("m1", 3); a.Severity != SevMedium {
		tt.Fatal(a)
	}
	if a := th("m2", 2); a.Severity != SevHigh || a.Facts["previous_threshold"] != uint64(3) {
		tt.Fatal(a)
	}
	if a := th("m3", 1); a.Severity != SevCritical {
		tt.Fatal(a)
	}
	up := func(key, proxy, impl string) Alert {
		return one(tt, e.Evaluate(ctx, ev(tt, collector.KindContractUpgrade, base, key, proxy, nil, collector.ContractUpgrade{Proxy: proxy, Change: "implementation", New: impl})), RuleContractUpgradeDetected)
	}
	if up("u1", "0xproxy", "0ximpl1").Severity != SevLow || up("u2", "0xproxy", "0xother").Severity != SevCritical || up("u3", "0xunlisted", "0xany").Severity != SevHigh {
		tt.Fatal("upgrade severities")
	}
}

func TestCustody(tt *testing.T) {
	var c Config
	c.Custody.DestinationAllowlist = []string{"vault"}
	c.Custody.MaxAmount = Amounts{"BTC": "10"}
	c.Custody.DailyLimit = Amounts{"*": "15"}
	c.Custody.MinApprovals = 2
	c.Custody.AllowedHoursUTC = []int{8, 20}
	e := NewEngine(c, nil)
	ctx := context.Background()
	tx := func(key string, at time.Time, p collector.CustodyTx) []Alert {
		return e.Evaluate(ctx, ev(tt, collector.KindCustodyTx, at, key, "", nil, p))
	}
	ok := collector.CustodyTx{TxID: "1", Wallet: "hot", Destination: "vault", Asset: "BTC", Amount: "8", Approvers: []string{"a", "b"}, Initiator: "c"}
	none(tt, tx("1", base, ok))
	a := one(tt, tx("2", base, ok), RuleCustodyPolicyViolation) // 16 BTC today
	if v := a.Facts["violations"].([]string); len(v) != 1 || v[0] != "daily_limit_exceeded" {
		tt.Fatal(v)
	}
	bad := collector.CustodyTx{TxID: "3", Wallet: "w2", Destination: "elsewhere", Asset: "BTC", Amount: "11", Approvers: []string{"c"}, Initiator: "c"}
	a = one(tt, tx("3", base.Add(10*time.Hour), bad), RuleCustodyPolicyViolation) // 22:00 UTC
	if a.Severity != SevCritical || len(a.Facts["violations"].([]string)) != 5 {
		tt.Fatal(a.Facts)
	}
	rej := bad
	rej.Status = "rejected"
	none(tt, tx("4", base, rej))
}

func TestStablecoinAgentLabelsReorg(tt *testing.T) {
	var c Config
	c.Agent.MaxSpend = Amounts{"USDC": "100"}
	c.Agent.MaxCount = 50
	c.Agent.FlagNewDestination = true
	c.Agent.MinHistory = 5
	e := NewEngine(c, nil)
	ctx := context.Background()
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindStablecoinFreeze, base, "f1", "0xc", []string{"counterparty"}, collector.StablecoinFreeze{Token: "0xusdt", Symbol: "USDT", Account: "0xc", Action: "frozen"})), RuleStablecoinFreezeEvent); a.Severity != SevCritical {
		tt.Fatal(a)
	}
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindStablecoinFreeze, base, "f2", "0xr", nil, collector.StablecoinFreeze{Token: "0xusdt", Account: "0xr", Action: "frozen"})), RuleStablecoinFreezeEvent); a.Severity != SevMedium {
		tt.Fatal(a)
	}
	one(tt, e.Evaluate(ctx, ev(tt, collector.KindStablecoinPause, base, "p", "0xusdt", nil, collector.StablecoinPause{Token: "0xusdt", Paused: true})), RuleStablecoinFreezeEvent)

	spend := func(key string, min int, dest, amt, verdict string) []Alert {
		return e.Evaluate(ctx, ev(tt, collector.KindAgentSpend, base.Add(time.Duration(min)*time.Minute), key, "", nil,
			collector.AgentSpend{AgentID: "ag", Destination: dest, Asset: "USDC", Amount: amt, Verdict: verdict}))
	}
	for i := range 6 {
		none(tt, spend("s"+string(rune('a'+i)), i, "shop", "10", "allow"))
	}
	a := one(tt, spend("big", 7, "new-dest", "50", "allow"), RuleAgentSpendAnomaly)
	if a.Facts["new_destination"] != true || a.Facts["zscore"] == nil || a.Facts["window_total"] != "110" {
		tt.Fatal(a.Facts)
	}
	none(tt, spend("d1", 8, "x", "999", "deny"))
	none(tt, spend("d2", 8, "x", "999", "deny"))
	if a := one(tt, spend("d3", 9, "x", "999", "deny"), RuleAgentSpendAnomaly); a.Facts["denied_in_window"] != 3 {
		tt.Fatal(a.Facts)
	}

	none(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelLabels, base, "l0", "0xa", nil, collector.IntelLabels{Initial: true, Labels: []t.Label{{Name: "x", Category: "exchange"}}})))
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelLabels, base, "l1", "0xa", nil, collector.IntelLabels{Added: []t.Label{{Name: "y", Category: "mixing"}}})), RuleIntelligenceLabelChanged); a.Severity != SevHigh {
		tt.Fatal(a)
	}
	if a := one(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelSanctions, base, "s1", "0xa", nil, collector.IntelSanctions{Sanctioned: true, Initial: true, Hits: []t.SanctionsHit{{List: "OFAC", EntryID: "1", Name: "n"}}})), RuleIntelligenceLabelChanged); a.Severity != SevCritical {
		tt.Fatal(a)
	}
	f := false
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelSanctions, base, "s2", "0xb", nil, collector.IntelSanctions{Sanctioned: false, Previous: &f, Hits: []t.SanctionsHit{}})))
	one(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelRisk, base, "r1", "0xa", nil, collector.IntelRisk{Level: t.RiskHigh, Score: 80, Previous: &collector.RiskSummary{Level: t.RiskLow, Score: 10}})), RuleIntelligenceLabelChanged)
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindIntelRisk, base, "r2", "0xa", nil, collector.IntelRisk{Level: t.RiskLow, Score: 10, Previous: &collector.RiskSummary{Level: t.RiskHigh, Score: 80}})))

	a = one(tt, e.Evaluate(ctx, ev(tt, collector.KindReorg, base, "rg", "", nil, collector.Reorg{Depth: 1, ForkBlock: 9, OldHead: collector.BlockRef{Number: 10, Hash: "0xa"}, NewHead: collector.BlockRef{Number: 10, Hash: "0xb"}})), RuleChainReorgDetected)
	if a.Severity != SevMedium {
		tt.Fatal(a)
	}
	a = one(tt, e.Evaluate(ctx, ev(tt, collector.KindReorg, base, "rg2", "", nil, collector.Reorg{Depth: 1, ForkBlock: 9, Orphaned: []collector.OrphanedRef{{EventID: "e", TxHash: "0xt", Block: 10}}})), RuleChainReorgDetected)
	if a.Severity != SevHigh || len(a.Facts["orphaned_txs"].([]string)) != 1 {
		tt.Fatal(a)
	}
}

func TestDisabledAndMinSeverityAndState(tt *testing.T) {
	c, err := ParseConfig([]byte(`{"disabled":["ChainReorgDetected"],"min_severity":"high","AgentSpendAnomaly":{"window":"30m","max_spend":{"USDC":"5"}}}`))
	if err != nil {
		tt.Fatal(err)
	}
	e := NewEngine(*c, nil)
	ctx := context.Background()
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindReorg, base, "r", "", nil, collector.Reorg{Depth: 9})))
	none(tt, e.Evaluate(ctx, ev(tt, collector.KindStablecoinFreeze, base, "f", "0xr", nil, collector.StablecoinFreeze{Token: "t", Account: "0xr", Action: "frozen"}))) // medium < high
	e.Evaluate(ctx, ev(tt, collector.KindAgentSpend, base, "a", "", nil, collector.AgentSpend{AgentID: "a", Destination: "d", Asset: "USDC", Amount: "4"}))
	saved, _ := e.SaveState()
	e2 := NewEngine(*c, nil)
	if err := e2.LoadState(saved); err != nil {
		tt.Fatal(err)
	}
	one(tt, e2.Evaluate(ctx, ev(tt, collector.KindAgentSpend, base.Add(time.Minute), "b", "", nil, collector.AgentSpend{AgentID: "a", Destination: "d", Asset: "USDC", Amount: "4"})), RuleAgentSpendAnomaly)
	for _, bad := range []string{`{"disabled":["Nope"]}`, `{"min_severity":"urgent"}`, `{"CustodyPolicyViolation":{"allowed_hours_utc":[20,8]}}`, `{"CustodyPolicyViolation":{"max_amount":{"BTC":"lots"}}}`, `{"extra":1}`} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			tt.Errorf("accepted %s", bad)
		}
	}
}
