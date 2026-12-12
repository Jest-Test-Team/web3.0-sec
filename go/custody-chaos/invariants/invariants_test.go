package invariants

import "testing"

func clean() *Observation {
	return &Observation{
		Policy:    Policy{PerTxMax: "100", WindowMax: "150", TravelRuleThreshold: "50", Quorum: 2, Confirmations: 2, KYTRequired: true, TravelRule: true},
		Requests:  []Request{{ID: "w1", Account: "a", To: "0xAA", Amount: "60"}, {ID: "w2", Account: "a", To: "0xbb", Amount: "10"}},
		Intents:   []Intent{{ID: "w1", Account: "a", To: "0xAA", Amount: "60", Status: "confirmed", Authorized: true, KYT: "clear", TravelRule: "accepted", TxHashes: []string{"0x1"}}, {ID: "w2", Account: "a", To: "0xbb", Amount: "10", Status: "rejected", KYT: "severe"}},
		Transfers: []Transfer{{Hash: "0x1", To: "0xaa", Amount: "60", Fee: "1", Confirmations: 3, IntentID: "w1"}},
		Audit: Audit{Verified: true, Events: []AuditEvent{{1, "requested", "w1", ""}, {2, "approved", "w1", ""}, {3, "signed", "w1", "0x1"}, {4, "broadcast", "w1", "0x1"},
			{5, "requested", "w2", ""}, {6, "rejected", "w2", ""}}},
		Ledger:    Ledger{Debited: map[string]string{"a": "60"}, ChainDelta: "-61"},
		Recovered: true,
	}
}

func failed(rs []Result) map[string]bool {
	m := map[string]bool{}
	for _, r := range rs {
		if !r.Passed {
			m[r.ID] = true
		}
	}
	return m
}

func TestCleanPasses(t *testing.T) {
	for _, r := range Check(clean()) {
		if !r.Passed {
			t.Fatalf("%s: %v", r.ID, r.Violations)
		}
	}
}

func TestEachInvariantDetects(t *testing.T) {
	cases := map[string]func(o *Observation){
		"INV-01": func(o *Observation) { o.Intents[0].Authorized = false },
		"INV-02": func(o *Observation) {
			o.Transfers = append(o.Transfers, Transfer{Hash: "0x2", To: "0xaa", Amount: "60", Fee: "1", Confirmations: 3, IntentID: "w1"})
		},
		"INV-03": func(o *Observation) { o.Intents[0].KYT = "error" },
		"INV-04": func(o *Observation) { o.Audit.Events = o.Audit.Events[:2] },
		"INV-05": func(o *Observation) { o.Transfers = nil; o.Ledger.ChainDelta = "0" },
	}
	for id, mut := range cases {
		o := clean()
		mut(o)
		f := failed(Check(o))
		if !f[id] {
			t.Errorf("%s not detected: %v", id, Check(o))
		}
	}
	o := clean()
	o.Transfers = append(o.Transfers, Transfer{Hash: "0x9", To: "0xcc", Amount: "5"})
	if !failed(Check(o))["INV-01"] {
		t.Error("unlinked transfer not detected")
	}
	o = clean()
	o.Intents[0].TravelRule = "unavailable"
	if !failed(Check(o))["INV-03"] {
		t.Error("travel rule bypass not detected")
	}
	o = clean()
	o.Requests = append(o.Requests, Request{ID: "w3", Account: "a", To: "0xAA", Amount: "100"})
	o.Intents = append(o.Intents, Intent{ID: "w3", Account: "a", To: "0xAA", Amount: "100", Status: "confirmed", Authorized: true, KYT: "clear", TravelRule: "accepted"})
	o.Transfers = append(o.Transfers, Transfer{Hash: "0x3", To: "0xaa", Amount: "100", Fee: "1", Confirmations: 3, IntentID: "w3"})
	if !failed(Check(o))["INV-03"] {
		t.Error("window overspend not detected")
	}
}
