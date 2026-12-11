package cegtypes

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func roundTrip[T any](t *testing.T, file string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "fixtures", file))
	if err != nil {
		t.Fatal(err)
	}
	var v T
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: decode: %v", file, err)
	}
	again, _ := json.Marshal(v)
	var a, b any
	_ = json.Unmarshal(raw, &a)
	_ = json.Unmarshal(again, &b)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("%s: round-trip mismatch\nwant %s\ngot  %s", file, raw, again)
	}
}

func TestConformance(t *testing.T) {
	roundTrip[RiskAssessment](t, "risk-assessment.json")
	roundTrip[Decision](t, "decision.json")
	roundTrip[Address](t, "address-other-chain.json")
	roundTrip[FundFlow](t, "fund-flow.json")
	roundTrip[SanctionsScreening](t, "sanctions-screening.json")
	roundTrip[TxBehavior](t, "tx-behavior.json")
}

func TestRiskLevelFromScore(t *testing.T) {
	cases := map[float64]RiskLevel{0: RiskNone, 10: RiskLow, 55: RiskMedium, 75: RiskHigh, 95: RiskSevere}
	for s, want := range cases {
		if got := RiskLevelFromScore(s); got != want {
			t.Errorf("score %v: got %s want %s", s, got, want)
		}
	}
	if RiskHigh.Rank() <= RiskLow.Rank() {
		t.Error("rank order")
	}
}
