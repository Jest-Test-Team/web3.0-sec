package risk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, name string) Snapshot {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func codes(a *Assessment) string {
	var c []string
	for _, f := range a.Findings {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

func TestHealthy(t *testing.T) {
	a, err := Assess(load(t, "healthy.json"), Thresholds{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Score != 0 || a.Level != None {
		t.Fatalf("%d %s %s", a.Score, a.Level, codes(a))
	}
	if a.Metrics["reserve_coverage"].(float64) != 1.012 {
		t.Fatalf("coverage %v", a.Metrics["reserve_coverage"])
	}
}

func TestStressed(t *testing.T) {
	a, err := Assess(load(t, "stressed.json"), Thresholds{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DEPEG", "ORACLE_DIVERGENCE", "STALE_PRICE", "UNDERCOLLATERALIZED", "LOW_RESERVE_QUALITY", "ATTESTATION_STALE", "SUPPLY_SURGE", "MINT_CONCENTRATION", "REDEMPTIONS_PAUSED"} {
		if !strings.Contains(codes(a), want) {
			t.Errorf("missing %s in %s", want, codes(a))
		}
	}
	if a.Score != 100 || a.Level != Severe {
		t.Fatalf("%d %s", a.Score, a.Level)
	}
	if a.Findings[0].Points < a.Findings[len(a.Findings)-1].Points {
		t.Fatal("findings not sorted by points")
	}
}

func TestSevereFindingFloorsLevel(t *testing.T) {
	s := load(t, "healthy.json")
	s.Reserves.TotalUSD = "999000000" // 99.9% covered: severe finding (40 points) -> level at least high
	a, _ := Assess(s, Thresholds{})
	if a.Level != High || !strings.Contains(codes(a), "UNDERCOLLATERALIZED") {
		t.Fatalf("%s %s", a.Level, codes(a))
	}
}

func TestMergeEvents(t *testing.T) {
	s := load(t, "healthy.json")
	b, _ := os.ReadFile(filepath.Join("..", "examples", "collector-events.jsonl"))
	n, err := MergeEvents(&s, b, "USDX")
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	if !s.Paused || len(s.Freeze) != 1 || s.Mints[len(s.Mints)-1].Amount != "2500000.000000" {
		t.Fatalf("%+v", s)
	}
	a, _ := Assess(s, Thresholds{})
	if !strings.Contains(codes(a), "CONTRACT_PAUSED") || !strings.Contains(codes(a), "FREEZE_ACTIVITY") {
		t.Fatal(codes(a))
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []Snapshot{{}, {Asset: "X", Prices: []Price{{Price: "abc"}}}, {Asset: "X", Peg: Peg{Target: "0"}}} {
		if _, err := Assess(s, Thresholds{}); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestHTTP(t *testing.T) {
	srv := httptest.NewServer(Handler(Thresholds{}, []string{"k"}))
	defer srv.Close()
	b, _ := os.ReadFile(filepath.Join("..", "examples", "stressed.json"))
	post := func(key string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/assess", strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := post("bad"); r.StatusCode != 401 {
		t.Fatal(r.StatusCode)
	}
	r := post("k")
	defer r.Body.Close()
	var a Assessment
	if json.NewDecoder(r.Body).Decode(&a) != nil || a.Level != Severe {
		t.Fatalf("%d %+v", r.StatusCode, a)
	}
}
