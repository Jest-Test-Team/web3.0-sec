package temporal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func ts(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }

const addr = "0x000000000000000000000000000000000000aaaa"

func seeded(t *testing.T) *Memory {
	t.Helper()
	to := ts("2026-03-01T00:00:00Z")
	rs, err := Prepare([]Record{
		{Chain: "Ethereum", Address: strings.ToUpper(addr[:2]) + addr[2:], Name: "exchange-deposit", Category: "exchange", Source: "a", ValidFrom: ts("2025-01-01T00:00:00Z"), ValidTo: &to, RecordedAt: ts("2025-01-02T00:00:00Z")},
		{Chain: "ethereum", Address: addr, Name: "mixer-deposit", Category: "mixer", Source: "a", ValidFrom: ts("2026-03-01T00:00:00Z"), RecordedAt: ts("2026-05-10T00:00:00Z")},
		{Chain: "ethereum", Address: addr, Name: "phishing", Category: "scam", Source: "b", ValidFrom: ts("2026-02-01T00:00:00Z"), RecordedAt: ts("2026-02-02T00:00:00Z")},
		{Chain: "ethereum", Address: addr, Name: "phishing", Category: "scam", Source: "b", ValidFrom: ts("2026-02-01T00:00:00Z"), RecordedAt: ts("2026-04-01T00:00:00Z"), Retracted: true},
	}, IngestOptions{AllowBackfill: true, Now: func() time.Time { return ts("2026-12-01T00:00:00Z") }})
	if err != nil {
		t.Fatal(err)
	}
	m := NewMemory()
	if err := m.Append(context.Background(), rs); err != nil {
		t.Fatal(err)
	}
	return m
}

func names(ls []LabelAt) string {
	var n []string
	for _, l := range ls {
		n = append(n, l.Name)
	}
	return strings.Join(n, ",")
}

func TestNoLookAhead(t *testing.T) {
	e := &Engine{Store: seeded(t), Now: func() time.Time { return ts("2026-12-01T00:00:00Z") }}
	ctx := context.Background()
	for _, c := range []struct{ asOf, knownAt, want string }{
		{"2025-06-01T00:00:00Z", "", "exchange-deposit"},
		{"2026-02-15T00:00:00Z", "", "exchange-deposit,phishing"},
		{"2026-03-15T00:00:00Z", "", "phishing"},                          // mixer valid but not yet recorded; retraction not yet known
		{"2026-04-15T00:00:00Z", "", ""},                                  // retraction known; mixer still unknown
		{"2026-06-01T00:00:00Z", "", "mixer-deposit"},                     // now known
		{"2026-03-15T00:00:00Z", "2026-06-01T00:00:00Z", "mixer-deposit"}, // hindsight query
	} {
		var ka time.Time
		if c.knownAt != "" {
			ka = ts(c.knownAt)
		}
		r, err := e.LabelsAsOf(ctx, "ethereum", addr, ts(c.asOf), ka)
		if err != nil {
			t.Fatal(err)
		}
		if got := names(r.Labels); got != c.want {
			t.Errorf("as_of %s known_at %q: got %q want %q", c.asOf, c.knownAt, got, c.want)
		}
	}
}

func TestPrepareRejects(t *testing.T) {
	now := func() time.Time { return ts("2026-01-01T00:00:00Z") }
	if _, err := Prepare([]Record{{Chain: "ethereum", Address: addr, Name: "x"}}, IngestOptions{Now: now}); err == nil {
		t.Fatal("missing valid_from accepted")
	}
	to := ts("2025-01-01T00:00:00Z")
	if _, err := Prepare([]Record{{Chain: "e", Address: "a", Name: "x", ValidFrom: ts("2025-06-01T00:00:00Z"), ValidTo: &to}}, IngestOptions{Now: now}); err == nil {
		t.Fatal("inverted validity accepted")
	}
	if _, err := Prepare([]Record{{Chain: "e", Address: "a", Name: "x", ValidFrom: to, RecordedAt: ts("2027-01-01T00:00:00Z")}}, IngestOptions{Now: now, AllowBackfill: true}); err == nil {
		t.Fatal("future recorded_at accepted")
	}
	rs, _ := Prepare([]Record{{Chain: "e", Address: "a", Name: "x", ValidFrom: to, RecordedAt: ts("2020-01-01T00:00:00Z")}}, IngestOptions{Now: now})
	if !rs[0].RecordedAt.Equal(now()) || rs[0].Backfilled {
		t.Fatal("recorded_at must be server time without backfill")
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.jsonl")
	m, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := Prepare([]Record{{Chain: "ethereum", Address: addr, Name: "x", ValidFrom: ts("2025-01-01T00:00:00Z")}}, IngestOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = m.Append(context.Background(), rs) }()
	}
	wg.Wait()
	m.Close()
	m2, err := OpenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	h, _ := m2.History(context.Background(), "ethereum", addr)
	if len(h) != 20 {
		t.Fatalf("got %d records", len(h))
	}
}

func TestHTTP(t *testing.T) {
	e := &Engine{Store: seeded(t), Now: func() time.Time { return ts("2026-12-01T00:00:00Z") }}
	srv := httptest.NewServer(Handler(ServerConfig{Engine: e, ReadKeys: []string{"r"}, WriteKeys: []string{"w"}}))
	defer srv.Close()
	get := func(path, key string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var v map[string]any
		_ = json.NewDecoder(res.Body).Decode(&v)
		return res, v
	}
	if res, _ := get("/v1/labels/ethereum/"+addr+"?as_of=2026-06-01T00:00:00Z", ""); res.StatusCode != 401 {
		t.Fatalf("no key: %d", res.StatusCode)
	}
	res, v := get("/v1/labels/ethereum/"+addr+"?as_of=2026-06-01T00:00:00Z", "r")
	if res.StatusCode != 200 || v["source"] != "temporal-intel" || len(v["labels"].([]any)) != 1 {
		t.Fatalf("query: %d %v", res.StatusCode, v)
	}
	if res, _ := get("/v1/labels/ethereum/"+addr+"?as_of=nope", "r"); res.StatusCode != 400 {
		t.Fatalf("bad as_of: %d", res.StatusCode)
	}
	body := `[{"chain":"ethereum","address":"0xabc","name":"x","category":"c","source":"s","valid_from":"2026-01-01T00:00:00Z","recorded_at":"2001-01-01T00:00:00Z"}]`
	post := func(key string) int {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/labels", strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := post("r"); c != 401 {
		t.Fatalf("read key ingest: %d", c)
	}
	if c := post("w"); c != 201 {
		t.Fatalf("write key ingest: %d", c)
	}
	h, _ := e.Store.History(context.Background(), "ethereum", "0xabc")
	if len(h) != 1 || !h[0].RecordedAt.Equal(ts("2026-12-01T00:00:00Z")) {
		t.Fatalf("server must stamp recorded_at: %+v", h)
	}
}
