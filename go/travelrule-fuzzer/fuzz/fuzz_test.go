package fuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/travelrule"
)

var opts = travelrule.ValidateOptions{RequireOriginator: true, RequireBeneficiary: true, RequireVASPs: true, Today: "2026-12-13"}

func seed(t testing.TB, name string) Seed {
	b, err := os.ReadFile("../cli/seeds/" + name)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return Seed{Name: name, Doc: d}
}

func codes(r *Report) string {
	var c []string
	for _, f := range r.Findings {
		c = append(c, f.Code)
	}
	return strings.Join(c, ",")
}

func TestEmbeddedH8IsConformant(t *testing.T) {
	ctx := context.Background()
	e, err := NewEmbedded(ctx, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(ctx)
	r, err := Run(ctx, e, []Seed{seed(t, "ivms101-natural-person.json")}, Options{Mode: "validate", Cases: 400, Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("H8 findings: %s\n%+v", codes(r), r.Findings[0])
	}
	for _, m := range Mutators { // IVMS101 payloads have no amount; every other mutator must apply
		if r.ByMutator[m.Name] == 0 && !strings.HasPrefix(m.Name, "amount-") {
			t.Errorf("mutator %s never applied", m.Name)
		}
	}
	d, err := Run(ctx, e, []Seed{seed(t, "transfer-eu-hosted.json"), seed(t, "transfer-unhosted.json")}, Options{Mode: "decide", Cases: 300, Seed: 7})
	if err != nil || len(d.Findings) != 0 {
		t.Fatalf("decide: %v %s", err, codes(d))
	}
}

// lax is a deliberately broken implementation.
func lax(t *testing.T) *httptest.Server {
	var n atomic.Int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case bytes.Contains(b, []byte("DROP TABLE")):
			w.WriteHeader(500) // crashes on SQL-looking strings
			return
		case bytes.Contains(b, []byte("\n")):
			_ = json.NewEncoder(w).Encode(map[string]any{"valid": false}) // whitespace-sensitive
			return
		case bytes.Contains(b, []byte("{{7*7}}")):
			_ = json.NewEncoder(w).Encode(map[string]any{"valid": n.Add(1)%2 == 0}) // flaky
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": true}) // accepts anything
	}))
}

func TestOraclesCatchBrokenTarget(t *testing.T) {
	ctx := context.Background()
	srv := lax(t)
	defer srv.Close()
	emb, err := NewEmbedded(ctx, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer emb.Close(ctx)
	r, err := Run(ctx, &HTTP{Base: srv.URL, Opts: opts}, []Seed{seed(t, "ivms101-natural-person.json")}, Options{Mode: "validate", Cases: 400, Seed: 3, Repeat: 1, Other: emb})
	if err != nil {
		t.Fatal(err)
	}
	got := codes(r)
	for _, want := range []string{"INVALID_ACCEPTED", "CRASH", "EQUIVALENCE_VIOLATION", "NONDETERMINISTIC", "DIFFERENTIAL"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	for _, f := range r.Findings {
		if f.Code == "INVALID_ACCEPTED" && len(f.Mutations) != 1 {
			t.Errorf("finding not shrunk to one mutation: %+v", f.Mutations)
		}
	}
}

func TestApplyIsReproducible(t *testing.T) {
	s := seed(t, "ivms101-natural-person.json")
	plan := []Applied{{"country-invalid", 1}, {"reorder-keys", 2}, {"unicode-escapes", 3}}
	a, _ := Apply(s.Doc, plan)
	b, _ := Apply(s.Doc, plan)
	if !bytes.Equal(a, b) {
		t.Fatal("same plan, different bytes")
	}
	// Equivalent serializations decode to the same value.
	x, _ := Apply(s.Doc, []Applied{{"reorder-keys", 9}, {"whitespace", 1}, {"unicode-escapes", 1}})
	y := Encode(s.Doc, nil, false, false, false)
	var vx, vy any
	_ = json.Unmarshal(x, &vx)
	_ = json.Unmarshal(y, &vy)
	jx, _ := json.Marshal(vx)
	jy, _ := json.Marshal(vy)
	if !bytes.Equal(jx, jy) {
		t.Fatal("equivalent transforms changed the value")
	}
}

// FuzzValidate is native Go fuzzing of the embedded engine: `go test -fuzz FuzzValidate ./fuzz`.
func FuzzValidate(f *testing.F) {
	ctx := context.Background()
	e, err := NewEmbedded(ctx, nil, opts)
	if err != nil {
		f.Fatal(err)
	}
	b, _ := os.ReadFile("../cli/seeds/ivms101-natural-person.json")
	f.Add(b)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"originator":{"originatorPersons":[{"naturalPerson":{}}]}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		if v := e.Validate(ctx, in); v.Crashed {
			t.Fatalf("engine crashed: %s", v.Error)
		}
	})
}
