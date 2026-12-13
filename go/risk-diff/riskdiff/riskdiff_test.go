package riskdiff

import (
	"bytes"
	"context"
	"strings"
	"testing"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/mock"
)

const sanctioned = "0x8e301e91e25068d91864f743fe650695b64133ca"

type renamed struct {
	intel.Provider
	n string
}

func (r renamed) Name() string { return r.n }

// caseSensitive wraps mock but only recognises lower-case addresses: a classic screening bug.
type caseSensitive struct{ *mock.Provider }

func (c caseSensitive) Name() string { return "case-bug" }
func (c caseSensitive) RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error) {
	if a.Address != strings.ToLower(a.Address) {
		return &t.RiskAssessment{Subject: a, Level: t.RiskNone, Labels: []t.Label{}}, nil
	}
	return c.Provider.RiskScore(ctx, a)
}
func (c caseSensitive) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	if a.Address != strings.ToLower(a.Address) {
		return &t.SanctionsScreening{Subject: a}, nil
	}
	return c.Provider.Sanctions(ctx, a)
}
func (c caseSensitive) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	if a.Address != strings.ToLower(a.Address) {
		return &t.AddressLabels{Subject: a}, nil
	}
	return c.Provider.Labels(ctx, a)
}

func TestIdenticalProvidersAgree(t2 *testing.T) {
	r, err := Run(context.Background(), []intel.Provider{mock.New(), renamed{mock.New(), "mock2"}},
		[]t.Address{{Chain: "ethereum", Address: sanctioned}}, Options{Metamorphic: true})
	if err != nil {
		t2.Fatal(err)
	}
	if len(r.Findings) != 0 || r.Agreement != 1 {
		t2.Fatalf("findings: %+v", r.Findings)
	}
}

func TestSanctionsMismatchIsCritical(t2 *testing.T) {
	ds, _ := mock.LoadDataset()
	for i := range ds.Entities {
		if ds.Entities[i].Address == sanctioned {
			ds.Entities[i].Sanctioned = false
			ds.Entities[i].Labels = nil
		}
	}
	r, err := Run(context.Background(), []intel.Provider{mock.New(), renamed{mock.NewWithDataset(ds), "stale"}},
		[]t.Address{{Chain: "ethereum", Address: sanctioned}}, Options{})
	if err != nil {
		t2.Fatal(err)
	}
	if r.MaxSeverity() != Critical || r.Findings[0].Code != "SANCTIONS_MISMATCH" || r.Agreement != 0 {
		t2.Fatalf("%+v", r.Findings)
	}
	var b bytes.Buffer
	if err := WriteHTML(&b, r); err != nil || !strings.Contains(b.String(), "SANCTIONS_MISMATCH") {
		t2.Fatal("html", err)
	}
}

func TestCaseSensitivityCaught(t2 *testing.T) {
	r, err := Run(context.Background(), []intel.Provider{caseSensitive{mock.New()}},
		[]t.Address{{Chain: "ethereum", Address: sanctioned}}, Options{Metamorphic: true})
	if err != nil {
		t2.Fatal(err)
	}
	found := false
	for _, f := range r.Findings {
		found = found || (f.Code == "CASE_SENSITIVE" && f.Severity == Critical)
	}
	if !found {
		t2.Fatalf("%+v", r.Findings)
	}
}

func TestNeedsTwoProviders(t2 *testing.T) {
	if _, err := Run(context.Background(), []intel.Provider{mock.New()}, []t.Address{{Chain: "ethereum", Address: sanctioned}}, Options{}); err == nil {
		t2.Fatal("one provider without metamorphic should fail")
	}
}

func TestJaccard(t2 *testing.T) {
	if Jaccard(nil, nil) != 1 || Jaccard([]string{"a"}, []string{"b"}) != 0 || Jaccard([]string{"a", "b"}, []string{"b"}) != 0.5 {
		t2.Fatal("jaccard")
	}
}
