package firewall

import (
	"context"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/intel"
)

// KYTResult is a payee screening outcome.
type KYTResult struct {
	Sanctioned bool     `json:"sanctioned"`
	Score      float64  `json:"score"`
	Level      string   `json:"level"`
	Labels     []string `json:"labels,omitempty"`
	Provider   string   `json:"provider,omitempty"`
}

// KYT screens a payee.
type KYT interface {
	Screen(ctx context.Context, chain, address string) (*KYTResult, error)
}

// IntelKYT screens with the crypto-intel-sdk client (sanctions first, then risk score).
type IntelKYT struct{ C *intel.Client }

func (k IntelKYT) Screen(ctx context.Context, chain, address string) (*KYTResult, error) {
	a := t.Address{Chain: t.Chain(chain), Address: address}
	s, err := k.C.Sanctions(ctx, a)
	if err != nil {
		return nil, err
	}
	r, err := k.C.RiskScore(ctx, a)
	if err != nil {
		return nil, err
	}
	out := &KYTResult{Sanctioned: s.Sanctioned || r.Sanctioned, Score: r.Score, Level: string(r.Level), Provider: r.Provenance.Provider}
	for _, l := range r.Labels {
		out.Labels = append(out.Labels, l.Name)
	}
	return out, nil
}
