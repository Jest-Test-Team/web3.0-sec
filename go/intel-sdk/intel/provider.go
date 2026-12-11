// Package intel is a vendor-neutral crypto intelligence SDK: one interface over many providers
// (address risk, labels, sanctions, fund flow, transaction behaviour) with an API Credit Guard
// that caps spend, caches and de-duplicates queries, and propagates request IDs.
package intel

import (
	"context"
	"errors"
	"fmt"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// Op names an intelligence operation. They double as credit-cost keys and cache namespaces.
type Op string

const (
	OpRiskScore Op = "risk_score"
	OpLabels    Op = "labels"
	OpSanctions Op = "sanctions"
	OpFundFlow  Op = "fund_flow"
	OpBehavior  Op = "behavior"
)

// AllOps lists every operation.
var AllOps = []Op{OpRiskScore, OpLabels, OpSanctions, OpFundFlow, OpBehavior}

// ErrUnsupported is returned when a provider does not implement an operation or chain.
var ErrUnsupported = errors.New("intel: operation not supported by provider")

// ErrBudgetExceeded is returned by the Credit Guard when a call would exceed the budget.
var ErrBudgetExceeded = errors.New("intel: credit budget exceeded")

// ProviderError is a normalized upstream error.
type ProviderError struct {
	Provider   string
	Status     int    // HTTP status, 0 if not HTTP
	Code       string // provider error code, e.g. rate_limited
	Message    string
	RequestID  string
	RetryAfter time.Duration
}

func (e *ProviderError) Error() string {
	s := fmt.Sprintf("intel: %s: %s", e.Provider, e.Code)
	if e.Status != 0 {
		s += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	if e.RequestID != "" {
		s += " [request " + e.RequestID + "]"
	}
	return s
}

// Retryable reports whether the call may succeed if retried later.
func (e *ProviderError) Retryable() bool {
	switch e.Status {
	case 429, 502, 503, 504:
		return true
	}
	return false
}

// Provider is implemented by every intelligence source. Unsupported operations return ErrUnsupported.
type Provider interface {
	Name() string
	// Supports reports whether op is available for chain.
	Supports(op Op, chain t.Chain) bool
	RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error)
	Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error)
	Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error)
	FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error)
	Behavior(ctx context.Context, a t.Address) (*t.TxBehavior, error)
}

// Unimplemented can be embedded by providers to return ErrUnsupported for operations they lack.
type Unimplemented struct{}

func (Unimplemented) RiskScore(context.Context, t.Address) (*t.RiskAssessment, error) {
	return nil, ErrUnsupported
}
func (Unimplemented) Labels(context.Context, t.Address) (*t.AddressLabels, error) {
	return nil, ErrUnsupported
}
func (Unimplemented) Sanctions(context.Context, t.Address) (*t.SanctionsScreening, error) {
	return nil, ErrUnsupported
}
func (Unimplemented) FundFlow(context.Context, t.Address, t.FlowQuery) (*t.FundFlow, error) {
	return nil, ErrUnsupported
}
func (Unimplemented) Behavior(context.Context, t.Address) (*t.TxBehavior, error) {
	return nil, ErrUnsupported
}

// Now is the clock used for provenance timestamps; tests may replace it.
var Now = func() time.Time { return time.Now().UTC() }

// Timestamp formats Now() as RFC 3339.
func Timestamp() string { return Now().Format(time.RFC3339) }
