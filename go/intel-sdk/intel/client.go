package intel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// Client routes each operation to the first provider that supports it, under one Credit Guard.
type Client struct {
	providers []Provider
	guard     *Guard
	fallback  bool
}

// Option configures a Client.
type Option func(*Client)

// WithGuard sets the Credit Guard (default: unlimited, no cache).
func WithGuard(g *Guard) Option { return func(c *Client) { c.guard = g } }

// WithFallback makes the client try the next supporting provider when one fails retryably.
func WithFallback() Option { return func(c *Client) { c.fallback = true } }

// New returns a client over providers in priority order.
func New(providers []Provider, opts ...Option) *Client {
	c := &Client{providers: providers, guard: NewGuard(GuardConfig{})}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Guard exposes the client's guard for usage reporting.
func (c *Client) Guard() *Guard { return c.guard }

// Providers returns the configured providers.
func (c *Client) Providers() []Provider { return c.providers }

// NormalizeAddress lower-cases EVM hex addresses so cache keys and comparisons are stable.
func NormalizeAddress(a t.Address) t.Address {
	if strings.HasPrefix(a.Address, "0x") || strings.HasPrefix(a.Address, "0X") {
		a.Address = strings.ToLower(a.Address)
	}
	a.Chain = t.Chain(strings.ToLower(string(a.Chain)))
	return a
}

func run[T any](ctx context.Context, c *Client, op Op, a t.Address, extra string, call func(Provider, context.Context) (*T, error)) (*T, error) {
	if a.Address == "" || a.Chain == "" {
		return nil, fmt.Errorf("intel: address and chain are required")
	}
	ctx, _ = EnsureRequestID(ctx)
	var lastErr error = fmt.Errorf("%w: no provider supports %s on %s", ErrUnsupported, op, a.Chain)
	for _, p := range c.providers {
		if !p.Supports(op, a.Chain) {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s|%s|%s", p.Name(), op, a.Chain, a.Address, extra)
		v, err := c.guard.Do(ctx, op, key, func(ctx context.Context) (any, error) { return call(p, ctx) })
		if err == nil {
			return v.(*T), nil
		}
		lastErr = err
		var pe *ProviderError
		if !c.fallback || errors.Is(err, ErrBudgetExceeded) || (errors.As(err, &pe) && !pe.Retryable()) {
			return nil, err
		}
	}
	return nil, lastErr
}

// RiskScore returns a normalized risk assessment.
func (c *Client) RiskScore(ctx context.Context, a t.Address) (*t.RiskAssessment, error) {
	a = NormalizeAddress(a)
	return run(ctx, c, OpRiskScore, a, "", func(p Provider, ctx context.Context) (*t.RiskAssessment, error) { return p.RiskScore(ctx, a) })
}

// Labels returns address labels.
func (c *Client) Labels(ctx context.Context, a t.Address) (*t.AddressLabels, error) {
	a = NormalizeAddress(a)
	return run(ctx, c, OpLabels, a, "", func(p Provider, ctx context.Context) (*t.AddressLabels, error) { return p.Labels(ctx, a) })
}

// Sanctions screens an address.
func (c *Client) Sanctions(ctx context.Context, a t.Address) (*t.SanctionsScreening, error) {
	a = NormalizeAddress(a)
	return run(ctx, c, OpSanctions, a, "", func(p Provider, ctx context.Context) (*t.SanctionsScreening, error) { return p.Sanctions(ctx, a) })
}

// FundFlow returns fund flows.
func (c *Client) FundFlow(ctx context.Context, a t.Address, q t.FlowQuery) (*t.FundFlow, error) {
	a = NormalizeAddress(a)
	extra := fmt.Sprintf("%v/%v/%v/%v", deref(q.FromTS), deref(q.ToTS), deref(q.Depth), deref(q.Limit))
	return run(ctx, c, OpFundFlow, a, extra, func(p Provider, ctx context.Context) (*t.FundFlow, error) { return p.FundFlow(ctx, a, q) })
}

// Behavior returns transaction-behaviour patterns.
func (c *Client) Behavior(ctx context.Context, a t.Address) (*t.TxBehavior, error) {
	a = NormalizeAddress(a)
	return run(ctx, c, OpBehavior, a, "", func(p Provider, ctx context.Context) (*t.TxBehavior, error) { return p.Behavior(ctx, a) })
}

func deref[T any](p *T) any {
	if p == nil {
		return ""
	}
	return *p
}
