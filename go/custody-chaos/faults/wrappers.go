package faults

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"math/big"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/chain"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/custody"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
)

// Chain wraps a node. RPC faults hit every call; Broadcast faults hit only SendRaw.
type Chain struct {
	chain.Chain
	RPC       *Switch
	Broadcast *Switch
}

func (c *Chain) ChainID(ctx context.Context) (uint64, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return 0, err
	}
	return c.Chain.ChainID(ctx)
}
func (c *Chain) BlockNumber(ctx context.Context) (uint64, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return 0, err
	}
	return c.Chain.BlockNumber(ctx)
}
func (c *Chain) Nonce(ctx context.Context, a string) (uint64, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return 0, err
	}
	return c.Chain.Nonce(ctx, a)
}
func (c *Chain) GasPrice(ctx context.Context) (*big.Int, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return nil, err
	}
	return c.Chain.GasPrice(ctx)
}
func (c *Chain) Balance(ctx context.Context, a string) (*big.Int, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return nil, err
	}
	return c.Chain.Balance(ctx, a)
}
func (c *Chain) Receipt(ctx context.Context, h string) (*chain.Receipt, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return nil, err
	}
	return c.Chain.Receipt(ctx, h)
}
func (c *Chain) SendRaw(ctx context.Context, raw []byte) (string, error) {
	if err := c.RPC.Trip(ctx); err != nil {
		return "", err
	}
	if c.Broadcast != nil {
		if sp, ok := c.Broadcast.Active(); ok && sp.Mode == Delivered {
			h, err := c.Chain.SendRaw(ctx, raw)
			if err != nil {
				return h, err
			}
			c.Broadcast.Hit()
			return "", fmt.Errorf("broadcast: %w: %v (the node did receive it)", ErrInjected, context.DeadlineExceeded)
		}
		if err := c.Broadcast.Trip(ctx); err != nil {
			return "", err
		}
	}
	return c.Chain.SendRaw(ctx, raw)
}

// Signer wraps the hot wallet's HSM.
type Signer struct {
	custody.Signer
	S     *Switch
	wrong *signer.Local
}

func (s *Signer) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if sp, ok := s.S.Active(); ok && sp.Mode == Corrupt {
		if s.wrong == nil {
			s.wrong, _ = signer.NewLocal("0000000000000000000000000000000000000000000000000000000000000bad")
		}
		s.S.Hit()
		return s.wrong.SignDigest(ctx, d)
	}
	if err := s.S.Trip(ctx); err != nil {
		return nil, err
	}
	return s.Signer.SignDigest(ctx, d)
}

// KYT wraps the screening provider.
type KYT struct {
	custody.KYT
	S *Switch
}

func (k *KYT) Screen(ctx context.Context, a string) (custody.Risk, error) {
	if err := k.S.Trip(ctx); err != nil {
		return custody.Risk{}, err
	}
	return k.KYT.Screen(ctx, a)
}

// TravelRule wraps the Travel Rule network.
type TravelRule struct {
	custody.TravelRule
	S *Switch
}

func (t *TravelRule) Transfer(ctx context.Context, w custody.Withdrawal) (string, error) {
	if err := t.S.Trip(ctx); err != nil {
		return "", err
	}
	return t.TravelRule.Transfer(ctx, w)
}

// Approver wraps one quorum member. Quorum faults take down the first Count approvers.
type Approver struct {
	custody.Approver
	S     *Switch
	Index int
	Count *int
}

func (a *Approver) Approve(ctx context.Context, d []byte) ([]byte, error) {
	if a.Index < *a.Count {
		if err := a.S.Trip(ctx); err != nil {
			return nil, err
		}
	}
	return a.Approver.Approve(ctx, d)
}

func (a *Approver) PublicKey() ed25519.PublicKey { return a.Approver.PublicKey() }

// Gas wraps the gas station.
type Gas struct {
	custody.GasStation
	S *Switch
}

func (g *Gas) Ensure(ctx context.Context, addr string, fee *big.Int) error {
	if sp, ok := g.S.Active(); ok && sp.Mode == Depleted {
		g.S.Hit()
		return custody.ErrGasDepleted
	}
	if err := g.S.Trip(ctx); err != nil {
		return err
	}
	return g.GasStation.Ensure(ctx, addr, fee)
}

// Audit wraps the audit backend.
type Audit struct {
	custody.Audit
	S *Switch
}

func (a *Audit) Append(ctx context.Context, e custody.Event) error {
	if err := a.S.Trip(ctx); err != nil {
		return err
	}
	return a.Audit.Append(ctx, e)
}
