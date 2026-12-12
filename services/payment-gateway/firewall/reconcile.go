package firewall

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
)

// AuthorizationChecker answers whether an EIP-3009 authorization nonce has been used on chain.
type AuthorizationChecker interface {
	AuthorizationUsed(ctx context.Context, network, asset, authorizer, nonce string) (bool, error)
}

// ReconcileReport summarizes one reconciliation pass.
type ReconcileReport struct {
	Checked  int      `json:"checked"`
	Settled  []string `json:"settled,omitempty"`
	Released []string `json:"released,omitempty"`
	Pending  []string `json:"pending,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

// Reconcile resolves pending payments older than grace: a used nonce means the payment settled;
// an unused nonce past validBefore can never settle and is released; anything else stays
// pending. Payments that never got a signed authorization stored are released.
func (f *Firewall) Reconcile(ctx context.Context, c AuthorizationChecker, grace time.Duration) (*ReconcileReport, error) {
	now := f.Now()
	recs, err := f.store.Pending(ctx, now.Add(-grace), 500)
	if err != nil {
		return nil, err
	}
	rep := &ReconcileReport{}
	for _, rec := range recs {
		rep.Checked++
		var d Decision
		_ = json.Unmarshal(rec.Result, &d)
		if d.Authorization == nil || d.Requirement == nil {
			if err := f.finish(ctx, rec.Agent, rec.ID, store.Released, nil, map[string]any{"reconciled": "no signed authorization was issued"}); err != nil {
				rep.Errors = append(rep.Errors, rec.ID+": "+err.Error())
				continue
			}
			rep.Released = append(rep.Released, rec.ID)
			continue
		}
		a := d.Authorization
		used, err := c.AuthorizationUsed(ctx, d.Requirement.Network, d.Requirement.Asset, a.From, a.Nonce)
		if err != nil {
			rep.Errors = append(rep.Errors, rec.ID+": "+err.Error())
			continue
		}
		st := store.Status("")
		switch {
		case used:
			st = store.Settled
		case evm.MustUint(a.ValidBefore).Int64() < now.Unix():
			st = store.Released
		default:
			rep.Pending = append(rep.Pending, rec.ID)
			continue
		}
		if err := f.finish(ctx, rec.Agent, rec.ID, st, nil, map[string]any{"reconciled": map[bool]string{true: "nonce used on chain", false: "authorization expired unused"}[used]}); err != nil {
			rep.Errors = append(rep.Errors, rec.ID+": "+err.Error())
			continue
		}
		if used {
			rep.Settled = append(rep.Settled, rec.ID)
		} else {
			rep.Released = append(rep.Released, rec.ID)
		}
	}
	return rep, nil
}

// RPCChecker queries authorizationState(authorizer, nonce) on the token contract over JSON-RPC.
type RPCChecker struct {
	URLs   map[string]string // CAIP-2 network -> JSON-RPC URL
	Client *http.Client
}

// RPCCheckerFromEnv builds a checker from network -> environment variable names.
func RPCCheckerFromEnv(m map[string]string) (*RPCChecker, error) {
	c := &RPCChecker{URLs: map[string]string{}, Client: &http.Client{Timeout: 15 * time.Second}}
	for n, env := range m {
		u := os.Getenv(env)
		if u == "" {
			return nil, fmt.Errorf("reconcile: %s is not set (RPC for %s)", env, n)
		}
		c.URLs[n] = u
	}
	return c, nil
}

var authStateSelector = evm.Keccak256([]byte("authorizationState(address,bytes32)"))[:4]

// AuthorizationCalldata is the eth_call data for authorizationState(authorizer, nonce).
func AuthorizationCalldata(authorizer, nonce string) ([]byte, error) {
	a, err := evm.ParseAddress(authorizer)
	if err != nil {
		return nil, err
	}
	n, err := hex.DecodeString(strings.TrimPrefix(nonce, "0x"))
	if err != nil || len(n) != 32 {
		return nil, fmt.Errorf("bad nonce %q", nonce)
	}
	data := append([]byte{}, authStateSelector...)
	data = append(data, make([]byte, 12)...)
	data = append(data, a[:]...)
	return append(data, n...), nil
}

func (c *RPCChecker) AuthorizationUsed(ctx context.Context, network, asset, authorizer, nonce string) (bool, error) {
	url := c.URLs[network]
	if url == "" {
		return false, fmt.Errorf("no RPC configured for %s", network)
	}
	data, err := AuthorizationCalldata(authorizer, nonce)
	if err != nil {
		return false, err
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "eth_call",
		"params": []any{map[string]string{"to": asset, "data": "0x" + hex.EncodeToString(data)}, "latest"}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var out struct {
		Result string `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	if out.Error != nil {
		return false, fmt.Errorf("eth_call: %s", out.Error.Message)
	}
	r := strings.TrimPrefix(out.Result, "0x")
	if len(r) != 64 {
		return false, fmt.Errorf("authorizationState: unexpected result %q", out.Result)
	}
	return strings.TrimLeft(r, "0") == "1", nil
}
