package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// RPC is a JSON-RPC client for an Ethereum node (anvil in the lab).
type RPC struct {
	URL    string
	Client *http.Client
	id     atomic.Uint64
}

// NewRPC creates a client with a per-call timeout.
func NewRPC(url string, timeout time.Duration) *RPC {
	return &RPC{URL: url, Client: &http.Client{Timeout: timeout}}
}

// RPCError is a node-reported error.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("rpc %d: %s", e.Code, e.Message) }

// Call invokes method and decodes the result into out.
func (r *RPC) Call(ctx context.Context, method string, out any, params ...any) error {
	if params == nil {
		params = []any{}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id.Add(1), "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return fmt.Errorf("%s: %d: %w", method, resp.StatusCode, err)
	}
	if env.Error != nil {
		return env.Error
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}

func qty(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok {
		if s == "0x" || s == "0x0" {
			return new(big.Int), nil
		}
		return nil, fmt.Errorf("bad quantity %q", s)
	}
	return n, nil
}

func (r *RPC) q(ctx context.Context, method string, params ...any) (*big.Int, error) {
	var s string
	if err := r.Call(ctx, method, &s, params...); err != nil {
		return nil, err
	}
	return qty(s)
}

func (r *RPC) ChainID(ctx context.Context) (uint64, error) {
	n, err := r.q(ctx, "eth_chainId")
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}
func (r *RPC) BlockNumber(ctx context.Context) (uint64, error) {
	n, err := r.q(ctx, "eth_blockNumber")
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}
func (r *RPC) Nonce(ctx context.Context, a string) (uint64, error) {
	n, err := r.q(ctx, "eth_getTransactionCount", a, "pending")
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}
func (r *RPC) GasPrice(ctx context.Context) (*big.Int, error) { return r.q(ctx, "eth_gasPrice") }
func (r *RPC) Balance(ctx context.Context, a string) (*big.Int, error) {
	return r.q(ctx, "eth_getBalance", a, "latest")
}

func (r *RPC) SendRaw(ctx context.Context, raw []byte) (string, error) {
	var h string
	err := r.Call(ctx, "eth_sendRawTransaction", &h, "0x"+hex.EncodeToString(raw))
	if err != nil {
		return "0x" + hex.EncodeToString(evm.Keccak256(raw)), Classify(err)
	}
	return strings.ToLower(h), nil
}

func (r *RPC) Receipt(ctx context.Context, h string) (*Receipt, error) {
	var rc *struct {
		Hash              string `json:"transactionHash"`
		Block             string `json:"blockNumber"`
		Status            string `json:"status"`
		GasUsed           string `json:"gasUsed"`
		EffectiveGasPrice string `json:"effectiveGasPrice"`
	}
	if err := r.Call(ctx, "eth_getTransactionReceipt", &rc, h); err != nil {
		return nil, err
	}
	if rc == nil || rc.Block == "" {
		return nil, nil
	}
	b, _ := qty(rc.Block)
	st, _ := qty(rc.Status)
	gu, _ := qty(rc.GasUsed)
	gp, _ := qty(rc.EffectiveGasPrice)
	return &Receipt{Hash: strings.ToLower(rc.Hash), Block: b.Uint64(), Status: st.Uint64(), GasUsed: gu.Uint64(), GasPrice: gp}, nil
}

// Transfers scans blocks for transactions sent from addrs.
func (r *RPC) Transfers(ctx context.Context, from uint64, addrs []string) ([]Transfer, error) {
	head, err := r.BlockNumber(ctx)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, a := range addrs {
		want[strings.ToLower(a)] = true
	}
	var out []Transfer
	for n := from; n <= head; n++ {
		var b struct {
			Txs []struct {
				Hash  string `json:"hash"`
				From  string `json:"from"`
				To    string `json:"to"`
				Value string `json:"value"`
			} `json:"transactions"`
		}
		if err := r.Call(ctx, "eth_getBlockByNumber", &b, "0x"+strconv.FormatUint(n, 16), true); err != nil {
			return nil, err
		}
		for _, t := range b.Txs {
			if !want[strings.ToLower(t.From)] {
				continue
			}
			rc, err := r.Receipt(ctx, t.Hash)
			if err != nil || rc == nil {
				return nil, errors.Join(errors.New("receipt missing for "+t.Hash), err)
			}
			v, _ := qty(t.Value)
			to, _ := evm.ParseAddress(t.To)
			out = append(out, Transfer{Hash: strings.ToLower(t.Hash), From: t.From, To: evm.Checksum(to), Value: v,
				Fee: new(big.Int).Mul(new(big.Int).SetUint64(rc.GasUsed), rc.GasPrice), Block: n})
		}
	}
	return out, nil
}

// Anvil test-node controls.

// Snapshot takes an evm_snapshot and returns its id.
func (r *RPC) Snapshot(ctx context.Context) (string, error) {
	var id string
	return id, r.Call(ctx, "evm_snapshot", &id)
}

// Revert reverts to a snapshot: blocks after it and their transactions disappear (a reorg).
func (r *RPC) Revert(ctx context.Context, id string) error {
	var ok bool
	if err := r.Call(ctx, "evm_revert", &ok, id); err != nil {
		return err
	}
	if !ok {
		return errors.New("evm_revert: snapshot not found")
	}
	return nil
}

// Mine mines one block.
func (r *RPC) Mine(ctx context.Context) error { return r.Call(ctx, "evm_mine", nil) }

// SetBalance sets an account balance.
func (r *RPC) SetBalance(ctx context.Context, a string, v *big.Int) error {
	return r.Call(ctx, "anvil_setBalance", nil, a, "0x"+v.Text(16))
}

// SetAutomine toggles mining on every transaction.
func (r *RPC) SetAutomine(ctx context.Context, on bool) error {
	return r.Call(ctx, "evm_setAutomine", nil, on)
}

// SetGasPrice sets the next block base fee (anvil).
func (r *RPC) SetGasPrice(ctx context.Context, wei *big.Int) error {
	return r.Call(ctx, "anvil_setNextBlockBaseFeePerGas", nil, "0x"+wei.Text(16))
}
