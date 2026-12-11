package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// RPC is a minimal Ethereum JSON-RPC client.
type RPC struct {
	URL    string
	Client *http.Client
	id     atomic.Int64
}

// NewRPC returns a client with a 30 s timeout.
func NewRPC(rawURL string) *RPC {
	return &RPC{URL: rawURL, Client: &http.Client{Timeout: 30 * time.Second}}
}

// Call invokes method and decodes result into out.
func (r *RPC) Call(ctx context.Context, method string, params []any, out any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id.Add(1), "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if env.Error != nil {
		return fmt.Errorf("%s: rpc error %d: %s", method, env.Error.Code, env.Error.Message)
	}
	if string(env.Result) == "null" {
		return fmt.Errorf("%s: not found", method)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}

func (r *RPC) provenance(method string, resp []byte, at string) []Provenance {
	host := "rpc"
	if u, err := url.Parse(r.URL); err == nil && u.Host != "" {
		host = u.Hostname() // never record credentials or paths (API keys often live there)
	}
	sum := sha256.Sum256(resp)
	return []Provenance{{Provider: "rpc:" + host, Method: method, RetrievedAt: at, ResponseSHA256: hex.EncodeToString(sum[:])}}
}

func parseQty(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
}

func (r *RPC) tagNumber(ctx context.Context, tag string) *uint64 {
	var b struct {
		Number string `json:"number"`
	}
	if r.Call(ctx, "eth_getBlockByNumber", []any{tag, false}, &b) != nil {
		return nil
	}
	n, err := parseQty(b.Number)
	if err != nil {
		return nil
	}
	return &n
}

// CollectRequest selects what to collect.
type CollectRequest struct {
	Case     Case
	ID       string
	Actor    string
	Chain    string // default "ethereum"
	Txs      []string
	Accounts []string
	// Block (number, hash or tag) for account proofs when Txs is empty; default "finalized".
	Block string
	Intel []IntelInput
}

// Collect fetches blocks, raw transactions, receipts and account proofs over JSON-RPC and returns
// a BuildInput ready for Engine.Build (which re-verifies everything against the headers).
func Collect(ctx context.Context, rpc *RPC, req CollectRequest) (BuildInput, error) {
	at := Now()
	if req.Chain == "" {
		req.Chain = "ethereum"
	}
	var chainHex string
	if err := rpc.Call(ctx, "eth_chainId", nil, &chainHex); err != nil {
		return BuildInput{}, err
	}
	chainID, err := parseQty(chainHex)
	if err != nil {
		return BuildInput{}, err
	}
	head, safe, fin := rpc.tagNumber(ctx, "latest"), rpc.tagNumber(ctx, "safe"), rpc.tagNumber(ctx, "finalized")
	in := BuildInput{ID: req.ID, Case: req.Case, At: at, Actor: req.Actor, Intel: req.Intel, CollectedNote: fmt.Sprintf("collected from chain %d", chainID)}
	if in.ID == "" {
		in.ID = req.Case.CaseID + "-" + strings.NewReplacer(":", "", "-", "").Replace(at)
	}
	seen := map[string]bool{}
	addBlock := func(raw json.RawMessage) (string, error) {
		var b struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			return "", err
		}
		if !seen[b.Hash] {
			seen[b.Hash] = true
			in.Blocks = append(in.Blocks, BlockInput{Chain: req.Chain, ChainID: chainID, Block: raw, Head: head, Safe: safe, Finalized: fin, Provenance: rpc.provenance("eth_getBlockByHash", raw, at)})
		}
		return b.Hash, nil
	}
	var firstBlock json.RawMessage
	for _, tx := range req.Txs {
		var rc struct {
			BlockHash string `json:"blockHash"`
		}
		var rcRaw json.RawMessage
		if err := rpc.Call(ctx, "eth_getTransactionReceipt", []any{tx}, &rcRaw); err != nil {
			return in, err
		}
		if err := json.Unmarshal(rcRaw, &rc); err != nil || rc.BlockHash == "" {
			return in, fmt.Errorf("%s: not mined", tx)
		}
		var blk json.RawMessage
		if err := rpc.Call(ctx, "eth_getBlockByHash", []any{rc.BlockHash, false}, &blk); err != nil {
			return in, err
		}
		if firstBlock == nil {
			firstBlock = blk
		}
		if _, err := addBlock(blk); err != nil {
			return in, err
		}
		var hashes struct {
			Transactions []string `json:"transactions"`
		}
		if err := json.Unmarshal(blk, &hashes); err != nil {
			return in, err
		}
		raws := make([]string, len(hashes.Transactions))
		for i, h := range hashes.Transactions {
			if err := rpc.Call(ctx, "eth_getRawTransactionByHash", []any{h}, &raws[i]); err != nil {
				return in, err
			}
		}
		var receipts []json.RawMessage
		if err := rpc.Call(ctx, "eth_getBlockReceipts", []any{rc.BlockHash}, &receipts); err != nil {
			return in, err
		}
		in.Transactions = append(in.Transactions, TxInput{Chain: req.Chain, ChainID: chainID, BlockHash: rc.BlockHash, TxHash: strings.ToLower(tx), RawTxs: raws, Receipts: receipts, Provenance: rpc.provenance("eth_getRawTransactionByHash", rcRaw, at)})
	}
	if len(req.Accounts) > 0 {
		blk := firstBlock
		if req.Block != "" || blk == nil {
			id := req.Block
			if id == "" {
				id = "finalized"
			}
			var err error
			if blk, err = blockByID(ctx, rpc, id); err != nil && req.Block == "" {
				blk, err = blockByID(ctx, rpc, "latest")
			}
			if err != nil {
				return in, err
			}
		}
		hash, err := addBlock(blk)
		if err != nil {
			return in, err
		}
		var num struct {
			Number string `json:"number"`
		}
		_ = json.Unmarshal(blk, &num)
		for _, a := range req.Accounts {
			var p json.RawMessage
			if err := rpc.Call(ctx, "eth_getProof", []any{a, []string{}, num.Number}, &p); err != nil {
				return in, err
			}
			in.Accounts = append(in.Accounts, AccountInput{Chain: req.Chain, ChainID: chainID, BlockHash: hash, Proof: p, Provenance: rpc.provenance("eth_getProof", p, at)})
		}
	}
	return in, nil
}

func blockByID(ctx context.Context, rpc *RPC, id string) (json.RawMessage, error) {
	var blk json.RawMessage
	if len(id) == 66 && strings.HasPrefix(id, "0x") {
		return blk, rpc.Call(ctx, "eth_getBlockByHash", []any{id, false}, &blk)
	}
	if n, err := strconv.ParseUint(id, 10, 64); err == nil {
		id = "0x" + strconv.FormatUint(n, 16)
	}
	return blk, rpc.Call(ctx, "eth_getBlockByNumber", []any{id, false}, &blk)
}

// Anchor returns the block hash at height number if every RPC agrees on it.
func AnchorFrom(ctx context.Context, rpcs []*RPC, chainID, number uint64) (Anchor, error) {
	var first string
	for i, r := range rpcs {
		var b struct {
			Hash string `json:"hash"`
		}
		if err := r.Call(ctx, "eth_getBlockByNumber", []any{"0x" + strconv.FormatUint(number, 16), false}, &b); err != nil {
			return Anchor{}, err
		}
		h := strings.ToLower(b.Hash)
		if i == 0 {
			first = h
		} else if h != first {
			return Anchor{}, fmt.Errorf("RPC endpoints disagree on block %d", number)
		}
	}
	return Anchor{ChainID: chainID, BlockHash: first, Source: fmt.Sprintf("%d RPC endpoints agreed", len(rpcs))}, nil
}
