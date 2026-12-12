// Package evmtest is a small in-memory EVM JSON-RPC chain for tests and demos. It serves
// eth_blockNumber, eth_getBlockByNumber, eth_getLogs, eth_getBalance and eth_call (ERC-20
// decimals and symbol), and can mine blocks with logs and reorganize its tip.
package evmtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Log is an event log to include in a block.
type Log struct {
	Address string
	Topics  []string
	Data    string
	TxHash  string
}

// Block is a mined block.
type Block struct {
	Number uint64
	Hash   string
	Parent string
	Time   uint64
	Logs   []Log
}

// Token is ERC-20 metadata answered by eth_call.
type Token struct {
	Symbol   string
	Decimals int
}

// Chain is an in-memory chain. It is safe for concurrent use.
type Chain struct {
	mu       sync.Mutex
	blocks   []*Block
	balances map[string]*big.Int
	tokens   map[string]Token
	salt     int
	// BlockTime is the seconds between blocks (default 12).
	BlockTime uint64
	// Calls counts RPC calls by method.
	Calls map[string]int
}

// New returns a chain with a genesis block at the given unix time.
func New(genesisTime uint64) *Chain {
	c := &Chain{balances: map[string]*big.Int{}, tokens: map[string]Token{}, BlockTime: 12, Calls: map[string]int{}}
	c.blocks = []*Block{{Number: 0, Hash: hash("genesis"), Parent: "0x" + strings.Repeat("0", 64), Time: genesisTime}}
	return c
}

func hash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return "0x" + hex.EncodeToString(h[:])
}

// Head returns the latest block.
func (c *Chain) Head() Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	return *c.blocks[len(c.blocks)-1]
}

// Mine appends a block with logs; empty tx hashes are filled in.
func (c *Chain) Mine(logs ...Log) Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mineLocked(logs)
}

func (c *Chain) mineLocked(logs []Log) Block {
	p := c.blocks[len(c.blocks)-1]
	n := p.Number + 1
	h := hash(strconv.FormatUint(n, 10), p.Hash, strconv.Itoa(c.salt))
	b := &Block{Number: n, Hash: h, Parent: p.Hash, Time: p.Time + c.BlockTime}
	for i, l := range logs {
		if l.TxHash == "" {
			l.TxHash = hash("tx", h, strconv.Itoa(i))
		}
		b.Logs = append(b.Logs, l)
	}
	c.blocks = append(c.blocks, b)
	return *b
}

// MineEmpty mines n empty blocks.
func (c *Chain) MineEmpty(n int) {
	for range n {
		c.Mine()
	}
}

// Reorg drops the last depth blocks and mines one replacement block per entry of replacement.
func (c *Chain) Reorg(depth int, replacement ...[]Log) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.blocks = c.blocks[:len(c.blocks)-depth]
	c.salt++
	for _, logs := range replacement {
		c.mineLocked(logs)
	}
}

// SetBalance sets an address's native balance in wei.
func (c *Chain) SetBalance(addr string, wei *big.Int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.balances[strings.ToLower(addr)] = new(big.Int).Set(wei)
}

// AddToken registers ERC-20 metadata for eth_call.
func (c *Chain) AddToken(addr, symbol string, decimals int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens[strings.ToLower(addr)] = Token{symbol, decimals}
}

// Word encodes a uint as a 32-byte hex word without 0x.
func Word(v *big.Int) string { return fmt.Sprintf("%064x", v) }

// AddrWord left-pads an address to a 32-byte word without 0x.
func AddrWord(a string) string {
	return strings.Repeat("0", 24) + strings.TrimPrefix(strings.ToLower(a), "0x")
}

// AddrTopic is AddrWord with a 0x prefix.
func AddrTopic(a string) string { return "0x" + AddrWord(a) }

// Data joins words into log data.
func Data(words ...string) string { return "0x" + strings.Join(words, "") }

type rpcReq struct {
	ID     json.RawMessage   `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

func (c *Chain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req rpcReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	res, rerr := c.handle(req)
	out := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if rerr != nil {
		out["error"] = map[string]any{"code": -32000, "message": rerr.Error()}
	} else {
		out["result"] = res
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func hexN(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func parseN(raw json.RawMessage, head uint64) (uint64, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, err
	}
	switch s {
	case "latest", "safe", "finalized", "pending":
		return head, nil
	case "earliest":
		return 0, nil
	}
	return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
}

func (c *Chain) handle(req rpcReq) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Calls[req.Method]++
	head := c.blocks[len(c.blocks)-1].Number
	switch req.Method {
	case "eth_blockNumber":
		return hexN(head), nil
	case "eth_chainId":
		return "0x7a69", nil
	case "eth_getBlockByNumber":
		n, err := parseN(req.Params[0], head)
		if err != nil {
			return nil, err
		}
		if n > head {
			return nil, nil
		}
		b := c.blocks[n]
		return map[string]any{"number": hexN(b.Number), "hash": b.Hash, "parentHash": b.Parent, "timestamp": hexN(b.Time)}, nil
	case "eth_getBalance":
		var a string
		_ = json.Unmarshal(req.Params[0], &a)
		v := c.balances[strings.ToLower(a)]
		if v == nil {
			v = new(big.Int)
		}
		return "0x" + v.Text(16), nil
	case "eth_call":
		var call struct{ To, Data string }
		_ = json.Unmarshal(req.Params[0], &call)
		tok, ok := c.tokens[strings.ToLower(call.To)]
		if !ok {
			return nil, fmt.Errorf("execution reverted")
		}
		switch call.Data {
		case "0x313ce567":
			return "0x" + Word(big.NewInt(int64(tok.Decimals))), nil
		case "0x95d89b41":
			s := hex.EncodeToString([]byte(tok.Symbol))
			s += strings.Repeat("0", (64-len(s)%64)%64)
			return "0x" + Word(big.NewInt(32)) + Word(big.NewInt(int64(len(tok.Symbol)))) + s, nil
		}
		return nil, fmt.Errorf("execution reverted")
	case "eth_getLogs":
		var f struct {
			FromBlock string          `json:"fromBlock"`
			ToBlock   string          `json:"toBlock"`
			Address   json.RawMessage `json:"address"`
			Topics    []any           `json:"topics"`
		}
		if err := json.Unmarshal(req.Params[0], &f); err != nil {
			return nil, err
		}
		from, _ := strconv.ParseUint(strings.TrimPrefix(f.FromBlock, "0x"), 16, 64)
		to, _ := strconv.ParseUint(strings.TrimPrefix(f.ToBlock, "0x"), 16, 64)
		addrs := map[string]bool{}
		var list []string
		if json.Unmarshal(f.Address, &list) != nil {
			var one string
			if json.Unmarshal(f.Address, &one) == nil && one != "" {
				list = []string{one}
			}
		}
		for _, a := range list {
			addrs[strings.ToLower(a)] = true
		}
		out := []map[string]any{}
		for n := from; n <= to && n <= head; n++ {
			b := c.blocks[n]
			for i, l := range b.Logs {
				if len(addrs) > 0 && !addrs[strings.ToLower(l.Address)] {
					continue
				}
				if !topicsMatch(f.Topics, l.Topics) {
					continue
				}
				data := l.Data
				if data == "" {
					data = "0x"
				}
				out = append(out, map[string]any{"address": strings.ToLower(l.Address), "topics": l.Topics, "data": data,
					"blockNumber": hexN(b.Number), "blockHash": b.Hash, "transactionHash": l.TxHash, "logIndex": hexN(uint64(i)), "removed": false})
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("method %s not supported", req.Method)
}

func topicsMatch(filter []any, topics []string) bool {
	for i, f := range filter {
		if f == nil {
			continue
		}
		if i >= len(topics) {
			return false
		}
		var opts []string
		switch v := f.(type) {
		case string:
			opts = []string{v}
		case []any:
			for _, o := range v {
				if s, ok := o.(string); ok {
					opts = append(opts, s)
				}
			}
		}
		ok := false
		for _, o := range opts {
			ok = ok || strings.EqualFold(o, topics[i])
		}
		if !ok {
			return false
		}
	}
	return true
}
