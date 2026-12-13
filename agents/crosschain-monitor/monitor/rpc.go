package monitor

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/sha3"
)

// Source maps one contract event on one chain to bridge events, for `watch`.
//
//	{"name":"eth-lock","chain":"ethereum","rpc":"http://…","bridge":"examplebridge",
//	 "contract":"0x…","kind":"lock","token":"USDC","decimals":6,"dst_chain":"arbitrum",
//	 "event":"Locked(bytes32 indexed id,address indexed from,address to,uint256 amount)",
//	 "fields":{"transfer_id":"id","from":"from","to":"to","amount":"amount"}}
//
// Only static ABI types are decoded: address, bool, uintN, intN and bytesN.
type Source struct {
	Name       string            `json:"name"`
	Chain      string            `json:"chain"`
	RPC        string            `json:"rpc"`
	Bridge     string            `json:"bridge"`
	Contract   string            `json:"contract"`
	Kind       string            `json:"kind"`
	Token      string            `json:"token,omitempty"`
	Decimals   int               `json:"decimals,omitempty"`
	SrcChain   string            `json:"src_chain,omitempty"`
	DstChain   string            `json:"dst_chain,omitempty"`
	Event      string            `json:"event"`
	Fields     map[string]string `json:"fields"`
	StartBlock uint64            `json:"start_block,omitempty"`
}

type param struct {
	typ, name string
	indexed   bool
}

// ABIEvent is a parsed event signature.
type ABIEvent struct {
	Name   string
	Params []param
	Topic0 string
}

var reSig = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$`)
var reStatic = regexp.MustCompile(`^(address|bool|u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?|bytes([1-9]|[12][0-9]|3[0-2]))$`)

// ParseEvent parses "Name(type [indexed] name, …)".
func ParseEvent(sig string) (*ABIEvent, error) {
	m := reSig.FindStringSubmatch(sig)
	if m == nil {
		return nil, fmt.Errorf("bad event signature %q", sig)
	}
	ev := &ABIEvent{Name: m[1]}
	var types []string
	if strings.TrimSpace(m[2]) != "" {
		for i, part := range strings.Split(m[2], ",") {
			f := strings.Fields(part)
			if len(f) == 0 {
				return nil, fmt.Errorf("%s: empty parameter %d", sig, i)
			}
			p := param{typ: f[0]}
			if p.typ == "uint" {
				p.typ = "uint256"
			} else if p.typ == "int" {
				p.typ = "int256"
			}
			if !reStatic.MatchString(p.typ) {
				return nil, fmt.Errorf("%s: type %s is not supported (static types only)", sig, f[0])
			}
			for _, w := range f[1:] {
				if w == "indexed" {
					p.indexed = true
				} else {
					p.name = w
				}
			}
			if p.name == "" {
				p.name = fmt.Sprintf("arg%d", i)
			}
			ev.Params = append(ev.Params, p)
			types = append(types, p.typ)
		}
	}
	h := sha3.NewLegacyKeccak256()
	h.Write([]byte(ev.Name + "(" + strings.Join(types, ",") + ")"))
	ev.Topic0 = "0x" + hex.EncodeToString(h.Sum(nil))
	return ev, nil
}

// Log is an eth_getLogs entry.
type Log struct {
	Address         string   `json:"address"`
	Topics          []string `json:"topics"`
	Data            string   `json:"data"`
	BlockNumber     string   `json:"blockNumber"`
	TransactionHash string   `json:"transactionHash"`
	LogIndex        string   `json:"logIndex"`
	Removed         bool     `json:"removed"`
}

func word(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("bad 32-byte word %q", s)
	}
	return b, nil
}

func decodeWord(typ string, w []byte) string {
	switch {
	case typ == "address":
		return "0x" + hex.EncodeToString(w[12:])
	case typ == "bool":
		return strconv.FormatBool(w[31] == 1)
	case strings.HasPrefix(typ, "uint"):
		return new(big.Int).SetBytes(w).String()
	case strings.HasPrefix(typ, "int"):
		v := new(big.Int).SetBytes(w)
		if w[0]&0x80 != 0 {
			v.Sub(v, new(big.Int).Lsh(big.NewInt(1), 256))
		}
		return v.String()
	default: // bytesN
		n, _ := strconv.Atoi(strings.TrimPrefix(typ, "bytes"))
		return "0x" + hex.EncodeToString(w[:n])
	}
}

// Decode returns the named values of a log.
func (e *ABIEvent) Decode(l Log) (map[string]string, error) {
	if len(l.Topics) == 0 || !strings.EqualFold(l.Topics[0], e.Topic0) {
		return nil, errors.New("topic0 does not match")
	}
	data, err := hex.DecodeString(strings.TrimPrefix(l.Data, "0x"))
	if err != nil {
		return nil, fmt.Errorf("log data: %w", err)
	}
	out := map[string]string{}
	ti, di := 1, 0
	for _, p := range e.Params {
		var w []byte
		if p.indexed {
			if ti >= len(l.Topics) {
				return nil, errors.New("missing indexed topic")
			}
			if w, err = word(l.Topics[ti]); err != nil {
				return nil, err
			}
			ti++
		} else {
			if di+32 > len(data) {
				return nil, errors.New("log data too short")
			}
			w = data[di : di+32]
			di += 32
		}
		out[p.name] = decodeWord(p.typ, w)
	}
	return out, nil
}

// ToEvent maps a decoded log to a bridge event.
func (s *Source) ToEvent(vals map[string]string, l Log, at time.Time) (Event, error) {
	get := func(field string) string {
		if n := s.Fields[field]; n != "" {
			return vals[n]
		}
		return ""
	}
	e := Event{Bridge: s.Bridge, Kind: s.Kind, Chain: s.Chain, Token: s.Token, SrcChain: s.SrcChain, DstChain: s.DstChain,
		TransferID: get("transfer_id"), From: get("from"), To: get("to"), TxHash: l.TransactionHash, Time: at}
	if v := get("dst_chain"); v != "" {
		e.DstChain = v
	}
	if raw := get("amount"); raw != "" {
		v, ok := new(big.Rat).SetString(raw)
		if !ok {
			return e, fmt.Errorf("amount %q", raw)
		}
		v.Quo(v, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(s.Decimals)), nil)))
		e.Amount = v.FloatString(s.Decimals)
	}
	for field, dst := range map[string]*int{"threshold": &e.Threshold, "old_threshold": &e.OldThreshold, "validators": &e.Validators} {
		if v := get(field); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return e, fmt.Errorf("%s %q", field, v)
			}
			*dst = n
		}
	}
	return e, nil
}

// RPC is a minimal JSON-RPC client.
type RPC struct {
	URL    string
	Client *http.Client
	id     atomic.Int64
}

func (r *RPC) call(ctx context.Context, method string, params []any, out any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id.Add(1), "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, "POST", r.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := r.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&env); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	if env.Error != nil {
		return fmt.Errorf("%s: rpc error %d: %s", method, env.Error.Code, env.Error.Message)
	}
	return json.Unmarshal(env.Result, out)
}

func hexU64(s string) (uint64, error) { return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64) }

// Poller reads new logs for one source, block range by block range.
type Poller struct {
	Src           Source
	RPC           *RPC
	Confirmations uint64
	MaxRange      uint64
	abi           *ABIEvent
	next          uint64
	blockTime     map[uint64]time.Time
}

// NewPoller validates the source.
func NewPoller(s Source, confirmations uint64) (*Poller, error) {
	ev, err := ParseEvent(s.Event)
	if err != nil {
		return nil, fmt.Errorf("source %s: %w", s.Name, err)
	}
	for field, name := range s.Fields {
		found := false
		for _, p := range ev.Params {
			found = found || p.name == name
		}
		if !found {
			return nil, fmt.Errorf("source %s: field %s maps to unknown parameter %q", s.Name, field, name)
		}
	}
	if s.RPC == "" || s.Contract == "" || s.Bridge == "" || s.Kind == "" {
		return nil, fmt.Errorf("source %s: rpc, contract, bridge and kind are required", s.Name)
	}
	return &Poller{Src: s, RPC: &RPC{URL: s.RPC}, Confirmations: confirmations, MaxRange: 2000, abi: ev, next: s.StartBlock, blockTime: map[uint64]time.Time{}}, nil
}

// Poll fetches confirmed logs since the last call.
func (p *Poller) Poll(ctx context.Context) ([]Event, error) {
	var headHex string
	if err := p.RPC.call(ctx, "eth_blockNumber", nil, &headHex); err != nil {
		return nil, err
	}
	head, err := hexU64(headHex)
	if err != nil {
		return nil, err
	}
	if head < p.Confirmations {
		return nil, nil
	}
	to := head - p.Confirmations
	if p.next == 0 {
		p.next = to // start at the head unless start_block is set
	}
	if p.next > to {
		return nil, nil
	}
	if to-p.next+1 > p.MaxRange {
		to = p.next + p.MaxRange - 1
	}
	var logs []Log
	filter := map[string]any{"fromBlock": fmt.Sprintf("0x%x", p.next), "toBlock": fmt.Sprintf("0x%x", to), "address": p.Src.Contract, "topics": []any{p.abi.Topic0}}
	if err := p.RPC.call(ctx, "eth_getLogs", []any{filter}, &logs); err != nil {
		return nil, err
	}
	var out []Event
	for _, l := range logs {
		if l.Removed {
			continue
		}
		vals, err := p.abi.Decode(l)
		if err != nil {
			return nil, fmt.Errorf("source %s tx %s: %w", p.Src.Name, l.TransactionHash, err)
		}
		bn, err := hexU64(l.BlockNumber)
		if err != nil {
			return nil, err
		}
		at, err := p.timeOf(ctx, bn)
		if err != nil {
			return nil, err
		}
		ev, err := p.Src.ToEvent(vals, l, at)
		if err != nil {
			return nil, fmt.Errorf("source %s tx %s: %w", p.Src.Name, l.TransactionHash, err)
		}
		out = append(out, ev)
	}
	p.next = to + 1
	return out, nil
}

func (p *Poller) timeOf(ctx context.Context, n uint64) (time.Time, error) {
	if t, ok := p.blockTime[n]; ok {
		return t, nil
	}
	var b struct {
		Timestamp string `json:"timestamp"`
	}
	if err := p.RPC.call(ctx, "eth_getBlockByNumber", []any{fmt.Sprintf("0x%x", n), false}, &b); err != nil {
		return time.Time{}, err
	}
	ts, err := hexU64(b.Timestamp)
	if err != nil {
		return time.Time{}, err
	}
	t := time.Unix(int64(ts), 0).UTC()
	if len(p.blockTime) > 4096 {
		p.blockTime = map[uint64]time.Time{}
	}
	p.blockTime[n] = t
	return t, nil
}
