package collector

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk/providers/evm"
)

// Stablecoin is a token whose issuer controls (freeze, pause, mint, burn) the EVM source decodes.
type Stablecoin struct {
	Address  string   `json:"address"`
	Symbol   string   `json:"symbol"`
	Decimals int      `json:"decimals"`
	Tags     []string `json:"tags,omitempty"`
}

// Well-known stablecoin contracts on Ethereum mainnet.
var (
	USDTEthereum = Stablecoin{Address: "0xdac17f958d2ee523a2206206994597c13d831ec7", Symbol: "USDT", Decimals: 6}
	USDCEthereum = Stablecoin{Address: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", Symbol: "USDC", Decimals: 6}
)

// EVMSource follows one EVM chain over JSON-RPC. Each poll it walks new blocks (keeping their
// hashes to detect reorganizations), decodes logs that touch watched addresses (transfers,
// approvals), logs from watched contracts (EIP-1967 upgrades, Safe owner/threshold/module/guard
// changes) and from stablecoins (freeze, pause, mint, burn), and polls native balances.
//
// All progress lives in the State cursor, so a failed sink write replays the same blocks.
type EVMSource struct {
	Chain t.Chain
	RPC   *evm.RPC
	// Watch are wallets: transfers and approvals from or to them, and their native balance.
	Watch []Watch
	// Contracts are proxies and Safes whose admin events are decoded.
	Contracts   []Watch
	Stablecoins []Stablecoin
	// Confirmations to wait before processing a block (default 0: follow the head and rely on
	// reorg detection).
	Confirmations uint64
	// StartBlock is the first block on a fresh state; 0 starts at the current head.
	StartBlock uint64
	// MaxBlocks caps blocks processed per poll (default 200).
	MaxBlocks uint64
	// ReorgWindow is how many recent block hashes are kept (default 128).
	ReorgWindow uint64
	// EmitBlocks emits a block event per processed block.
	EmitBlocks bool
	// NativeAsset and NativeDecimals describe the chain coin (default ETH, 18).
	NativeAsset    string
	NativeDecimals int
	// NoBalances disables native balance polling.
	NoBalances bool

	once   sync.Once
	mu     sync.Mutex
	tokens map[string]tokenMeta
}

type tokenMeta struct {
	symbol   string
	decimals int
}

func (s *EVMSource) Name() string { return "evm:" + string(s.chain()) }

func (s *EVMSource) chain() t.Chain {
	if s.Chain == "" {
		return t.ChainEthereum
	}
	return s.Chain
}

type evmCursor struct {
	Next     uint64                   `json:"next"`
	Hashes   map[uint64]string        `json:"hashes"`
	Emitted  map[uint64][]OrphanedRef `json:"emitted,omitempty"`
	Balances map[string]string        `json:"balances,omitempty"`
}

type rpcHeader struct {
	Number     string `json:"number"`
	Hash       string `json:"hash"`
	ParentHash string `json:"parentHash"`
	Timestamp  string `json:"timestamp"`
}

type rpcLog struct {
	Address     string   `json:"address"`
	Topics      []string `json:"topics"`
	Data        string   `json:"data"`
	BlockNumber string   `json:"blockNumber"`
	BlockHash   string   `json:"blockHash"`
	TxHash      string   `json:"transactionHash"`
	LogIndex    string   `json:"logIndex"`
	Removed     bool     `json:"removed"`
}

func hexU64(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
}

func hexBlock(n uint64) string { return "0x" + strconv.FormatUint(n, 16) }

func (s *EVMSource) header(ctx context.Context, n uint64) (*rpcHeader, error) {
	var h *rpcHeader
	if err := s.RPC.Call(ctx, &h, "eth_getBlockByNumber", hexBlock(n), false); err != nil {
		return nil, err
	}
	if h == nil {
		return nil, fmt.Errorf("block %d not found", n)
	}
	h.Hash, h.ParentHash = strings.ToLower(h.Hash), strings.ToLower(h.ParentHash)
	return h, nil
}

func lowerSet(ws []Watch) map[string]Watch {
	m := map[string]Watch{}
	for _, w := range ws {
		m[strings.ToLower(w.Address)] = w
	}
	return m
}

func padTopic(addr string) string {
	return "0x000000000000000000000000" + strings.TrimPrefix(strings.ToLower(addr), "0x")
}

func topicAddr(tp string) string {
	tp = strings.TrimPrefix(tp, "0x")
	if len(tp) < 40 {
		return ""
	}
	return "0x" + strings.ToLower(tp[len(tp)-40:])
}

func dataWords(data string) []string {
	d := strings.TrimPrefix(data, "0x")
	var out []string
	for len(d) >= 64 {
		out = append(out, d[:64])
		d = d[64:]
	}
	return out
}

func wordBig(w string) *big.Int {
	b, ok := new(big.Int).SetString(w, 16)
	if !ok {
		return new(big.Int)
	}
	return b
}

// argAddr reads the i-th address argument: from topic i+1 when indexed, else from data word i.
func argAddr(l rpcLog, i int) string {
	if len(l.Topics) > i+1 {
		return topicAddr(l.Topics[i+1])
	}
	words := dataWords(l.Data)
	if len(words) > i {
		return topicAddr(words[i])
	}
	return ""
}

// unlimitedThreshold: allowances at or above 2^128 exceed any real token supply.
var unlimitedThreshold = new(big.Int).Lsh(big.NewInt(1), 128)

func (s *EVMSource) Poll(ctx context.Context, st *State, emit func(Event)) error {
	if s.RPC == nil {
		return errors.New("evm source has no RPC client")
	}
	s.once.Do(func() { s.tokens = map[string]tokenMeta{} })
	var cur evmCursor
	fresh := true
	if ok, err := st.Cursor(s.Name(), &cur); err != nil {
		return err
	} else if ok {
		fresh = false
	}
	if cur.Hashes == nil {
		cur.Hashes = map[uint64]string{}
	}
	if cur.Emitted == nil {
		cur.Emitted = map[uint64][]OrphanedRef{}
	}
	if cur.Balances == nil {
		cur.Balances = map[string]string{}
	}
	var headHex string
	if err := s.RPC.Call(ctx, &headHex, "eth_blockNumber"); err != nil {
		return fmt.Errorf("eth_blockNumber: %w", err)
	}
	head, err := hexU64(headHex)
	if err != nil {
		return fmt.Errorf("eth_blockNumber: %w", err)
	}
	if head < s.Confirmations {
		return nil
	}
	target := head - s.Confirmations
	if fresh {
		cur.Next = target
		if s.StartBlock > 0 {
			cur.Next = s.StartBlock
		}
	}
	if err := s.checkReorg(ctx, &cur, target, emit); err != nil {
		return err
	}
	maxBlocks := s.MaxBlocks
	if maxBlocks == 0 {
		maxBlocks = 200
	}
	if cur.Next <= target {
		to := min(target, cur.Next+maxBlocks-1)
		if err := s.processRange(ctx, &cur, cur.Next, to, emit); err != nil {
			return err
		}
	}
	if !s.NoBalances && cur.Next > 0 {
		if err := s.pollBalances(ctx, &cur, cur.Next-1, emit); err != nil {
			return err
		}
	}
	window := s.ReorgWindow
	if window == 0 {
		window = 128
	}
	for n := range cur.Hashes {
		if n+window < cur.Next {
			delete(cur.Hashes, n)
			delete(cur.Emitted, n)
		}
	}
	return st.SetCursor(s.Name(), cur)
}

// checkReorg compares the last processed block with the chain; on mismatch it walks back to the
// last common block, emits a chain.reorg event and rewinds the cursor so the new branch is read.
func (s *EVMSource) checkReorg(ctx context.Context, cur *evmCursor, target uint64, emit func(Event)) error {
	if cur.Next == 0 {
		return nil
	}
	tip := cur.Next - 1
	oldHash, ok := cur.Hashes[tip]
	if !ok {
		return nil
	}
	probe := min(tip, target)
	h, err := s.header(ctx, probe)
	if err != nil {
		return err
	}
	if probe == tip && h.Hash == oldHash {
		return nil
	}
	newHead := BlockRef{Number: probe, Hash: h.Hash}
	// Walk back to the highest block whose stored hash still matches the chain. Past the end of
	// the window the hash is unknown and that height is taken as the common ancestor.
	fork := probe
	for {
		known, ok := cur.Hashes[fork]
		if !ok {
			break
		}
		chainHash := h.Hash
		if fork != probe {
			hh, err := s.header(ctx, fork)
			if err != nil {
				return err
			}
			chainHash = hh.Hash
		}
		if chainHash == known || fork == 0 {
			break
		}
		fork--
	}
	var orphaned []OrphanedRef
	for n := fork + 1; n <= tip; n++ {
		orphaned = append(orphaned, cur.Emitted[n]...)
		delete(cur.Hashes, n)
		delete(cur.Emitted, n)
	}
	r := Reorg{Depth: tip - fork, ForkBlock: fork, OldHead: BlockRef{Number: tip, Hash: oldHash}, NewHead: newHead, Orphaned: orphaned}
	if r.Depth == 0 {
		r.Depth = 1
	}
	ev, err := NewEvent(KindReorg, s.Name(), Now(), fmt.Sprintf("%d|%s|%s", tip, oldHash, h.Hash), r)
	if err != nil {
		return err
	}
	ev.Chain, ev.Block = s.chain(), &newHead
	emit(ev)
	cur.Next = fork + 1
	return nil
}

func (s *EVMSource) processRange(ctx context.Context, cur *evmCursor, from, to uint64, emit func(Event)) error {
	headers := map[uint64]*rpcHeader{}
	for n := from; n <= to; n++ {
		h, err := s.header(ctx, n)
		if err != nil {
			return err
		}
		if prev, ok := cur.Hashes[n-1]; ok && n > 0 && prev != h.ParentHash {
			// The chain moved under us mid-poll; stop here and let the next poll's reorg check run.
			to = n - 1
			break
		}
		headers[n] = h
	}
	if to < from {
		return nil
	}
	logs, err := s.fetchLogs(ctx, from, to)
	if err != nil {
		return err
	}
	// Drop logs from blocks whose hash differs from the header we read (a reorg in between).
	stop := to + 1
	for _, l := range logs {
		n, _ := hexU64(l.BlockNumber)
		if h := headers[n]; h == nil || strings.ToLower(l.BlockHash) != h.Hash || l.Removed {
			stop = min(stop, n)
		}
	}
	if stop <= from {
		return nil
	}
	to = stop - 1
	byBlock := map[uint64][]rpcLog{}
	for _, l := range logs {
		n, _ := hexU64(l.BlockNumber)
		if n <= to {
			byBlock[n] = append(byBlock[n], l)
		}
	}
	for n := from; n <= to; n++ {
		h := headers[n]
		ts, _ := hexU64(h.Timestamp)
		at := time.Unix(int64(ts), 0)
		ref := BlockRef{Number: n, Hash: h.Hash}
		if s.EmitBlocks {
			ev, err := NewEvent(KindBlock, s.Name(), at, h.Hash, Block{Number: n, Hash: h.Hash, ParentHash: h.ParentHash})
			if err != nil {
				return err
			}
			ev.Chain, ev.Block = s.chain(), &ref
			emit(ev)
		}
		for _, l := range byBlock[n] {
			for _, ev := range s.decode(ctx, l, at, ref) {
				cur.Emitted[n] = append(cur.Emitted[n], OrphanedRef{EventID: ev.ID, TxHash: ev.TxHash, Block: n})
				emit(ev)
			}
		}
		cur.Hashes[n] = h.Hash
	}
	cur.Next = to + 1
	return nil
}

func (s *EVMSource) getLogs(ctx context.Context, from, to uint64, addresses []string, topics []any) ([]rpcLog, error) {
	f := map[string]any{"fromBlock": hexBlock(from), "toBlock": hexBlock(to), "topics": topics}
	if len(addresses) > 0 {
		f["address"] = addresses
	}
	var out []rpcLog
	if err := s.RPC.Call(ctx, &out, "eth_getLogs", f); err != nil {
		return nil, fmt.Errorf("eth_getLogs: %w", err)
	}
	return out, nil
}

func (s *EVMSource) fetchLogs(ctx context.Context, from, to uint64) ([]rpcLog, error) {
	var all []rpcLog
	if len(s.Watch) > 0 {
		var padded []string
		for _, w := range s.Watch {
			padded = append(padded, padTopic(w.Address))
		}
		a, err := s.getLogs(ctx, from, to, nil, []any{[]string{TopicTransfer, TopicApproval, TopicApprovalForAll}, padded})
		if err != nil {
			return nil, err
		}
		b, err := s.getLogs(ctx, from, to, nil, []any{[]string{TopicTransfer}, nil, padded})
		if err != nil {
			return nil, err
		}
		all = append(append(all, a...), b...)
	}
	var addrs []string
	for _, c := range s.Contracts {
		addrs = append(addrs, strings.ToLower(c.Address))
	}
	for _, c := range s.Stablecoins {
		addrs = append(addrs, strings.ToLower(c.Address))
	}
	if len(addrs) > 0 {
		c, err := s.getLogs(ctx, from, to, addrs, []any{adminTopics()})
		if err != nil {
			return nil, err
		}
		all = append(all, c...)
	}
	// The same log can match more than one query.
	seen := map[string]bool{}
	out := all[:0]
	for _, l := range all {
		k := strings.ToLower(l.BlockHash) + l.LogIndex
		if !seen[k] {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out, nil
}

func (s *EVMSource) stablecoin(addr string) (Stablecoin, bool) {
	for _, c := range s.Stablecoins {
		if strings.EqualFold(c.Address, addr) {
			return c, true
		}
	}
	return Stablecoin{}, false
}

// token returns symbol and decimals, from the stablecoin list or by calling the contract.
func (s *EVMSource) token(ctx context.Context, addr string) tokenMeta {
	if c, ok := s.stablecoin(addr); ok {
		return tokenMeta{c.Symbol, c.Decimals}
	}
	s.mu.Lock()
	m, ok := s.tokens[addr]
	s.mu.Unlock()
	if ok {
		return m
	}
	m = tokenMeta{symbol: addr, decimals: 18}
	var dec string
	if err := s.RPC.Call(ctx, &dec, "eth_call", map[string]string{"to": addr, "data": "0x313ce567"}, "latest"); err == nil {
		if d := wordBig(strings.TrimPrefix(dec, "0x")); d.IsInt64() && d.Int64() <= 77 && len(dec) > 2 {
			m.decimals = int(d.Int64())
		}
	}
	var sym string
	if err := s.RPC.Call(ctx, &sym, "eth_call", map[string]string{"to": addr, "data": "0x95d89b41"}, "latest"); err == nil {
		if v := decodeABIString(sym); v != "" {
			m.symbol = v
		}
	}
	s.mu.Lock()
	s.tokens[addr] = m
	s.mu.Unlock()
	return m
}

// decodeABIString decodes an ABI-encoded string or a bytes32 symbol; it keeps printable ASCII.
func decodeABIString(h string) string {
	w := dataWords(h)
	var raw []byte
	switch {
	case len(w) >= 3:
		n := wordBig(w[1])
		if !n.IsInt64() || n.Int64() > 64 {
			return ""
		}
		joined := strings.Join(w[2:], "")
		if int(n.Int64())*2 > len(joined) {
			return ""
		}
		raw = decodeHex(joined[:n.Int64()*2])
	case len(w) == 1:
		raw = decodeHex(w[0])
	}
	var b strings.Builder
	for _, c := range raw {
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func decodeHex(s string) []byte {
	out := make([]byte, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		v, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			return nil
		}
		out = append(out, byte(v))
	}
	return out
}

func (s *EVMSource) decode(ctx context.Context, l rpcLog, at time.Time, ref BlockRef) []Event {
	if len(l.Topics) == 0 {
		return nil
	}
	contract := strings.ToLower(l.Address)
	watched := lowerSet(s.Watch)
	contracts := lowerSet(s.Contracts)
	idx, _ := hexU64(l.LogIndex)
	key := ref.Hash + "|" + strconv.FormatUint(idx, 10)
	mk := func(kind Kind, subject string, tags []string, payload any) *Event {
		ev, err := NewEvent(kind, s.Name(), at, key, payload)
		if err != nil {
			return nil
		}
		r := ref
		ev.Chain, ev.Block, ev.TxHash, ev.LogIndex, ev.Tags = s.chain(), &r, strings.ToLower(l.TxHash), &idx, tags
		if subject != "" {
			ev.Subject = &t.Address{Chain: s.chain(), Address: subject}
		}
		return &ev
	}
	var out []Event
	add := func(e *Event) {
		if e != nil {
			out = append(out, *e)
		}
	}
	words := dataWords(l.Data)
	sc, isStable := s.stablecoin(contract)
	ctags := contracts[contract].Tags
	if isStable {
		ctags = sc.Tags
	}
	switch l.Topics[0] {
	case TopicTransfer:
		if len(l.Topics) < 3 {
			return nil
		}
		from, to := topicAddr(l.Topics[1]), topicAddr(l.Topics[2])
		subject, dir := "", ""
		wf, okF := watched[from]
		wt, okT := watched[to]
		switch {
		case okF && okT:
			subject, dir = from, "self"
		case okF:
			subject, dir = from, "out"
		case okT:
			subject, dir = to, "in"
		default:
			return nil
		}
		tags := wf.Tags
		if dir == "in" {
			tags = wt.Tags
		}
		var p Transfer
		if len(l.Topics) == 4 { // ERC-721: tokenId is the third indexed argument
			p = Transfer{From: from, To: to, Asset: contract + "#" + wordBig(strings.TrimPrefix(l.Topics[3], "0x")).String(), Token: contract, Amount: "1", Raw: "1", Direction: dir}
		} else if len(words) > 0 {
			raw := wordBig(words[0])
			m := s.token(ctx, contract)
			p = Transfer{From: from, To: to, Asset: m.symbol, Token: contract, Amount: evm.FormatUnits(raw, m.decimals), Raw: raw.String(), Direction: dir}
		} else {
			return nil
		}
		add(mk(KindTransfer, subject, tags, p))
	case TopicApproval:
		if len(l.Topics) < 3 {
			return nil
		}
		owner, spender := topicAddr(l.Topics[1]), topicAddr(l.Topics[2])
		w, ok := watched[owner]
		if !ok {
			return nil
		}
		p := Approval{Owner: owner, Spender: spender, Token: contract}
		if len(l.Topics) == 4 {
			p.Amount = "1" // ERC-721 single-token approval
			p.Revoked = spender == "0x0000000000000000000000000000000000000000"
		} else if len(words) > 0 {
			v := wordBig(words[0])
			p.Amount, p.Unlimited, p.Revoked = v.String(), v.Cmp(unlimitedThreshold) >= 0, v.Sign() == 0
		}
		add(mk(KindApproval, owner, w.Tags, p))
	case TopicApprovalForAll:
		if len(l.Topics) < 3 {
			return nil
		}
		owner, operator := topicAddr(l.Topics[1]), topicAddr(l.Topics[2])
		w, ok := watched[owner]
		if !ok {
			return nil
		}
		approved := len(words) > 0 && wordBig(words[0]).Sign() != 0
		add(mk(KindApproval, owner, w.Tags, Approval{Owner: owner, Spender: operator, Token: contract, ForAll: true, Unlimited: approved, Revoked: !approved}))
	case TopicUpgraded:
		add(mk(KindContractUpgrade, contract, ctags, ContractUpgrade{Proxy: contract, Change: "implementation", New: argAddr(l, 0)}))
	case TopicBeaconUpgraded:
		add(mk(KindContractUpgrade, contract, ctags, ContractUpgrade{Proxy: contract, Change: "beacon", New: argAddr(l, 0)}))
	case TopicAdminChanged:
		add(mk(KindContractUpgrade, contract, ctags, ContractUpgrade{Proxy: contract, Change: "admin", Old: argAddr(l, 0), New: argAddr(l, 1)}))
	case TopicAddedOwner, TopicRemovedOwner, TopicEnabledModule, TopicDisabledModule, TopicChangedGuard:
		change := map[string]string{TopicAddedOwner: "owner_added", TopicRemovedOwner: "owner_removed",
			TopicEnabledModule: "module_enabled", TopicDisabledModule: "module_disabled", TopicChangedGuard: "guard_changed"}[l.Topics[0]]
		add(mk(KindMultisigChange, contract, ctags, MultisigChange{Safe: contract, Change: change, Account: argAddr(l, 0)}))
	case TopicChangedThreshold:
		var th uint64
		if len(l.Topics) > 1 {
			th = wordBig(strings.TrimPrefix(l.Topics[1], "0x")).Uint64()
		} else if len(words) > 0 {
			th = wordBig(words[0]).Uint64()
		}
		add(mk(KindMultisigChange, contract, ctags, MultisigChange{Safe: contract, Change: "threshold_changed", Threshold: &th}))
	case TopicAddedBlackList, TopicBlacklisted:
		add(mk(KindStablecoinFreeze, argAddr(l, 0), ctags, StablecoinFreeze{Token: contract, Symbol: sc.Symbol, Account: argAddr(l, 0), Action: "frozen"}))
	case TopicRemovedBlackList, TopicUnBlacklisted:
		add(mk(KindStablecoinFreeze, argAddr(l, 0), ctags, StablecoinFreeze{Token: contract, Symbol: sc.Symbol, Account: argAddr(l, 0), Action: "unfrozen"}))
	case TopicDestroyedBlackFunds:
		amt := ""
		if len(words) > 1 {
			amt = wordBig(words[1]).String()
		}
		add(mk(KindStablecoinFreeze, argAddr(l, 0), ctags, StablecoinFreeze{Token: contract, Symbol: sc.Symbol, Account: argAddr(l, 0), Action: "funds_destroyed", Amount: amt}))
	case TopicPause, TopicUnpause:
		add(mk(KindStablecoinPause, contract, ctags, StablecoinPause{Token: contract, Symbol: sc.Symbol, Paused: l.Topics[0] == TopicPause}))
	case TopicIssue, TopicRedeem:
		if len(words) > 0 {
			action := map[bool]string{true: "mint", false: "burn"}[l.Topics[0] == TopicIssue]
			add(mk(KindStablecoinSupply, contract, ctags, StablecoinSupply{Token: contract, Symbol: sc.Symbol, Action: action, Amount: wordBig(words[0]).String()}))
		}
	case TopicMint:
		if len(l.Topics) >= 3 && len(words) > 0 {
			add(mk(KindStablecoinSupply, contract, ctags, StablecoinSupply{Token: contract, Symbol: sc.Symbol, Action: "mint", Amount: wordBig(words[0]).String(), Account: topicAddr(l.Topics[2])}))
		}
	case TopicBurn:
		if len(l.Topics) >= 2 && len(words) > 0 {
			add(mk(KindStablecoinSupply, contract, ctags, StablecoinSupply{Token: contract, Symbol: sc.Symbol, Action: "burn", Amount: wordBig(words[0]).String(), Account: topicAddr(l.Topics[1])}))
		}
	}
	return out
}

func (s *EVMSource) pollBalances(ctx context.Context, cur *evmCursor, block uint64, emit func(Event)) error {
	asset, dec := s.NativeAsset, s.NativeDecimals
	if asset == "" {
		asset = "ETH"
	}
	if dec == 0 {
		dec = 18
	}
	var errs []error
	for _, w := range s.Watch {
		a := strings.ToLower(w.Address)
		var balHex string
		if err := s.RPC.Call(ctx, &balHex, "eth_getBalance", a, hexBlock(block)); err != nil {
			errs = append(errs, fmt.Errorf("eth_getBalance %s: %w", a, err))
			continue
		}
		bal := wordBig(strings.TrimPrefix(balHex, "0x"))
		prevRaw, seen := cur.Balances[a]
		if seen && prevRaw == bal.String() {
			continue
		}
		p := Balance{Address: a, Asset: asset, Balance: evm.FormatUnits(bal, dec)}
		if seen {
			prev, _ := new(big.Int).SetString(prevRaw, 10)
			p.Previous = evm.FormatUnits(prev, dec)
			p.Delta = signedUnits(new(big.Int).Sub(bal, prev), dec)
		}
		cur.Balances[a] = bal.String()
		ev, err := NewEvent(KindBalance, s.Name(), Now(), fmt.Sprintf("%s|%d|%s", a, block, bal.String()), p)
		if err != nil {
			return err
		}
		ev.Chain, ev.Subject, ev.Tags = s.chain(), &t.Address{Chain: s.chain(), Address: a}, w.Tags
		emit(ev)
	}
	return errors.Join(errs...)
}

func signedUnits(v *big.Int, dec int) string {
	if v.Sign() < 0 {
		return "-" + evm.FormatUnits(new(big.Int).Neg(v), dec)
	}
	return evm.FormatUnits(v, dec)
}
