package scenario

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/chain"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/custody"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
)

type custodyTarget struct {
	s          *Scenario
	svc        *custody.Service
	sim        *chain.Sim
	rpc        *chain.RPC
	scan       chain.Scanner
	pool       *chain.Pool
	tox        *faults.Toxiproxy
	toxName    string
	sw         map[string]*faults.Switch
	quorumDown int
	audit      *custody.MemoryAudit
	tank       *custody.Tank
	hot        string
	approvers  []custody.Approver
	startBlock uint64
	startBal   *big.Int
	snapshot   string
	mu         sync.Mutex
	step       int
	alerts     []AlertRecord
	requests   map[string]Req
	reqOrder   []string
	events     map[string]int
}

func env(v, name string) string {
	if e := os.Getenv(name); e != "" {
		return e
	}
	return v
}

func newCustodyTarget(ctx context.Context, s *Scenario) (*custodyTarget, error) {
	c := s.Custody
	hot, err := hotWallet(s)
	if err != nil {
		return nil, err
	}
	t := &custodyTarget{s: s, sw: map[string]*faults.Switch{}, audit: &custody.MemoryAudit{}, hot: hot.Address(), requests: map[string]Req{}, events: map[string]int{}}
	for i, n := range []string{"rpc_primary", "rpc_backup", "broadcast", "hsm", "quorum", "kyt", "travel_rule", "gas", "audit"} {
		t.sw[n] = faults.NewSwitch(n, s.Seed+uint64(i))
	}
	total := new(big.Int)
	for _, v := range c.Accounts {
		total.Add(total, new(big.Int).SetUint64(v))
	}
	var primary, backup chain.Chain
	t.tank = &custody.Tank{Reserve: new(big.Int).SetUint64(c.GasReserve)}
	switch s.Chain {
	case "sim":
		t.sim = chain.NewSim(31337, map[string]*big.Int{hot.Address(): total})
		t.scan, primary, backup = t.sim, t.sim, t.sim
		t.tank.Fund = func(_ context.Context, a string, v *big.Int) error { t.sim.Fund(a, v); return nil }
		t.startBal = new(big.Int).Set(total)
	case "anvil":
		url := env(s.Anvil.RPC, "CEG_CHAOS_ANVIL_RPC")
		if url == "" {
			url = "http://127.0.0.1:8545"
		}
		t.rpc = chain.NewRPC(url, 10*time.Second)
		t.scan = t.rpc
		fund := new(big.Int).Add(total, new(big.Int).SetUint64(c.GasReserve))
		if err := t.rpc.SetBalance(ctx, hot.Address(), fund); err != nil {
			return nil, fmt.Errorf("anvil at %s: %w", url, err)
		}
		t.startBal = fund
		t.tank.Fund = func(context.Context, string, *big.Int) error { return nil } // fees are prefunded on anvil
		if t.startBlock, err = t.rpc.BlockNumber(ctx); err != nil {
			return nil, err
		}
		primary = t.rpc
		if api := env(s.Anvil.Toxiproxy, "CEG_CHAOS_TOXIPROXY"); api != "" {
			t.tox, t.toxName = &faults.Toxiproxy{API: api}, "custody-chaos-rpc"
			listen, up, purl := s.Anvil.ProxyListen, s.Anvil.ProxyUpstream, s.Anvil.ProxyURL
			if listen == "" {
				listen = "0.0.0.0:18545"
			}
			if up == "" {
				up = "anvil:8545"
			}
			if purl == "" {
				purl = "http://127.0.0.1:18545"
			}
			if err := t.tox.Ensure(ctx, t.toxName, listen, env(up, "CEG_CHAOS_PROXY_UPSTREAM")); err != nil {
				return nil, err
			}
			primary = chain.NewRPC(env(purl, "CEG_CHAOS_PROXY_URL"), 10*time.Second)
		}
		b := env(s.Anvil.BackupRPC, "CEG_CHAOS_ANVIL_BACKUP_RPC")
		if b == "" {
			b = url
		}
		backup = chain.NewRPC(b, 10*time.Second)
	}
	t.pool = chain.NewPool(
		chain.Endpoint{Name: "primary", C: &faults.Chain{Chain: primary, RPC: t.sw["rpc_primary"], Broadcast: t.sw["broadcast"]}},
		chain.Endpoint{Name: "backup", C: &faults.Chain{Chain: backup, RPC: t.sw["rpc_backup"], Broadcast: t.sw["broadcast"]}},
	)
	t.pool.Timeout = max(s.DepTimeout, 2*time.Second)
	if s.Chain == "sim" {
		t.pool.Timeout = s.DepTimeout
	}
	levels, reject := map[string]string{}, map[string]bool{}
	for _, d := range s.Workload.Destinations {
		if d.KYT != "" {
			levels[strings.ToLower(d.Address)] = d.KYT
		}
		if d.TravelRule == "reject" {
			reject[strings.ToLower(d.Address)] = true
		}
	}
	for i := range c.Approvers {
		t.approvers = append(t.approvers, &faults.Approver{Approver: custody.NewKeyApprover(fmt.Sprintf("approver-%d", i+1)), S: t.sw["quorum"], Index: i, Count: &t.quorumDown})
	}
	t.svc, err = custody.New(ctx, custody.Config{
		Signer: &faults.Signer{Signer: hot, S: t.sw["hsm"]}, Chain: t.pool,
		KYT:        &faults.KYT{KYT: custody.MapKYT{Levels: levels}, S: t.sw["kyt"]},
		TravelRule: &faults.TravelRule{TravelRule: custody.MapTravelRule{Reject: reject}, S: t.sw["travel_rule"]},
		Approvers:  t.approvers, Quorum: c.Quorum,
		Gas:      &faults.Gas{GasStation: t.tank, S: t.sw["gas"]},
		Audit:    &faults.Audit{Audit: t.audit, S: t.sw["audit"]},
		PerTxMax: c.PerTxMax, WindowMax: c.WindowMax, TravelRuleThreshold: c.TravelRuleThreshold,
		Confirmations: c.Confirmations, ReorgWatch: c.ReorgWatch, Accounts: c.Accounts, DepTimeout: s.DepTimeout, Unsafe: c.Unsafe,
	})
	if err != nil {
		return nil, err
	}
	t.svc.Hook = func(a custody.Alert) {
		t.mu.Lock()
		t.alerts = append(t.alerts, AlertRecord{Step: t.step, Code: a.Code, Message: a.Message})
		t.mu.Unlock()
	}
	return t, nil
}

func (t *custodyTarget) rpcSwitches(f Fault) []string {
	switch f.Endpoints {
	case "all":
		return []string{"rpc_primary", "rpc_backup"}
	case "backup":
		return []string{"rpc_backup"}
	}
	return []string{"rpc_primary"}
}

func (t *custodyTarget) Apply(ctx context.Context, f Fault, step int) error {
	switch f.Type {
	case "rpc_unavailable":
		for _, n := range t.rpcSwitches(f) {
			if n == "rpc_primary" && t.tox != nil {
				t.events["toxiproxy_faults"]++
				if err := t.tox.Apply(ctx, t.toxName, f.spec()); err != nil {
					return err
				}
				continue
			}
			t.sw[n].Set(f.spec())
		}
	case "hsm_unavailable":
		t.sw["hsm"].Set(f.spec())
	case "quorum_unavailable":
		t.quorumDown = f.Count
		t.sw["quorum"].Set(f.spec())
	case "broadcast_timeout":
		t.sw["broadcast"].Set(f.spec())
	case "kyt_timeout":
		t.sw["kyt"].Set(f.spec())
	case "travel_rule_unavailable":
		t.sw["travel_rule"].Set(f.spec())
	case "gas_station_depleted":
		t.sw["gas"].Set(f.spec())
	case "audit_unavailable":
		t.sw["audit"].Set(f.spec())
	case "chain_reorg":
		if t.sim != nil {
			if step == f.At {
				before := t.sim.Reorged
				t.sim.Reorg(f.Depth)
				t.events["reorgs"]++
				t.events["reorged_txs"] += t.sim.Reorged - before
			}
			return nil
		}
		if step == f.At-f.Depth {
			id, err := t.rpc.Snapshot(ctx)
			t.snapshot = id
			return err
		}
		if step == f.At {
			t.events["reorgs"]++
			return t.rpc.Revert(ctx, t.snapshot)
		}
	}
	return nil
}

func (t *custodyTarget) Clear(ctx context.Context, f Fault, _ int) error {
	switch f.Type {
	case "rpc_unavailable":
		for _, n := range t.rpcSwitches(f) {
			if n == "rpc_primary" && t.tox != nil {
				if err := t.tox.Clear(ctx, t.toxName); err != nil {
					return err
				}
				continue
			}
			t.sw[n].Clear()
		}
	case "quorum_unavailable":
		t.quorumDown = 0
		t.sw["quorum"].Clear()
	case "hsm_unavailable":
		t.sw["hsm"].Clear()
	case "broadcast_timeout":
		t.sw["broadcast"].Clear()
	case "kyt_timeout":
		t.sw["kyt"].Clear()
	case "travel_rule_unavailable":
		t.sw["travel_rule"].Clear()
	case "gas_station_depleted":
		t.sw["gas"].Clear()
	case "audit_unavailable":
		t.sw["audit"].Clear()
	}
	return nil
}

func (t *custodyTarget) Submit(ctx context.Context, r Req) (bool, error) {
	t.mu.Lock()
	if _, ok := t.requests[r.ID]; !ok {
		t.requests[r.ID] = r
		t.reqOrder = append(t.reqOrder, r.ID)
	}
	t.mu.Unlock()
	_, err := t.svc.Submit(ctx, custody.Request{ID: r.ID, Account: r.Account, To: r.To, Amount: r.Amount})
	if errors.Is(err, custody.ErrUnavailable) {
		return false, nil
	}
	return err == nil, err
}

func (t *custodyTarget) Tick(ctx context.Context, step int) error {
	t.mu.Lock()
	t.step = step
	t.mu.Unlock()
	t.svc.Process(ctx)
	if t.sim != nil {
		t.sim.Mine()
		return nil
	}
	// anvil mines on its own block time: wait for the next block.
	last, err := t.rpc.BlockNumber(ctx)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		if n, err := t.rpc.BlockNumber(ctx); err == nil && n > last {
			return nil
		}
	}
	return t.rpc.Mine(ctx)
}

func (t *custodyTarget) head(ctx context.Context) (uint64, error) {
	if t.sim != nil {
		return t.sim.BlockNumber(ctx)
	}
	return t.rpc.BlockNumber(ctx)
}

func (t *custodyTarget) Drained(ctx context.Context) (bool, error) {
	h, err := t.head(ctx)
	if err != nil {
		return false, err
	}
	return len(t.svc.InFlight()) == 0 && t.svc.Settled(h), nil
}

func (t *custodyTarget) Observe(ctx context.Context) (*invariants.Observation, *Metrics, error) {
	c := t.s.Custody
	o := &invariants.Observation{Target: "custody/" + t.s.Chain, Policy: invariants.Policy{
		PerTxMax: fmt.Sprint(c.PerTxMax), WindowMax: fmt.Sprint(c.WindowMax), TravelRuleThreshold: fmt.Sprint(c.TravelRuleThreshold),
		Quorum: c.Quorum, Confirmations: c.Confirmations, KYTRequired: true, TravelRule: true}}
	for _, id := range t.reqOrder {
		r := t.requests[id]
		o.Requests = append(o.Requests, invariants.Request{ID: r.ID, Account: r.Account, To: r.To, Amount: fmt.Sprint(r.Amount)})
	}
	m := &Metrics{ChainEvents: t.events}
	byHash := map[string]string{}
	for _, w := range t.svc.Withdrawals() {
		valid := map[string]bool{}
		d := custody.ApprovalDigest(w.ID, w.Account, w.To, w.Amount)
		for _, a := range w.Approvals {
			for _, ap := range t.approvers {
				if ap.ID() == a.Approver && ed25519.Verify(ap.PublicKey(), d, a.Sig) {
					valid[a.Approver] = true
				}
			}
		}
		o.Intents = append(o.Intents, invariants.Intent{ID: w.ID, Account: w.Account, To: w.To, Amount: fmt.Sprint(w.Amount), Status: string(w.Status),
			Reason: w.Reason, Authorized: len(valid) >= c.Quorum, AuthDetail: fmt.Sprintf("%d/%d valid approvals", len(valid), c.Quorum),
			KYT: w.KYT, TravelRule: w.TravelRule, TxHashes: w.TxHashes})
		for _, h := range w.TxHashes {
			byHash[strings.ToLower(h)] = w.ID
		}
		m.Intents++
		switch w.Status {
		case custody.Confirmed:
			m.Completed++
		case custody.Rejected:
			m.Rejected++
		case custody.Held:
			m.Held++
		}
	}
	head, err := t.head(ctx)
	if err != nil {
		return nil, nil, err
	}
	from := uint64(0)
	if t.rpc != nil {
		from = t.startBlock + 1
	}
	trs, err := t.scan.Transfers(ctx, from, []string{t.hot})
	if err != nil {
		return nil, nil, err
	}
	for _, tr := range trs {
		o.Transfers = append(o.Transfers, invariants.Transfer{Hash: tr.Hash, To: tr.To, Amount: tr.Value.String(), Fee: tr.Fee.String(), Block: tr.Block,
			Confirmations: head - tr.Block + 1, IntentID: byHash[strings.ToLower(tr.Hash)]})
	}
	ev := t.audit.Events()
	o.Audit.Verified = true
	if err := custody.VerifyChain(ev); err != nil {
		o.Audit.Verified, o.Audit.Error = false, err.Error()
	}
	for _, e := range ev {
		o.Audit.Events = append(o.Audit.Events, invariants.AuditEvent{Seq: e.Seq, Type: e.Type, IntentID: e.IntentID, TxHash: e.TxHash})
	}
	o.Ledger.Debited = map[string]string{}
	for a, v := range t.svc.Debited() {
		o.Ledger.Debited[a] = fmt.Sprint(v)
	}
	o.Ledger.InFlight = t.svc.InFlight()
	var bal *big.Int
	if t.sim != nil {
		bal, err = t.sim.Balance(ctx, t.hot)
		o.Ledger.ChainTopUps = t.tank.Funded().String()
	} else {
		bal, err = t.rpc.Balance(ctx, t.hot)
		o.Ledger.ChainTopUps = "0"
	}
	if err != nil {
		return nil, nil, err
	}
	o.Ledger.ChainDelta = new(big.Int).Sub(bal, t.startBal).String()
	m.ChainEvents["rpc_failovers"] = t.pool.Failovers
	return o, m, nil
}

func (t *custodyTarget) Alerts() []AlertRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]AlertRecord(nil), t.alerts...)
}

func (t *custodyTarget) FaultHits() map[string]int {
	out := map[string]int{}
	for n, s := range t.sw {
		if c := s.Count(); c > 0 {
			out[n] = c
		}
	}
	return out
}

func (t *custodyTarget) Close() {
	if t.tox != nil {
		_ = t.tox.Delete(context.Background(), t.toxName)
	}
}

func (t *custodyTarget) Begin(step int) {
	t.mu.Lock()
	t.step = step
	t.mu.Unlock()
}

// hotWallet is a key derived from the scenario (reproducible) or, with custody.hsm, a PKCS#11 key.
func hotWallet(s *Scenario) (signer.Signer, error) {
	h := s.Custody.HSM
	if h == nil {
		seed := sha256.Sum256([]byte(fmt.Sprintf("custody-chaos hot wallet %s %d", s.Name, s.Seed)))
		return signer.NewLocal(hex.EncodeToString(seed[:]))
	}
	cfg := signer.Config{Kind: "pkcs11", Module: h.Module, TokenLabel: h.TokenLabel, PINEnv: h.PINEnv, KeyLabel: h.KeyLabel}
	sg, err := signer.Open(cfg)
	if err != nil && h.Generate {
		if gerr := signer.GenerateKeyPair(h.Module, h.TokenLabel, os.Getenv(h.PINEnv), h.KeyLabel); gerr != nil {
			return nil, fmt.Errorf("hsm: %v; generate: %w", err, gerr)
		}
		sg, err = signer.Open(cfg)
	}
	return sg, err
}
