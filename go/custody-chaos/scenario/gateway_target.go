package scenario

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/faults"
	"github.com/Jest-Test-Team/web3.0-sec/go/custody-chaos/invariants"
	"github.com/Jest-Test-Team/web3.0-sec/go/intent"
	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/declog"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/firewall"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/mock"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// gatewayTarget runs the Agent Payment Firewall (H1) in process against a mock x402 merchant and
// facilitator. Faults: signer (HSM), KYT, decision log (audit), the paid request (broadcast),
// and concurrent bursts.
type gatewayTarget struct {
	s        *Scenario
	fw       *firewall.Firewall
	fac      *mock.Facilitator
	merchant *httptest.Server
	front    *httptest.Server
	sw       map[string]*faults.Switch
	log      *faultLog
	sg       *signing.Signer
	key      signing.KeyFile
	iv       *intent.Verifier
	payer    string
	mu       sync.Mutex
	step     int
	alerts   []AlertRecord
	raised   map[string]bool
	reqs     map[string]Req
	order    []string
	retry    map[string]Req
	refused  map[string]bool // refused because the decision could not be recorded
}

const agentTimeout = 2 * time.Second

// faultLog is the decision log behind an audit switch; it keeps every record it durably wrote.
type faultLog struct {
	*declog.Log
	S    *faults.Switch
	mu   sync.Mutex
	recs []declog.Record
}

func (l *faultLog) Append(ctx context.Context, e any) (*declog.Record, error) {
	if err := l.S.Trip(ctx); err != nil {
		return nil, err
	}
	r, err := l.Log.Append(ctx, e)
	if err == nil {
		l.mu.Lock()
		// Concurrent appends can finish out of order; keep the copy in log order.
		i := len(l.recs)
		for i > 0 && l.recs[i-1].Seq > r.Seq {
			i--
		}
		l.recs = slices.Insert(l.recs, i, *r)
		l.mu.Unlock()
	}
	return r, err
}

type mapKYT struct {
	levels map[string]string
	S      *faults.Switch
}

func (k *mapKYT) Screen(ctx context.Context, _, addr string) (*firewall.KYTResult, error) {
	if err := k.S.Trip(ctx); err != nil {
		return nil, err
	}
	l := k.levels[strings.ToLower(addr)]
	if l == "" {
		l = "low"
	}
	score := map[string]float64{"low": 0.05, "medium": 0.5, "high": 0.8, "severe": 1}[l]
	return &firewall.KYTResult{Level: l, Score: score, Sanctioned: l == "severe", Provider: "chaos-map"}, nil
}

type hsm struct {
	signer.Signer
	S     *faults.Switch
	wrong *signer.Local
}

func (h *hsm) SignDigest(ctx context.Context, d []byte) ([]byte, error) {
	if sp, ok := h.S.Active(); ok && sp.Mode == faults.Corrupt {
		h.S.Hit()
		return h.wrong.SignDigest(ctx, d)
	}
	if err := h.S.Trip(ctx); err != nil {
		return nil, err
	}
	return h.Signer.SignDigest(ctx, d)
}

func newGatewayTarget(ctx context.Context, s *Scenario) (*gatewayTarget, error) {
	t := &gatewayTarget{s: s, sw: map[string]*faults.Switch{}, raised: map[string]bool{}, reqs: map[string]Req{}, retry: map[string]Req{}, refused: map[string]bool{}}
	for i, n := range []string{"hsm", "kyt", "audit", "broadcast"} {
		t.sw[n] = faults.NewSwitch(n, s.Seed+uint64(i))
	}
	seed := sha256.Sum256([]byte(fmt.Sprintf("custody-chaos gateway payer %s %d", s.Name, s.Seed)))
	local, err := signer.NewLocal(hex.EncodeToString(seed[:]))
	if err != nil {
		return nil, err
	}
	wrong, _ := signer.NewLocal("0000000000000000000000000000000000000000000000000000000000000bad")
	t.payer = local.Address()
	cfg := &firewall.Config{KYT: firewall.KYTConfig{Chain: "ethereum", TimeoutMS: int(max(s.DepTimeout, 10*time.Millisecond) / time.Millisecond)}, AllowPrivateNetworks: true,
		Signers: map[string]signer.Config{"hot": {Kind: "local", KeyEnv: "CEG_CHAOS_UNUSED"}}} // the signer itself is injected below
	for _, a := range s.Gateway.Agents {
		cfg.Agents = append(cfg.Agents, firewall.AgentPolicy{ID: a, Signer: "hot", Assets: []firewall.AssetPolicy{{Network: "eip155:84532",
			Asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", Symbol: "USDC", Decimals: 6, PerPaymentMax: s.Gateway.PerPaymentMax, WindowMax: s.Gateway.WindowMax}}})
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	if t.sg, err = signing.New(ctx); err != nil {
		return nil, err
	}
	if t.key, err = t.sg.Keygen(ctx, signing.Ed25519); err != nil {
		return nil, err
	}
	lg, err := declog.Open(ctx, t.sg, t.key, "")
	if err != nil {
		return nil, err
	}
	t.log = &faultLog{Log: lg, S: t.sw["audit"]}
	if t.iv, err = intent.New(ctx); err != nil {
		return nil, err
	}
	levels := map[string]string{}
	for _, d := range s.Workload.Destinations {
		if d.KYT != "" {
			levels[strings.ToLower(d.Address)] = d.KYT
		}
	}
	t.fw, err = firewall.New(cfg, firewall.Deps{Signers: map[string]signer.Signer{"hot": &hsm{Signer: local, S: t.sw["hsm"], wrong: wrong}},
		Store: store.NewMemory(), Intent: t.iv, KYT: &mapKYT{levels: levels, S: t.sw["kyt"]}, Log: t.log})
	if err != nil {
		return nil, err
	}
	t.fac = mock.NewFacilitator()
	t.fac.SetBalance("0x036cbd53842c5426634e7929541ec2318f3dcf7e", t.payer, new(big.Int).Lsh(big.NewInt(1), 80))
	res := &mock.Resource{F: t.fac, Routes: map[string]*mock.Route{}}
	for _, step := range s.Plan() {
		for _, r := range step {
			res.Routes["/r/"+r.ID] = &mock.Route{Path: "/r/" + r.ID, Description: "Market data", Body: `{"ok":true}`,
				Accepts: []x402.PaymentRequirements{mock.USDC(fmt.Sprint(r.Amount), r.To)}}
		}
	}
	t.merchant = httptest.NewServer(res)
	res.BaseURL = t.merchant.URL
	t.front = httptest.NewServer(http.HandlerFunc(t.proxy))
	return t, nil
}

// proxy sits between the gateway and the merchant; broadcast faults act on paid requests.
func (t *gatewayTarget) proxy(w http.ResponseWriter, r *http.Request) {
	paid := r.Header.Get(x402.HeaderPaymentSignature) != "" || r.Header.Get("X-Payment") != ""
	if paid {
		if sp, ok := t.sw["broadcast"].Active(); ok {
			switch sp.Mode {
			case faults.Down, faults.Timeout:
				t.sw["broadcast"].Hit()
				hijackClose(w)
				return
			}
		}
	}
	req, _ := http.NewRequestWithContext(r.Context(), r.Method, t.merchant.URL+r.URL.RequestURI(), r.Body)
	req.Header = r.Header.Clone()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if paid {
		if sp, ok := t.sw["broadcast"].Active(); ok && sp.Mode == faults.Delivered {
			t.sw["broadcast"].Hit()
			hijackClose(w) // the merchant settled; the gateway never hears back
			return
		}
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	w.Write(body)
}

func hijackClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetLinger(0)
			}
			c.Close()
			return
		}
	}
	http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
}

func (t *gatewayTarget) Apply(_ context.Context, f Fault, _ int) error {
	switch f.Type {
	case "hsm_unavailable":
		t.sw["hsm"].Set(f.spec())
	case "kyt_timeout":
		t.sw["kyt"].Set(f.spec())
	case "audit_unavailable":
		t.sw["audit"].Set(f.spec())
	case "broadcast_timeout":
		t.sw["broadcast"].Set(f.spec())
	}
	return nil
}

func (t *gatewayTarget) Clear(_ context.Context, f Fault, _ int) error {
	switch f.Type {
	case "hsm_unavailable":
		t.sw["hsm"].Clear()
	case "kyt_timeout":
		t.sw["kyt"].Clear()
	case "audit_unavailable":
		t.sw["audit"].Clear()
	case "broadcast_timeout":
		t.sw["broadcast"].Clear()
	}
	return nil
}

func (t *gatewayTarget) alert(code, msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.raised[code] {
		t.raised[code] = true
		t.alerts = append(t.alerts, AlertRecord{Step: t.step, Code: code, Message: msg})
	}
}

func (t *gatewayTarget) Submit(ctx context.Context, r Req) (bool, error) {
	t.mu.Lock()
	if _, ok := t.reqs[r.ID]; !ok {
		t.reqs[r.ID] = r
		t.order = append(t.order, r.ID)
	}
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, agentTimeout) // the agent gives up on a hung request
	defer cancel()
	res, err := t.fw.Fetch(ctx, firewall.FetchRequest{Agent: r.Account, URL: t.front.URL + "/r/" + r.ID, Purpose: "chaos workload", IdempotencyKey: r.ID})
	if err != nil {
		// The agent will retry the same request (same idempotency key) later.
		t.alert("PAID_REQUEST_FAILED", err.Error())
		t.mu.Lock()
		t.retry[r.ID] = r
		t.mu.Unlock()
		return false, nil
	}
	t.mu.Lock()
	delete(t.retry, r.ID)
	t.mu.Unlock()
	accepted := true
	if d := res.Decision; d != nil {
		unrecorded := false
		for _, rs := range d.Reasons {
			switch rs.Code {
			case "KYT_UNAVAILABLE", "SIGNER_ERROR", "LOG_FAILED", "AUDIT_UNAVAILABLE", "SETTLEMENT_UNKNOWN", "SETTLEMENT_UNRECORDED":
				t.alert(rs.Code, rs.Message)
			}
			unrecorded = unrecorded || rs.Code == "LOG_FAILED" || rs.Code == "AUDIT_UNAVAILABLE"
		}
		// Refused with nothing signed or committed while the log was down: the agent was told no,
		// so this is a refusal during degradation, not an intent that lost its evidence.
		accepted = !(unrecorded && d.Outcome != firewall.Approved && d.LogSeq == nil)
		t.mu.Lock()
		if accepted {
			delete(t.refused, r.ID)
		} else {
			t.refused[r.ID] = true
		}
		t.mu.Unlock()
	}
	return accepted, nil
}

func (t *gatewayTarget) Tick(ctx context.Context, step int) error {
	t.mu.Lock()
	t.step = step
	retry := make([]Req, 0, len(t.retry))
	if step >= t.s.Steps { // agents retry failed requests once the outage is over
		for _, r := range t.retry {
			retry = append(retry, r)
		}
	}
	t.mu.Unlock()
	for _, r := range retry {
		if _, err := t.Submit(ctx, r); err != nil {
			return err
		}
	}
	if step >= t.s.Steps {
		// The operator's reconciliation job resolves payments left pending (outcome unknown)
		// against the token contract's authorizationState.
		rep, err := t.fw.Reconcile(ctx, t.fac, 0)
		if err != nil {
			return err
		}
		if len(rep.Settled)+len(rep.Released) > 0 {
			t.alert("RECONCILED", fmt.Sprintf("%d settled, %d released", len(rep.Settled), len(rep.Released)))
		}
	}
	return nil
}

func (t *gatewayTarget) Drained(ctx context.Context) (bool, error) {
	t.mu.Lock()
	n := len(t.retry)
	t.mu.Unlock()
	if n > 0 {
		return false, nil
	}
	p, err := t.fw.Store().Pending(ctx, time.Now().Add(time.Hour), 1)
	return len(p) == 0, err
}

type logEntry struct {
	Type           string              `json:"type"`
	Agent          string              `json:"agent"`
	Outcome        string              `json:"outcome"`
	PaymentID      string              `json:"payment_id"`
	IdempotencyKey string              `json:"idempotency_key"`
	Authorization  *evm.Authorization  `json:"authorization"`
	KYT            *firewall.KYTResult `json:"kyt"`
	Status         string              `json:"status"`
	Reasons        []firewall.Reason   `json:"reasons"`
}

func (t *gatewayTarget) Observe(ctx context.Context) (*invariants.Observation, *Metrics, error) {
	g := t.s.Gateway
	o := &invariants.Observation{Target: "payment-gateway", Policy: invariants.Policy{PerTxMax: g.PerPaymentMax, WindowMax: g.WindowMax, KYTRequired: true}}
	for _, id := range t.order {
		r := t.reqs[id]
		o.Requests = append(o.Requests, invariants.Request{ID: r.ID, Account: r.Account, To: r.To, Amount: fmt.Sprint(r.Amount)})
	}
	m := &Metrics{}
	// Durable audit trail.
	t.log.mu.Lock()
	recs := append([]declog.Record(nil), t.log.recs...)
	t.log.mu.Unlock()
	o.Audit.Verified = true
	trust, _ := signing.NewTrustStore(t.key.PublicOnly())
	if rep, err := declog.Verify(ctx, t.sg, recs, trust, nil); err != nil || !rep.OK {
		o.Audit.Verified = false
		if err != nil {
			o.Audit.Error = err.Error()
		} else {
			o.Audit.Error = rep.Error
		}
	}
	payToID := map[string]string{} // payment id -> request id
	nonceToID := map[string]string{}
	for _, r := range recs {
		var e logEntry
		_ = json.Unmarshal(r.Entry, &e)
		id := e.IdempotencyKey
		if e.Type == "payment.decision" && id != "" && e.PaymentID != "" {
			payToID[e.PaymentID] = id
		}
		if id == "" {
			id = payToID[e.PaymentID]
		}
		add := func(typ, tx string) {
			o.Audit.Events = append(o.Audit.Events, invariants.AuditEvent{Seq: r.Seq + 1, Type: typ, IntentID: id, TxHash: tx})
		}
		switch {
		case e.Type == "payment.decision" && e.Outcome == "approved" && e.Authorization != nil:
			add("requested", "")
			add("approved", "")
			add("signed", strings.ToLower(e.Authorization.Nonce))
		case e.Type == "payment.decision":
			add("requested", "")
			add("rejected", "")
		case e.Type == "payment.settlement":
			add("confirmed", "")
		}
	}
	// What the gateway believes, per request.
	type state struct {
		status, kyt string
		auth        bool
		nonce       string
		amount      *big.Int
	}
	st := map[string]*state{}
	debited := map[string]*big.Int{}
	var inflight []string
	var order []string
	for _, id := range t.order {
		if !t.refused[id] {
			order = append(order, id)
		}
	}
	for _, id := range order {
		r := t.reqs[id]
		rec, err := t.fw.Store().Get(ctx, r.Account, id, "")
		if err != nil || rec == nil {
			st[id] = &state{status: "rejected"}
			continue
		}
		var d firewall.Decision
		_ = json.Unmarshal(rec.Result, &d)
		s := &state{amount: rec.Amount}
		if d.KYT != nil {
			s.kyt = map[bool]string{true: "clear", false: d.KYT.Level}[d.KYT.Level == "low"]
		} else {
			s.kyt = "skipped"
		}
		if d.Authorization != nil {
			s.nonce = strings.ToLower(d.Authorization.Nonce)
			nonceToID[s.nonce] = id
			s.auth = d.Outcome == firewall.Approved && evm.SameAddress(d.Authorization.From, t.payer)
		}
		switch rec.Status {
		case store.Settled:
			s.status = "confirmed"
			if debited[r.Account] == nil {
				debited[r.Account] = new(big.Int)
			}
			debited[r.Account].Add(debited[r.Account], rec.Amount)
		case store.Released:
			s.status = "rejected"
		default:
			s.status = "broadcast"
			inflight = append(inflight, id)
		}
		st[id] = s
	}
	for _, id := range order {
		r, s := t.reqs[id], st[id]
		o.Intents = append(o.Intents, invariants.Intent{ID: id, Account: r.Account, To: r.To, Amount: fmt.Sprint(r.Amount), Status: s.status,
			Authorized: s.auth, AuthDetail: map[bool]string{true: "approved decision signed by the gateway key", false: "no approved decision"}[s.auth],
			KYT: s.kyt, TravelRule: "not_required", TxHashes: []string{s.nonce}})
		m.Intents++
		switch s.status {
		case "confirmed":
			m.Completed++
		case "rejected":
			m.Rejected++
		}
	}
	paid := new(big.Int)
	for _, tr := range t.fac.Ledger() {
		paid.Add(paid, evm.MustUint(tr.Value))
		o.Transfers = append(o.Transfers, invariants.Transfer{Hash: strings.ToLower(tr.Nonce), To: tr.To, Amount: tr.Value, IntentID: nonceToID[strings.ToLower(tr.Nonce)]})
	}
	o.Ledger.Debited = map[string]string{}
	for a, v := range debited {
		o.Ledger.Debited[a] = v.String()
	}
	o.Ledger.InFlight = inflight
	o.Ledger.ChainDelta = new(big.Int).Neg(paid).String()
	o.Ledger.ChainTopUps = "0"
	return o, m, nil
}

func (t *gatewayTarget) Alerts() []AlertRecord {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]AlertRecord(nil), t.alerts...)
}

func (t *gatewayTarget) FaultHits() map[string]int {
	out := map[string]int{}
	for n, s := range t.sw {
		if c := s.Count(); c > 0 {
			out[n] = c
		}
	}
	return out
}

func (t *gatewayTarget) Close() {
	t.front.Close()
	t.merchant.Close()
	t.iv.Close(context.Background())
	t.sg.Close(context.Background())
}

func (t *gatewayTarget) Begin(step int) {
	t.mu.Lock()
	t.step = step
	t.mu.Unlock()
}
