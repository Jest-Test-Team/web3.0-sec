package firewall

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/declog"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/store"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// downLog is a decision log whose backend can be switched off.
type downLog struct {
	DecisionLog
	down atomic.Bool
}

func (l *downLog) Append(ctx context.Context, e any) (*declog.Record, error) {
	if l.down.Load() {
		return nil, errors.New("audit backend unavailable")
	}
	return l.DecisionLog.Append(ctx, e)
}

func TestNoSignedPaymentWithoutDecisionLog(t *testing.T) {
	e := newEnv(t, nil)
	l := &downLog{DecisionLog: e.fw.log}
	e.fw.log = l
	l.down.Store(true)
	d, err := e.fw.Evaluate(ctx, pay(merchant, "100000"))
	if err != nil {
		t.Fatal(err)
	}
	if d.Outcome != Denied || d.Header != "" || d.Value != "" || d.Authorization != nil || !strings.Contains(codes(d), "AUDIT_UNAVAILABLE") {
		t.Fatalf("approved without evidence: %s %+v", codes(d), d)
	}
	rec, _ := e.fw.Store().Get(ctx, "research-bot", "", d.PaymentID)
	if rec.Status != store.Released {
		t.Fatalf("budget still reserved: %s", rec.Status)
	}
	l.down.Store(false)
	if d, _ := e.fw.Evaluate(ctx, pay(merchant, "100000")); d.Outcome != Approved || d.LogSeq == nil {
		t.Fatalf("after recovery: %s", codes(d))
	}
}

func TestSettlementWaitsForTheLog(t *testing.T) {
	e := newEnv(t, nil)
	l := &downLog{DecisionLog: e.fw.log}
	e.fw.log = l
	d, _ := e.fw.Evaluate(ctx, pay(merchant, "100000"))
	l.down.Store(true)
	if err := e.fw.Settle(ctx, "research-bot", d.PaymentID, &x402.SettlementResponse{Success: true}, 200); !errors.Is(err, ErrUnrecorded) {
		t.Fatalf("settled without a record: %v", err)
	}
	if rec, _ := e.fw.Store().Get(ctx, "", "", d.PaymentID); rec.Status != store.Pending {
		t.Fatalf("status %s", rec.Status)
	}
	l.down.Store(false)
	if err := e.fw.Settle(ctx, "research-bot", d.PaymentID, &x402.SettlementResponse{Success: true}, 200); err != nil {
		t.Fatal(err)
	}
}

// The merchant settles, the connection drops before the gateway sees the response, and the
// agent retries the same request. The retry is refused (nonce used); the payment must not be
// refunded, and reconciliation must find it settled.
func TestAmbiguousPaymentIsReconciledNotRefunded(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowPrivateNetworks = true })
	f, res, _ := world(t, e)
	var drop atomic.Bool
	drop.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Payment-Signature") != "" && drop.Load() {
			res.ServeHTTP(httptest.NewRecorder(), r) // settles
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		res.ServeHTTP(w, r)
	}))
	defer srv.Close()
	req := FetchRequest{Agent: "research-bot", URL: srv.URL + "/report", IdempotencyKey: "k-ambiguous"}
	if _, err := e.fw.Fetch(ctx, req); err == nil {
		t.Fatal("expected a transport error")
	}
	drop.Store(false)
	r, err := e.fw.Fetch(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if r.Paid || !strings.Contains(codes(r.Decision), "SETTLEMENT_UNKNOWN") {
		t.Fatalf("%v %s", r.Paid, codes(r.Decision))
	}
	rec, _ := e.fw.Store().Get(ctx, "research-bot", "k-ambiguous", "")
	if rec.Status != store.Pending {
		t.Fatalf("refunded money that left: %s", rec.Status)
	}
	// A payment that was authorized but never presented, past its validity, is released.
	stale, _ := e.fw.Evaluate(ctx, pay(merchant, "100000"))
	e.fw.Now = func() time.Time { return t0.Add(2 * time.Hour) }
	rep, err := e.fw.Reconcile(ctx, f, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Settled) != 1 || rep.Settled[0] != rec.ID || len(rep.Released) != 1 || rep.Released[0] != stale.PaymentID {
		t.Fatalf("%+v", rep)
	}
	if len(f.Ledger()) != 1 {
		t.Fatalf("paid %d times", len(f.Ledger()))
	}
}

func TestAuthorizationCalldata(t *testing.T) {
	d, err := AuthorizationCalldata("0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F", "0x"+strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	// authorizationState(address,bytes32) = 0xe94a0102
	if len(d) != 68 || hex.EncodeToString(d[:4]) != "e94a0102" {
		t.Fatalf("%x", d)
	}
}
