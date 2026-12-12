// Package mock is a local x402 world for tests, demos and chaos experiments: a facilitator that
// really verifies exact-EVM EIP-3009 payments (signature recovery, payee, amount, validity
// window, single-use nonces, payer balances) and a paywalled resource server that speaks x402 v2
// (or v1). Nothing touches a chain; settlement returns a deterministic pseudo transaction hash.
package mock

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/x402"
)

// Facilitator verifies and settles payments in memory.
type Facilitator struct {
	mu       sync.Mutex
	used     map[string]bool     // asset|from|nonce
	balances map[string]*big.Int // asset|holder; nil map entry = unlimited
	Settled  []x402.SettlementResponse
	// Transfers records every settled authorization (for reconciliation checks).
	Transfers []Transfer
	Now       func() time.Time
	// FailSettle makes every settlement fail with this reason (fault injection).
	FailSettle string
}

// NewFacilitator returns a facilitator with unlimited payer balances.
func NewFacilitator() *Facilitator {
	return &Facilitator{used: map[string]bool{}, balances: map[string]*big.Int{}, Now: time.Now}
}

// SetBalance gives holder a token balance (atomic units); unset holders have unlimited funds.
func (f *Facilitator) SetBalance(asset, holder string, amount *big.Int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.balances[strings.ToLower(asset)+"|"+strings.ToLower(holder)] = new(big.Int).Set(amount)
}

// Balance returns holder's tracked balance (nil if untracked).
func (f *Facilitator) Balance(asset, holder string) *big.Int {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.balances[strings.ToLower(asset)+"|"+strings.ToLower(holder)]
	if b == nil {
		return nil
	}
	return new(big.Int).Set(b)
}

func (f *Facilitator) check(p x402.PaymentPayload, r x402.PaymentRequirements) (*evm.Authorization, string, string) {
	if p.X402Version != 2 && p.X402Version != 1 {
		return nil, x402.ErrInvalidVersion, "x402Version"
	}
	if p.Accepted.Scheme != x402.SchemeExact || r.Scheme != x402.SchemeExact {
		return nil, x402.ErrUnsupportedScheme, "only exact is supported"
	}
	if p.Accepted.Network != r.Network {
		return nil, x402.ErrInvalidNetwork, "network differs from the requirements"
	}
	var ex x402.ExactEVMPayload
	if err := json.Unmarshal(p.Payload, &ex); err != nil {
		return nil, x402.ErrInvalidPayload, err.Error()
	}
	a := ex.Authorization
	dom, err := r.Domain()
	if err != nil {
		return nil, x402.ErrInvalidPaymentRequirement, err.Error()
	}
	dg, err := evm.AuthorizationDigest(dom, evm.TransferWithAuthorization, a)
	if err != nil {
		return nil, x402.ErrInvalidPayload, err.Error()
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(ex.Signature, "0x"))
	if err != nil {
		return nil, x402.ErrSignature, "signature is not hex"
	}
	signer, err := evm.RecoverAddress(dg, sig)
	if err != nil || !evm.SameAddress(signer, a.From) {
		return nil, x402.ErrSignature, "signature does not match authorization.from"
	}
	if !evm.SameAddress(a.To, r.PayTo) {
		return nil, x402.ErrRecipientMismatch, "authorization.to is not payTo"
	}
	if a.Value != r.Amount {
		return nil, x402.ErrValueMismatch, "authorization.value is not the required amount"
	}
	now := f.Now().Unix()
	after, _ := strconv.ParseInt(a.ValidAfter, 10, 64)
	before, _ := strconv.ParseInt(a.ValidBefore, 10, 64)
	if now < after {
		return nil, x402.ErrValidAfter, "authorization not yet valid"
	}
	if now >= before {
		return nil, x402.ErrValidBefore, "authorization expired"
	}
	if b := f.balances[strings.ToLower(r.Asset)+"|"+strings.ToLower(a.From)]; b != nil && b.Cmp(evm.MustUint(a.Value)) < 0 {
		return nil, x402.ErrInsufficientFunds, "payer balance too low"
	}
	if f.used[strings.ToLower(r.Asset)+"|"+strings.ToLower(a.From)+"|"+a.Nonce] {
		return nil, x402.ErrInvalidTransactionState, "authorization nonce already used"
	}
	return &a, "", ""
}

// Verify checks a payment without settling it.
func (f *Facilitator) Verify(p x402.PaymentPayload, r x402.PaymentRequirements) x402.VerifyResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, reason, msg := f.check(p, r)
	if a == nil {
		return x402.VerifyResponse{IsValid: false, InvalidReason: reason, InvalidMessage: msg}
	}
	return x402.VerifyResponse{IsValid: true, Payer: a.From}
}

// Settle verifies and executes a payment: the nonce is burnt and balances move.
func (f *Facilitator) Settle(p x402.PaymentPayload, r x402.PaymentRequirements) x402.SettlementResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, reason, msg := f.check(p, r)
	if a == nil {
		return x402.SettlementResponse{Success: false, ErrorReason: reason, ErrorMessage: msg, Network: r.Network}
	}
	if f.FailSettle != "" {
		return x402.SettlementResponse{Success: false, ErrorReason: f.FailSettle, Payer: a.From, Network: r.Network}
	}
	asset := strings.ToLower(r.Asset)
	f.used[asset+"|"+strings.ToLower(a.From)+"|"+a.Nonce] = true
	v := evm.MustUint(a.Value)
	if b := f.balances[asset+"|"+strings.ToLower(a.From)]; b != nil {
		b.Sub(b, v)
		to := asset + "|" + strings.ToLower(a.To)
		if f.balances[to] == nil {
			f.balances[to] = new(big.Int)
		}
		f.balances[to].Add(f.balances[to], v)
	}
	tx := "0x" + hex.EncodeToString(evm.Keccak256([]byte(asset+a.From+a.Nonce)))
	s := x402.SettlementResponse{Success: true, Payer: a.From, Transaction: tx, Network: r.Network, Amount: a.Value}
	f.Settled = append(f.Settled, s)
	f.Transfers = append(f.Transfers, Transfer{Tx: tx, Asset: asset, From: a.From, To: a.To, Value: a.Value, Nonce: a.Nonce})
	return s
}

// Transfer is one settled authorization.
type Transfer struct {
	Tx, Asset, From, To, Value, Nonce string
}

// AuthorizationUsed implements the gateway's reconciliation check (authorizationState).
func (f *Facilitator) AuthorizationUsed(_ context.Context, _, asset, authorizer, nonce string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.used[strings.ToLower(asset)+"|"+strings.ToLower(authorizer)+"|"+nonce], nil
}

// Ledger returns a copy of the settled transfers.
func (f *Facilitator) Ledger() []Transfer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Transfer(nil), f.Transfers...)
}

// Handler serves POST /verify, POST /settle and GET /supported.
func (f *Facilitator) Handler() http.Handler {
	mux := http.NewServeMux()
	body := func(w http.ResponseWriter, r *http.Request) (*x402.FacilitatorRequest, bool) {
		var fr x402.FacilitatorRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&fr); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return nil, false
		}
		return &fr, true
	}
	mux.HandleFunc("POST /verify", func(w http.ResponseWriter, r *http.Request) {
		if fr, ok := body(w, r); ok {
			writeJSON(w, 200, f.Verify(fr.PaymentPayload, fr.PaymentRequirements))
		}
	})
	mux.HandleFunc("POST /settle", func(w http.ResponseWriter, r *http.Request) {
		if fr, ok := body(w, r); ok {
			writeJSON(w, 200, f.Settle(fr.PaymentPayload, fr.PaymentRequirements))
		}
	})
	mux.HandleFunc("GET /supported", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"kinds": []map[string]any{{"x402Version": 2, "scheme": "exact", "network": "eip155:84532"},
			{"x402Version": 2, "scheme": "exact", "network": "eip155:8453"}}, "extensions": []string{}, "signers": map[string]any{}})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// Route is one paid resource.
type Route struct {
	Path        string
	Accepts     []x402.PaymentRequirements
	Description string
	Body        string // returned once paid
	// V1 serves the x402 v1 wire format (body requirements, X-PAYMENT).
	V1 bool
}

// Resource is a paywalled HTTP server backed by a facilitator.
type Resource struct {
	F      *Facilitator
	Routes map[string]*Route
	// BaseURL is used for resource URLs in challenges.
	BaseURL string
}

// USDC returns Base Sepolia USDC requirements for amount (atomic) to payTo.
func USDC(amount, payTo string) x402.PaymentRequirements {
	return x402.PaymentRequirements{Scheme: "exact", Network: "eip155:84532", Amount: amount, Asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
		PayTo: payTo, MaxTimeoutSeconds: 120, Extra: map[string]any{"name": "USDC", "version": "2"}}
}

func (s *Resource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := s.Routes[r.URL.Path]
	if rt == nil {
		http.NotFound(w, r)
		return
	}
	pr := x402.PaymentRequired{X402Version: 2, Resource: &x402.ResourceInfo{URL: s.BaseURL + rt.Path, Description: rt.Description, MimeType: "application/json"},
		Accepts: rt.Accepts}
	header := r.Header.Get(x402.HeaderPaymentSignature)
	if rt.V1 {
		header = r.Header.Get(x402.HeaderXPayment)
	}
	if header == "" {
		s.challenge(w, rt, pr, "payment required")
		return
	}
	var p x402.PaymentPayload
	if rt.V1 {
		var v1 struct {
			X402Version int             `json:"x402Version"`
			Scheme      string          `json:"scheme"`
			Network     string          `json:"network"`
			Payload     json.RawMessage `json:"payload"`
		}
		if err := x402.Decode(header, &v1); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		net := v1.Network
		if !strings.Contains(net, ":") {
			for _, a := range rt.Accepts {
				if x402.V1NetworkName(a.Network) == v1.Network {
					net = a.Network
				}
			}
		}
		p = x402.PaymentPayload{X402Version: 1, Accepted: x402.PaymentRequirements{Scheme: v1.Scheme, Network: net}, Payload: v1.Payload}
	} else if err := x402.Decode(header, &p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req *x402.PaymentRequirements
	for i := range rt.Accepts {
		if rt.Accepts[i].Network == p.Accepted.Network && rt.Accepts[i].Scheme == p.Accepted.Scheme {
			req = &rt.Accepts[i]
		}
	}
	if req == nil {
		s.challenge(w, rt, pr, x402.ErrInvalidNetwork)
		return
	}
	if !rt.V1 && (p.Accepted.Amount != req.Amount || !evm.SameAddress(p.Accepted.PayTo, req.PayTo) || !evm.SameAddress(p.Accepted.Asset, req.Asset)) {
		s.challenge(w, rt, pr, x402.ErrInvalidPaymentRequirement)
		return
	}
	if v := s.F.Verify(p, *req); !v.IsValid {
		s.challenge(w, rt, pr, v.InvalidReason)
		return
	}
	st := s.F.Settle(p, *req)
	enc, _ := x402.Encode(st)
	name := x402.HeaderPaymentResponse
	if rt.V1 {
		name = x402.HeaderXPaymentResponse
	}
	w.Header().Set(name, enc)
	if !st.Success {
		s.challenge(w, rt, pr, st.ErrorReason)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, rt.Body)
}

func (s *Resource) challenge(w http.ResponseWriter, rt *Route, pr x402.PaymentRequired, reason string) {
	pr.Error = reason
	w.Header().Set("Content-Type", "application/json")
	if rt.V1 {
		accepts := make([]map[string]any, 0, len(pr.Accepts))
		for _, a := range pr.Accepts {
			accepts = append(accepts, map[string]any{"scheme": a.Scheme, "network": x402.V1NetworkName(a.Network), "maxAmountRequired": a.Amount,
				"resource": pr.Resource.URL, "description": pr.Resource.Description, "mimeType": "application/json", "payTo": a.PayTo,
				"maxTimeoutSeconds": a.MaxTimeoutSeconds, "asset": a.Asset, "extra": a.Extra})
		}
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"x402Version": 1, "error": reason, "accepts": accepts})
		return
	}
	enc, _ := x402.Encode(pr)
	w.Header().Set(x402.HeaderPaymentRequired, enc)
	w.Header().Set("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE")
	writeJSON(w, http.StatusPaymentRequired, map[string]string{"error": reason})
}
