// Package x402 implements the x402 v2 HTTP payment wire format (with v1 compatibility):
// PaymentRequired / PaymentPayload / SettlementResponse, base64 JSON headers, CAIP-2 networks,
// and the "exact" EVM scheme over EIP-3009 transferWithAuthorization.
package x402

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

// HTTP headers. v2 names first; X-PAYMENT and X-PAYMENT-RESPONSE are x402 v1.
const (
	HeaderPaymentRequired   = "PAYMENT-REQUIRED"
	HeaderPaymentSignature  = "PAYMENT-SIGNATURE"
	HeaderPaymentResponse   = "PAYMENT-RESPONSE"
	HeaderXPayment          = "X-PAYMENT"
	HeaderXPaymentResponse  = "X-PAYMENT-RESPONSE"
	SchemeExact             = "exact"
	TransferMethodEIP3009   = "eip3009"
	DefaultMaxTimeoutSecond = 60
)

// Error codes from the x402 v2 specification (section 9).
const (
	ErrInsufficientFunds         = "insufficient_funds"
	ErrValidAfter                = "invalid_exact_evm_payload_authorization_valid_after"
	ErrValidBefore               = "invalid_exact_evm_payload_authorization_valid_before"
	ErrValueMismatch             = "invalid_exact_evm_payload_authorization_value_mismatch"
	ErrSignature                 = "invalid_exact_evm_payload_signature"
	ErrRecipientMismatch         = "invalid_exact_evm_payload_recipient_mismatch"
	ErrInvalidNetwork            = "invalid_network"
	ErrInvalidPayload            = "invalid_payload"
	ErrInvalidPaymentRequirement = "invalid_payment_requirements"
	ErrInvalidScheme             = "invalid_scheme"
	ErrUnsupportedScheme         = "unsupported_scheme"
	ErrInvalidVersion            = "invalid_x402_version"
	ErrInvalidTransactionState   = "invalid_transaction_state"
	ErrUnexpectedVerify          = "unexpected_verify_error"
	ErrUnexpectedSettle          = "unexpected_settle_error"
	ErrSettlementPending         = "settlement_pending"
)

// ResourceInfo describes the paid resource.
type ResourceInfo struct {
	URL         string   `json:"url"`
	Description string   `json:"description,omitempty"`
	MimeType    string   `json:"mimeType,omitempty"`
	ServiceName string   `json:"serviceName,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	IconURL     string   `json:"iconUrl,omitempty"`
}

// PaymentRequirements is one acceptable way to pay. Amount is in the asset's atomic units.
type PaymentRequirements struct {
	Scheme            string         `json:"scheme"`
	Network           string         `json:"network"`
	Amount            string         `json:"amount"`
	Asset             string         `json:"asset"`
	PayTo             string         `json:"payTo"`
	MaxTimeoutSeconds int64          `json:"maxTimeoutSeconds"`
	Extra             map[string]any `json:"extra,omitempty"`
}

// PaymentRequired is the server's 402 challenge.
type PaymentRequired struct {
	X402Version int                   `json:"x402Version"`
	Error       string                `json:"error,omitempty"`
	Resource    *ResourceInfo         `json:"resource,omitempty"`
	Accepts     []PaymentRequirements `json:"accepts"`
	Extensions  map[string]any        `json:"extensions,omitempty"`
}

// PaymentPayload is the client's payment, sent in PAYMENT-SIGNATURE.
type PaymentPayload struct {
	X402Version int                 `json:"x402Version"`
	Resource    *ResourceInfo       `json:"resource,omitempty"`
	Accepted    PaymentRequirements `json:"accepted"`
	Payload     json.RawMessage     `json:"payload"`
	Extensions  map[string]any      `json:"extensions,omitempty"`
}

// ExactEVMPayload is the "exact" scheme payload for EIP-3009 tokens.
type ExactEVMPayload struct {
	Signature     string            `json:"signature"`
	Authorization evm.Authorization `json:"authorization"`
}

// SettlementResponse is the server's settlement result, sent in PAYMENT-RESPONSE.
type SettlementResponse struct {
	Success      bool           `json:"success"`
	ErrorReason  string         `json:"errorReason,omitempty"`
	ErrorMessage string         `json:"errorMessage,omitempty"`
	Payer        string         `json:"payer,omitempty"`
	Transaction  string         `json:"transaction"`
	Network      string         `json:"network"`
	Amount       string         `json:"amount,omitempty"`
	Extensions   map[string]any `json:"extensions,omitempty"`
}

// VerifyResponse is a facilitator /verify result.
type VerifyResponse struct {
	IsValid        bool   `json:"isValid"`
	InvalidReason  string `json:"invalidReason,omitempty"`
	InvalidMessage string `json:"invalidMessage,omitempty"`
	Payer          string `json:"payer,omitempty"`
}

// FacilitatorRequest is the body of facilitator /verify and /settle.
type FacilitatorRequest struct {
	X402Version         int                 `json:"x402Version"`
	PaymentPayload      PaymentPayload      `json:"paymentPayload"`
	PaymentRequirements PaymentRequirements `json:"paymentRequirements"`
}

// Encode renders v as a header value: standard base64 of its JSON.
func Encode(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// Decode parses a base64 (standard or URL-safe, padded or not) JSON header value strictly.
func Decode(s string, v any) error {
	s = strings.TrimSpace(s)
	if len(s) > 64<<10 {
		return errors.New("header value too large")
	}
	var b []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err = enc.DecodeString(s); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("header is not base64: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("header JSON: %w", err)
	}
	return nil
}

// v1 is the x402 v1 402 body / requirements shape.
type v1Requirements struct {
	Scheme            string         `json:"scheme"`
	Network           string         `json:"network"`
	MaxAmountRequired string         `json:"maxAmountRequired"`
	Resource          string         `json:"resource"`
	Description       string         `json:"description"`
	MimeType          string         `json:"mimeType"`
	PayTo             string         `json:"payTo"`
	MaxTimeoutSeconds int64          `json:"maxTimeoutSeconds"`
	Asset             string         `json:"asset"`
	OutputSchema      any            `json:"outputSchema,omitempty"`
	Extra             map[string]any `json:"extra,omitempty"`
}

type v1Required struct {
	X402Version int              `json:"x402Version"`
	Error       string           `json:"error,omitempty"`
	Accepts     []v1Requirements `json:"accepts"`
}

// v1 network names and their CAIP-2 identifiers.
var v1Networks = map[string]string{
	"ethereum": "eip155:1", "sepolia": "eip155:11155111", "base": "eip155:8453", "base-sepolia": "eip155:84532",
	"avalanche": "eip155:43114", "avalanche-fuji": "eip155:43113", "polygon": "eip155:137", "polygon-amoy": "eip155:80002",
	"optimism": "eip155:10", "arbitrum": "eip155:42161",
}

// V1NetworkName maps a CAIP-2 identifier back to its x402 v1 name ("" when there is none).
func V1NetworkName(caip2 string) string {
	for k, v := range v1Networks {
		if v == caip2 {
			return k
		}
	}
	return ""
}

// ParseResponse extracts the payment challenge from a 402 response: the v2 PAYMENT-REQUIRED header,
// or a v1 JSON body. v1 requirements are converted to v2 (X402Version stays 1).
func ParseResponse(h http.Header, body []byte) (*PaymentRequired, error) {
	if v := h.Get(HeaderPaymentRequired); v != "" {
		var pr PaymentRequired
		if err := Decode(v, &pr); err != nil {
			return nil, err
		}
		if pr.X402Version != 2 {
			return nil, fmt.Errorf("%s: x402Version %d, want 2", HeaderPaymentRequired, pr.X402Version)
		}
		return &pr, pr.Validate()
	}
	var v1 v1Required
	if err := json.Unmarshal(body, &v1); err != nil || v1.X402Version != 1 {
		return nil, errors.New("402 response carries no x402 payment requirements")
	}
	pr := &PaymentRequired{X402Version: 1, Error: v1.Error}
	for _, r := range v1.Accepts {
		net := v1Networks[r.Network]
		if net == "" {
			net = r.Network
		}
		if pr.Resource == nil && r.Resource != "" {
			pr.Resource = &ResourceInfo{URL: r.Resource, Description: r.Description, MimeType: r.MimeType}
		}
		pr.Accepts = append(pr.Accepts, PaymentRequirements{Scheme: r.Scheme, Network: net, Amount: r.MaxAmountRequired,
			Asset: r.Asset, PayTo: r.PayTo, MaxTimeoutSeconds: r.MaxTimeoutSeconds, Extra: r.Extra})
	}
	return pr, pr.Validate()
}

// Validate checks the structural requirements of the challenge.
func (p *PaymentRequired) Validate() error {
	if len(p.Accepts) == 0 {
		return errors.New("payment requirements list is empty")
	}
	if len(p.Accepts) > 32 {
		return errors.New("too many payment requirements")
	}
	return nil
}

// ChainID returns the EIP-155 chain id of a CAIP-2 "eip155:<id>" network.
func ChainID(network string) (uint64, error) {
	ref, ok := strings.CutPrefix(network, "eip155:")
	if !ok {
		return 0, fmt.Errorf("network %q is not an eip155 network", network)
	}
	id, err := strconv.ParseUint(ref, 10, 64)
	if err != nil || id == 0 || ref != strconv.FormatUint(id, 10) {
		return 0, fmt.Errorf("network %q: bad chain id", network)
	}
	return id, nil
}

// TransferMethod returns extra.assetTransferMethod ("eip3009" when absent).
func (r PaymentRequirements) TransferMethod() string {
	if m, ok := r.Extra["assetTransferMethod"].(string); ok {
		return m
	}
	return TransferMethodEIP3009
}

// Domain returns the EIP-712 domain of an exact-EVM EIP-3009 requirement (token name and version
// come from extra).
func (r PaymentRequirements) Domain() (evm.Domain, error) {
	id, err := ChainID(r.Network)
	if err != nil {
		return evm.Domain{}, err
	}
	name, _ := r.Extra["name"].(string)
	version, _ := r.Extra["version"].(string)
	if name == "" || version == "" {
		return evm.Domain{}, errors.New("exact EVM requirements need extra.name and extra.version (the token's EIP-712 domain)")
	}
	return evm.Domain{Name: name, Version: version, ChainID: id, VerifyingContract: r.Asset}, nil
}

// NewNonce returns a random 32-byte EIP-3009 nonce.
func NewNonce() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "0x" + hex.EncodeToString(b)
}

// NewAuthorization builds the authorization for r, valid from now-skew until now+validity.
func NewAuthorization(r PaymentRequirements, from string, now time.Time, validity time.Duration) evm.Authorization {
	after := max(now.Add(-time.Minute).Unix(), 0)
	return evm.Authorization{From: from, To: r.PayTo, Value: r.Amount, ValidAfter: strconv.FormatInt(after, 10),
		ValidBefore: strconv.FormatInt(now.Add(validity).Unix(), 10), Nonce: NewNonce()}
}

// TypedData renders the EIP-712 typed data (eth_signTypedData_v4 JSON) of an authorization.
func TypedData(d evm.Domain, a evm.Authorization) json.RawMessage {
	td := map[string]any{
		"types": map[string]any{
			"EIP712Domain": []map[string]string{{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
				{"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}},
			evm.TransferWithAuthorization: []map[string]string{{"name": "from", "type": "address"}, {"name": "to", "type": "address"},
				{"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"}, {"name": "validBefore", "type": "uint256"},
				{"name": "nonce", "type": "bytes32"}},
		},
		"primaryType": evm.TransferWithAuthorization,
		"domain":      map[string]any{"name": d.Name, "version": d.Version, "chainId": d.ChainID, "verifyingContract": d.VerifyingContract},
		"message":     a,
	}
	b, _ := json.Marshal(td)
	return b
}

// BuildPayment wraps a signed authorization into the header the server expects: PAYMENT-SIGNATURE
// with a v2 PaymentPayload, or X-PAYMENT with the v1 shape.
func BuildPayment(pr *PaymentRequired, r PaymentRequirements, a evm.Authorization, sig []byte) (header, value string, err error) {
	p := ExactEVMPayload{Signature: "0x" + hex.EncodeToString(sig), Authorization: a}
	raw, _ := json.Marshal(p)
	if pr.X402Version == 1 {
		net := V1NetworkName(r.Network)
		if net == "" {
			net = r.Network
		}
		v, err := Encode(map[string]any{"x402Version": 1, "scheme": r.Scheme, "network": net, "payload": json.RawMessage(raw)})
		return HeaderXPayment, v, err
	}
	v, err := Encode(PaymentPayload{X402Version: 2, Resource: pr.Resource, Accepted: r, Payload: raw})
	return HeaderPaymentSignature, v, err
}

// ParseSettlement reads PAYMENT-RESPONSE (or the v1 X-PAYMENT-RESPONSE); nil when absent.
func ParseSettlement(h http.Header) (*SettlementResponse, error) {
	v := h.Get(HeaderPaymentResponse)
	if v == "" {
		v = h.Get(HeaderXPaymentResponse)
	}
	if v == "" {
		return nil, nil
	}
	var s SettlementResponse
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		if b, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(v)); err != nil {
			return nil, fmt.Errorf("payment response is not base64: %w", err)
		}
	}
	if err := json.Unmarshal(b, &s); err != nil { // lenient: servers add fields (v1 uses "networkId" etc.)
		return nil, fmt.Errorf("payment response JSON: %w", err)
	}
	return &s, nil
}
