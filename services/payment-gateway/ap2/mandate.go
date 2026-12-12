package ap2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Mandate type identifiers (vct).
const (
	VCTPayment     = "mandate.payment.1"
	VCTPaymentOpen = "mandate.payment.open.1"
)

// Merchant identifies a payee.
type Merchant struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Website string `json:"website,omitempty"`
}

// Amount is an amount in ISO 4217 minor units.
type Amount struct {
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
}

// Instrument is a payment instrument.
type Instrument struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

// PaymentMandate is a closed Payment Mandate.
type PaymentMandate struct {
	VCT               string         `json:"vct"`
	TransactionID     string         `json:"transaction_id"`
	Payee             Merchant       `json:"payee"`
	PaymentAmount     Amount         `json:"payment_amount"`
	PaymentInstrument Instrument     `json:"payment_instrument"`
	ExecutionDate     string         `json:"execution_date,omitempty"`
	RiskData          map[string]any `json:"risk_data,omitempty"`
	Iat               int64          `json:"iat,omitempty"`
	Exp               int64          `json:"exp,omitempty"`
}

// Constraint is one open-mandate constraint; only the fields of its type are set.
type Constraint struct {
	Type                     string   `json:"type"`
	Allowed                  []any    `json:"allowed,omitempty"`
	Currency                 string   `json:"currency,omitempty"`
	Min                      *int64   `json:"min,omitempty"`
	Max                      *float64 `json:"max,omitempty"`
	Frequency                string   `json:"frequency,omitempty"`
	MaxOccurrences           *int64   `json:"max_occurrences,omitempty"`
	NotBefore                string   `json:"not_before,omitempty"`
	NotAfter                 string   `json:"not_after,omitempty"`
	ConditionalTransactionID string   `json:"conditional_transaction_id,omitempty"`
}

// OpenPaymentMandate is an open Payment Mandate: constraints for future payments by the cnf key.
type OpenPaymentMandate struct {
	VCT               string         `json:"vct"`
	Constraints       []Constraint   `json:"constraints"`
	Cnf               map[string]any `json:"cnf"`
	Payee             *Merchant      `json:"payee,omitempty"`
	PaymentAmount     *Amount        `json:"payment_amount,omitempty"`
	PaymentInstrument *Instrument    `json:"payment_instrument,omitempty"`
	ExecutionDate     *string        `json:"execution_date,omitempty"`
	Iat               int64          `json:"iat,omitempty"`
	Exp               int64          `json:"exp,omitempty"`
}

func decodeInto(m map[string]any, v any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	return d.Decode(v)
}

// Violation is a failed check; Code follows AP2 errors (invalid_mandate, unresolved_constraint).
type Violation struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Payment is the payment the gateway is about to make, expressed in AP2 terms.
type Payment struct {
	TransactionID string
	Payee         Merchant
	Amount        Amount
	Instrument    Instrument
	ExecutionDate string // YYYY-MM-DD
}

// Usage is what the open mandate has already been used for (from the gateway's store).
type Usage struct {
	Uses  int64
	Spent int64 // minor units
}

// Evaluation is the outcome of checking a verified chain against a payment.
type Evaluation struct {
	// Scope identifies the open mandate for usage accounting: the hash of its issuer JWT.
	Scope      string              `json:"scope"`
	Open       *OpenPaymentMandate `json:"open,omitempty"`
	Closed     *PaymentMandate     `json:"closed"`
	Violations []Violation         `json:"violations,omitempty"`
	// Limits the gateway must enforce atomically when it reserves the payment.
	BudgetMinor    *int64 `json:"budget_minor,omitempty"`
	MaxOccurrences *int64 `json:"max_occurrences,omitempty"`
}

func merchantMatches(c, t Merchant) bool {
	if c.ID != "" && t.ID != "" {
		return strings.EqualFold(c.ID, t.ID)
	}
	return c.Name != "" && c.Website != "" && c.Name == t.Name && c.Website == t.Website
}

// Evaluate checks the chain's closed mandate against the payment and, when the chain starts with
// an open mandate, the closed mandate against the open mandate's pre-set claims and constraints
// (unknown constraints fail, as AP2 requires). usage is the open mandate's prior use.
func Evaluate(c *Chain, p Payment, usage Usage, openCheckoutHash string) (*Evaluation, error) {
	if len(c.Payloads) == 0 {
		return nil, errors.New("ap2: empty chain")
	}
	ev := &Evaluation{}
	bad := func(code, f string, a ...any) {
		ev.Violations = append(ev.Violations, Violation{code, fmt.Sprintf(f, a...)})
	}
	last := c.Payloads[len(c.Payloads)-1]
	if last["vct"] != VCTPayment {
		return nil, fmt.Errorf("ap2: final mandate vct %v, want %s", last["vct"], VCTPayment)
	}
	var closed PaymentMandate
	if err := decodeInto(last, &closed); err != nil {
		return nil, fmt.Errorf("ap2: closed mandate: %w", err)
	}
	ev.Closed = &closed
	scope, err := HashB64(c.Tokens[0].IssuerJWT, c.Tokens[0].SDAlg())
	if err != nil {
		return nil, err
	}
	ev.Scope = scope
	// The closed mandate must describe exactly this payment.
	if closed.TransactionID != p.TransactionID {
		bad("invalid_mandate", "transaction_id %q does not bind this payment (want %q)", closed.TransactionID, p.TransactionID)
	}
	if !merchantMatches(closed.Payee, p.Payee) {
		bad("invalid_mandate", "mandate payee %q, payment goes to %q", closed.Payee.ID, p.Payee.ID)
	}
	if closed.PaymentAmount != p.Amount {
		bad("invalid_mandate", "mandate amount %d %s, payment is %d %s", closed.PaymentAmount.Amount, closed.PaymentAmount.Currency, p.Amount.Amount, p.Amount.Currency)
	}
	if closed.PaymentInstrument.ID != p.Instrument.ID {
		bad("invalid_mandate", "mandate instrument %q, payment uses %q", closed.PaymentInstrument.ID, p.Instrument.ID)
	}
	if len(c.Payloads) == 1 {
		return ev, nil
	}
	if len(c.Payloads) != 2 {
		bad("unresolved_constraint", "delegation chains longer than open+closed are not supported")
		return ev, nil
	}
	if c.Payloads[0]["vct"] != VCTPaymentOpen {
		return nil, fmt.Errorf("ap2: first mandate vct %v, want %s", c.Payloads[0]["vct"], VCTPaymentOpen)
	}
	var open OpenPaymentMandate
	if err := decodeInto(c.Payloads[0], &open); err != nil {
		return nil, fmt.Errorf("ap2: open mandate: %w", err)
	}
	ev.Open = &open
	if open.Payee != nil && !merchantMatches(*open.Payee, closed.Payee) {
		bad("invalid_mandate", "pre-set payee %q changed to %q", open.Payee.ID, closed.Payee.ID)
	}
	if open.PaymentAmount != nil && *open.PaymentAmount != closed.PaymentAmount {
		bad("invalid_mandate", "pre-set amount changed")
	}
	if open.PaymentInstrument != nil && *open.PaymentInstrument != closed.PaymentInstrument {
		bad("invalid_mandate", "pre-set payment_instrument changed")
	}
	if open.ExecutionDate != nil && *open.ExecutionDate != closed.ExecutionDate {
		bad("invalid_mandate", "pre-set execution_date changed")
	}
	has := map[string]bool{}
	for _, k := range open.Constraints {
		has[k.Type] = true
	}
	if has["payment.agent_recurrence"] && (!has["payment.amount_range"] || !has["payment.budget"]) {
		bad("invalid_mandate", "payment.agent_recurrence requires payment.amount_range and payment.budget")
	}
	amt := closed.PaymentAmount
	for _, k := range open.Constraints {
		switch k.Type {
		case "payment.amount_range":
			if k.Currency != "" && k.Currency != amt.Currency {
				bad("invalid_mandate", "amount_range currency %s, payment %s", k.Currency, amt.Currency)
			}
			if k.Min != nil && amt.Amount < *k.Min {
				bad("invalid_mandate", "amount %d below minimum %d", amt.Amount, *k.Min)
			}
			if k.Max != nil && float64(amt.Amount) > *k.Max {
				bad("invalid_mandate", "amount %d above maximum %v", amt.Amount, *k.Max)
			}
		case "payment.allowed_payees":
			ok := false
			for _, a := range k.Allowed {
				m, _ := a.(map[string]any)
				var mm Merchant
				if m != nil && decodeInto(m, &mm) == nil && merchantMatches(mm, closed.Payee) {
					ok = true
				}
			}
			if !ok {
				bad("invalid_mandate", "payee %q is not an allowed payee", closed.Payee.ID)
			}
		case "payment.allowed_payment_instruments":
			ok := false
			for _, a := range k.Allowed {
				if m, _ := a.(map[string]any); m != nil && m["id"] == closed.PaymentInstrument.ID {
					ok = true
				}
			}
			if !ok {
				bad("invalid_mandate", "instrument %q is not allowed", closed.PaymentInstrument.ID)
			}
		case "payment.execution_date":
			d := closed.ExecutionDate
			if d == "" {
				d = p.ExecutionDate
			}
			if k.NotBefore != "" && d < k.NotBefore[:min(len(k.NotBefore), len(d))] {
				bad("invalid_mandate", "execution date %s before %s", d, k.NotBefore)
			}
			if k.NotAfter != "" && d > k.NotAfter[:min(len(k.NotAfter), len(d))] {
				bad("invalid_mandate", "execution date %s after %s", d, k.NotAfter)
			}
		case "payment.budget":
			if k.Max == nil || k.Currency != amt.Currency {
				bad("invalid_mandate", "budget currency %s, payment %s", k.Currency, amt.Currency)
				continue
			}
			maxMinor := int64(math.Round(*k.Max * 100))
			ev.BudgetMinor = &maxMinor
			if usage.Spent+amt.Amount > maxMinor {
				bad("invalid_mandate", "cumulative spend %d would exceed budget %d", usage.Spent+amt.Amount, maxMinor)
			}
		case "payment.agent_recurrence":
			if k.MaxOccurrences != nil {
				ev.MaxOccurrences = k.MaxOccurrences
				if usage.Uses >= *k.MaxOccurrences {
					bad("invalid_mandate", "maximum occurrences reached: %d >= %d", usage.Uses, *k.MaxOccurrences)
				}
			}
		case "payment.reference":
			if openCheckoutHash == "" || openCheckoutHash != k.ConditionalTransactionID {
				bad("unresolved_constraint", "payment.reference needs the open checkout mandate it names")
			}
		default:
			bad("unresolved_constraint", "unsupported constraint %q", k.Type)
		}
	}
	return ev, nil
}

// TransactionID binds an x402 payment to an AP2 closed mandate (profile ceg-x402-binding-v1):
// base64url(SHA-256) of the JSON object {"amount","asset","network","payTo","resource"} with keys
// in that order, no whitespace, addresses lower-cased.
func TransactionID(network, asset, payTo, amount, resource string) string {
	b, _ := json.Marshal(struct {
		Amount   string `json:"amount"`
		Asset    string `json:"asset"`
		Network  string `json:"network"`
		PayTo    string `json:"payTo"`
		Resource string `json:"resource"`
	}{amount, strings.ToLower(asset), network, strings.ToLower(payTo), resource})
	h := sha256.Sum256(b)
	return b64.EncodeToString(h[:])
}

// Today formats an execution date.
func Today(t time.Time) string { return t.UTC().Format("2006-01-02") }
