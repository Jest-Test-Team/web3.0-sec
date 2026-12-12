package ap2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const payTo = "0x209693Bc6afc0C5328bA36FaF03C514EF312287C"

var now = time.Unix(1_800_000_000, 0)

func fixture(t *testing.T, constraints []any) (user, agent *ecdsa.PrivateKey, open string) {
	user, agent = key(t), key(t)
	var err error
	open, err = Issue(user, "user-1", "example+sd-jwt", map[string]any{
		"vct": VCTPaymentOpen, "constraints": constraints,
		"cnf": map[string]any{"jwk": PublicJWK(&agent.PublicKey, "")}, "iat": now.Unix() - 60, "exp": now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func payment() Payment {
	return Payment{TransactionID: TransactionID("eip155:84532", "0xUSDC", payTo, "1990000", "https://api.example/report"),
		Payee: Merchant{ID: strings.ToLower(payTo)}, Amount: Amount{199, "USD"}, Instrument: Instrument{ID: "eip155:84532/0xusdc", Type: "x402"},
		ExecutionDate: Today(now)}
}

func closed(p Payment) map[string]any {
	return map[string]any{"vct": VCTPayment, "transaction_id": p.TransactionID, "payee": map[string]any{"id": p.Payee.ID},
		"payment_amount":     map[string]any{"amount": p.Amount.Amount, "currency": p.Amount.Currency},
		"payment_instrument": map[string]any{"id": p.Instrument.ID, "type": p.Instrument.Type}}
}

func standard() []any {
	return []any{
		map[string]any{"type": "payment.amount_range", "currency": "USD", "min": 0, "max": 500},
		map[string]any{"type": "payment.allowed_payees", "allowed": []any{map[string]any{"id": strings.ToLower(payTo)}}},
		map[string]any{"type": "payment.budget", "max": 10.00, "currency": "USD"},
		map[string]any{"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 5},
	}
}

func opts(user *ecdsa.PrivateKey) VerifyOptions {
	return VerifyOptions{Root: TrustedKeys([]JWK{PublicJWK(&user.PublicKey, "user-1")}), Audience: "ceg-payment-gateway", Now: now}
}

func TestOpenClosedChain(t *testing.T) {
	user, agent, open := fixture(t, standard())
	chain, err := Present(agent, open, closed(payment()), "ceg-payment-gateway", "n-1", now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := VerifyChain(chain, opts(user))
	if err != nil {
		t.Fatal(err)
	}
	if c.TerminalNonce != "n-1" || len(c.Payloads) != 2 {
		t.Fatalf("%+v", c)
	}
	ev, err := Evaluate(c, payment(), Usage{}, "")
	if err != nil || len(ev.Violations) != 0 {
		t.Fatalf("%v %+v", err, ev.Violations)
	}
	if *ev.BudgetMinor != 1000 || *ev.MaxOccurrences != 5 || ev.Scope == "" {
		t.Fatalf("%+v", ev)
	}
	// Usage pushes it over budget / occurrences.
	ev, _ = Evaluate(c, payment(), Usage{Uses: 5, Spent: 900}, "")
	if len(ev.Violations) != 2 {
		t.Fatalf("%+v", ev.Violations)
	}
	// The closed mandate must describe the actual payment.
	other := payment()
	other.Payee.ID = "0xbad"
	other.Amount.Amount = 200
	ev, _ = Evaluate(c, other, Usage{}, "")
	if len(ev.Violations) < 2 {
		t.Fatalf("%+v", ev.Violations)
	}
}

func TestConstraintViolations(t *testing.T) {
	cs := []any{
		map[string]any{"type": "payment.amount_range", "currency": "USD", "max": 100},
		map[string]any{"type": "payment.allowed_payees", "allowed": []any{map[string]any{"id": "merchant_9"}}},
		map[string]any{"type": "payment.execution_date", "not_after": "2020-01-01"},
		map[string]any{"type": "payment.allowed_pisps", "allowed": []any{}},
		map[string]any{"type": "payment.agent_recurrence", "max_occurrences": 1},
	}
	user, agent, open := fixture(t, cs)
	chain, _ := Present(agent, open, closed(payment()), "ceg-payment-gateway", "n", now)
	c, err := VerifyChain(chain, opts(user))
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := Evaluate(c, payment(), Usage{}, "")
	codes := map[string]int{}
	for _, v := range ev.Violations {
		codes[v.Code]++
	}
	// amount, payee, date, recurrence-needs-budget -> invalid_mandate; pisps -> unresolved.
	if codes["invalid_mandate"] != 4 || codes["unresolved_constraint"] != 1 {
		t.Fatalf("%+v", ev.Violations)
	}
}

func TestTampering(t *testing.T) {
	user, agent, open := fixture(t, standard())
	good, _ := Present(agent, open, closed(payment()), "ceg-payment-gateway", "n", now)
	mustFail := func(name, chain string, o VerifyOptions) {
		t.Helper()
		if _, err := VerifyChain(chain, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	mustFail("wrong audience", good, VerifyOptions{Root: opts(user).Root, Audience: "other", Now: now})
	mustFail("untrusted root", good, VerifyOptions{Root: TrustedKeys([]JWK{PublicJWK(&key(t).PublicKey, "user-1")}), Audience: "ceg-payment-gateway", Now: now})
	mustFail("expired", good, VerifyOptions{Root: opts(user).Root, Audience: "ceg-payment-gateway", Now: now.Add(3 * time.Hour)})
	o := opts(user)
	o.Nonce = "other"
	mustFail("nonce", good, o)
	// A hop signed by someone other than the cnf key.
	forged, _ := Present(key(t), open, closed(payment()), "ceg-payment-gateway", "n", now)
	mustFail("wrong holder", forged, opts(user))
	// Swap the closed-mandate disclosure for another one (digest no longer referenced).
	parts := strings.Split(good, "~~")
	_, agent2, open2 := fixture(t, standard())
	other, _ := Present(agent2, open2, closed(payment()), "ceg-payment-gateway", "n", now)
	otherParts := strings.Split(other, "~~")
	mustFail("swapped hop", parts[0]+"~~"+otherParts[1], opts(user))
	// Flip one character of the disclosed open mandate.
	segs := strings.Split(parts[0], "~")
	d := []byte(segs[1])
	d[10] ^= 1
	segs[1] = string(d)
	mustFail("edited disclosure", strings.Join(segs, "~")+"~~"+parts[1], opts(user))
	// An extra, unreferenced disclosure.
	extra, _, _ := Disclosure(map[string]any{"x": 1})
	mustFail("unreferenced disclosure", parts[0]+"~"+extra+"~~"+parts[1], opts(user))
	// A terminal hop must not delegate further.
	c := closed(payment())
	c["cnf"] = map[string]any{"jwk": PublicJWK(&agent.PublicKey, "")}
	withCnf, _ := Present(agent, open, c, "ceg-payment-gateway", "n", now)
	mustFail("terminal cnf", withCnf, opts(user))
	if _, err := VerifyChain(good, opts(user)); err != nil {
		t.Fatal(err)
	}
}

func TestSpecExampleDigests(t *testing.T) {
	b, err := os.ReadFile("testdata/ap2-doc-open-mandate.txt")
	if err != nil {
		t.Fatal(err)
	}
	toks, err := SplitChain(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := newResolver(toks[0])
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.value(toks[0].Payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.used) != 2 {
		t.Fatalf("resolved %d of 2 disclosures", len(r.used))
	}
	m := items(v.(map[string]any))[0]
	var open OpenPaymentMandate
	if err := decodeInto(m, &open); err != nil || open.VCT != VCTPaymentOpen || len(open.Constraints) != 3 {
		t.Fatalf("%v %+v", err, open)
	}
	payee := open.Constraints[1].Allowed[0].(map[string]any)
	if payee["id"] != "merchant_1" {
		t.Fatalf("%v", payee)
	}
}
