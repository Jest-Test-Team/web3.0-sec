package x402

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func req() PaymentRequirements {
	return PaymentRequirements{Scheme: "exact", Network: "eip155:84532", Amount: "10000", Asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
		PayTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C", MaxTimeoutSeconds: 60, Extra: map[string]any{"name": "USDC", "version": "2"}}
}

func TestV2RoundTrip(t *testing.T) {
	pr := PaymentRequired{X402Version: 2, Resource: &ResourceInfo{URL: "https://api.example/weather"}, Accepts: []PaymentRequirements{req()}}
	v, err := Encode(pr)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set(HeaderPaymentRequired, v)
	got, err := ParseResponse(h, nil)
	if err != nil || got.Accepts[0].PayTo != req().PayTo || got.Resource.URL != "https://api.example/weather" {
		t.Fatalf("%v %+v", err, got)
	}
	a := NewAuthorization(got.Accepts[0], "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", time.Unix(1_700_000_000, 0), time.Minute)
	if a.ValidBefore != "1700000060" || len(a.Nonce) != 66 {
		t.Fatalf("%+v", a)
	}
	hn, hv, err := BuildPayment(got, got.Accepts[0], a, make([]byte, 65))
	if err != nil || hn != HeaderPaymentSignature {
		t.Fatal(err, hn)
	}
	var pp PaymentPayload
	if err := Decode(hv, &pp); err != nil || pp.Accepted.Amount != "10000" {
		t.Fatalf("%v %+v", err, pp)
	}
	var ex ExactEVMPayload
	if err := json.Unmarshal(pp.Payload, &ex); err != nil || ex.Authorization.To != req().PayTo {
		t.Fatal(err)
	}
}

func TestV1Compatibility(t *testing.T) {
	body := []byte(`{"x402Version":1,"error":"X-PAYMENT header is required","accepts":[{"scheme":"exact","network":"base-sepolia",
	"maxAmountRequired":"1000","resource":"https://api.example/x","description":"d","mimeType":"application/json",
	"payTo":"0x209693Bc6afc0C5328bA36FaF03C514EF312287C","maxTimeoutSeconds":60,"asset":"0x036CbD53842c5426634e7929541eC2318f3dCF7e",
	"extra":{"name":"USDC","version":"2"}}]}`)
	pr, err := ParseResponse(http.Header{}, body)
	if err != nil || pr.X402Version != 1 || pr.Accepts[0].Network != "eip155:84532" || pr.Accepts[0].Amount != "1000" {
		t.Fatalf("%v %+v", err, pr)
	}
	hn, hv, _ := BuildPayment(pr, pr.Accepts[0], NewAuthorization(pr.Accepts[0], "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", time.Now(), time.Minute), make([]byte, 65))
	var v1 map[string]any
	if hn != HeaderXPayment || Decode(hv, &v1) != nil || v1["network"] != "base-sepolia" {
		t.Fatalf("%s %v", hn, v1)
	}
}

func TestRejects(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderPaymentRequired, "!!!")
	if _, err := ParseResponse(h, nil); err == nil {
		t.Fatal("garbage accepted")
	}
	v, _ := Encode(map[string]any{"x402Version": 2, "accepts": []any{}, "smuggled": true})
	h.Set(HeaderPaymentRequired, v)
	if _, err := ParseResponse(h, nil); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseResponse(http.Header{}, []byte(`{}`)); err == nil {
		t.Fatal("empty 402 accepted")
	}
	for _, n := range []string{"eip155:0", "eip155:01", "solana:abc", "eip155:-1"} {
		if _, err := ChainID(n); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	r := req()
	delete(r.Extra, "name")
	if _, err := r.Domain(); err == nil {
		t.Fatal("domain without name")
	}
}
