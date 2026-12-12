package intent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	usdc    = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
	alice   = "0x00000000000000000000000000000000000a11ce"
	bob     = "0x0000000000000000000000000000000000000b0b"
	mallory = "0x000000000000000000000000000000000badbad0"
)

func verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close(context.Background()) })
	return v
}

func transferData(to string, amount uint64) string {
	return fmt.Sprintf("0xa9059cbb%064s%064x", strings.TrimPrefix(to, "0x"), amount)
}

func txPayload(to, data string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{"tx": map[string]any{"chainId": 1, "from": alice, "to": to, "data": data}})
	return b
}

func u64(v uint64) *uint64 { return &v }
func u32(v uint32) *uint32 { return &v }

func sendIntent() Intent {
	return Intent{Action: "transfer", ChainID: u64(1), From: alice, Token: usdc, Decimals: u32(6), Amount: "100", Recipient: bob}
}

func readFile(t *testing.T, p string) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEIP712SpecVector(t *testing.T) {
	v := verifier(t)
	mail := `{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"Person":[{"name":"name","type":"string"},{"name":"wallet","type":"address"}],"Mail":[{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]},"primaryType":"Mail","domain":{"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},"message":{"from":{"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},"to":{"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},"contents":"Hello, Bob!"}}`
	h, err := v.HashTypedData(context.Background(), json.RawMessage(mail))
	if err != nil {
		t.Fatal(err)
	}
	if h.Digest != "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2" {
		t.Fatalf("digest %s", h.Digest)
	}
}

func TestVerifyDecisions(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	ok, err := v.Verify(ctx, Request{Intent: sendIntent(), Payload: txPayload(usdc, transferData(bob, 100_000_000)), Descriptors: []json.RawMessage{readFile(t, "testdata/erc20-descriptor.json")}})
	if err != nil {
		t.Fatal(err)
	}
	if ok.Decision != Approved || ok.ClearSign == nil || ok.ClearSign.Fields[1].Value != "100 USDC" {
		t.Fatalf("expected approved clear-signed transfer, got %+v", ok)
	}
	bad, err := v.Verify(ctx, Request{Intent: sendIntent(), Payload: txPayload(usdc, transferData(mallory, 100_000_000))})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Decision != Rejected || !slices.Contains(bad.Codes(), "RECIPIENT_MISMATCH") {
		t.Fatalf("expected recipient rejection, got %+v", bad)
	}
}

func TestLintAndDecode(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	ds, err := v.Lint(ctx, readFile(t, "testdata/bad-descriptor.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) == 0 || ds[0].Severity != "error" {
		t.Fatalf("expected errors first, got %+v", ds)
	}
	d, err := v.Decode(ctx, usdc, transferData(bob, 5), nil)
	if err != nil || !strings.Contains(string(d), `"name":"transfer"`) {
		t.Fatalf("decode: %s %v", d, err)
	}
	if _, err := v.Decode(ctx, usdc, "0xdeadbeef", nil); err == nil || !strings.Contains(err.Error(), "decode_failed") {
		t.Fatalf("expected decode_failed, got %v", err)
	}
}

// testKey builds a ceg-signing Ed25519 key file natively; the WASM side re-derives and checks the kid.
func testKey() (priv, pub json.RawMessage) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 9
	pk := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	h := sha256.Sum256(append([]byte("ed25519\x00"), pk...))
	kid := hex.EncodeToString(h[:16])
	b64 := base64.RawURLEncoding.EncodeToString
	priv, _ = json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": b64(pk), "secret": b64(seed)})
	pub, _ = json.Marshal(map[string]string{"alg": "ed25519", "kid": kid, "public": b64(pk)})
	return priv, pub
}

func TestBindAndCheck(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	priv, pub := testKey()
	req := Request{Intent: sendIntent(), Payload: txPayload(usdc, transferData(bob, 100_000_000))}
	signed, err := v.Bind(ctx, ApprovalInput{Request: req, Key: priv, Now: 1000, TTL: 60, Approver: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	var k struct {
		Kid string `json:"kid"`
	}
	_ = json.Unmarshal(pub, &k)
	trust, _ := json.Marshal(map[string]any{"keys": map[string]any{k.Kid: map[string]any{"key": json.RawMessage(pub), "name": "ops"}}})
	in := sendIntent()
	r, err := v.CheckBinding(ctx, CheckInput{Approval: signed, Payload: req.Payload, Intent: &in, Trust: trust, Now: 1010})
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK {
		t.Fatalf("binding should hold: %+v", r.Failures)
	}
	r, err = v.CheckBinding(ctx, CheckInput{Approval: signed, Payload: txPayload(usdc, transferData(mallory, 100_000_000)), Trust: trust, Now: 1010})
	if err != nil || r.OK {
		t.Fatalf("swapped payload must fail: %+v %v", r, err)
	}
	// Rejected payloads cannot be approved.
	bad := Request{Intent: sendIntent(), Payload: txPayload(usdc, transferData(mallory, 1))}
	if _, err := v.Bind(ctx, ApprovalInput{Request: bad, Key: priv, Now: 1000}); err == nil || !strings.Contains(err.Error(), "not_approvable") {
		t.Fatalf("expected not_approvable, got %v", err)
	}
}

// fakeRPC serves a fixed EIP-1967 proxy and a simulation result, to exercise the Go drivers.
type fakeRPC struct{ calls []string }

func (f *fakeRPC) Call(_ context.Context, method string, params []any, out any) error {
	f.calls = append(f.calls, method)
	var res any
	switch method {
	case "eth_getCode":
		res = "0x6080"
		if a, _ := json.Marshal(params[0]); strings.Contains(string(a), "2222") {
			res = "0x6001"
		}
	case "eth_getStorageAt":
		a, _ := json.Marshal(params[0])
		s, _ := json.Marshal(params[1])
		res = "0x0"
		if strings.Contains(string(a), "1111") && strings.Contains(string(s), "360894a1") {
			res = "0x0000000000000000000000002222222222222222222222222222222222222222"
		}
	case "eth_simulateV1":
		return fmt.Errorf("the method eth_simulateV1 does not exist")
	case "debug_traceCall":
		res = map[string]any{"type": "CALL", "from": alice, "to": bob, "value": "0x10", "gasUsed": "0x5208"}
	default:
		return fmt.Errorf("unexpected %s", method)
	}
	b, _ := json.Marshal(res)
	return json.Unmarshal(b, out)
}

func TestDriversWithFakeRPC(t *testing.T) {
	v := verifier(t)
	ctx := context.Background()
	f := &fakeRPC{}
	r, err := v.ResolveProxy(ctx, f, "0x1111111111111111111111111111111111111111", "")
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsProxy || r.Implementation != "0x2222222222222222222222222222222222222222" || r.Chain[0].Kind != "eip1967" {
		t.Fatalf("resolution %+v", r)
	}
	e, err := v.Simulate(ctx, f, json.RawMessage(`{"from":"`+alice+`","to":"`+bob+`","value":"16"}`), "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Source != "debug_traceCall" || len(e.Deltas) != 2 {
		t.Fatalf("effects %+v", e)
	}
	// VerifyOnline pins the implementation.
	in := Intent{Action: "contract_call", ChainID: u64(1), From: alice, Contract: "0x1111111111111111111111111111111111111111", ExpectedImplementation: "0x3333333333333333333333333333333333333333", MaxNative: "1"}
	vd, err := v.VerifyOnline(ctx, f, Request{Intent: in, Payload: txPayload("0x1111111111111111111111111111111111111111", transferData(bob, 1))})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(vd.Codes(), "IMPLEMENTATION_MISMATCH") {
		t.Fatalf("expected IMPLEMENTATION_MISMATCH, got %v", vd.Codes())
	}
}
