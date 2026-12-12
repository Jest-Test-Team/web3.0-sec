package stepup

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
)

const origin = "https://pay.example.test"

func post(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestPasskeyStepUp(t *testing.T) {
	credFile := filepath.Join(t.TempDir(), "passkeys.json")
	m, err := New(Config{RPID: "pay.example.test", Origins: []string{origin}, Credentials: credFile})
	if err != nil {
		t.Fatal(err)
	}
	rp := virtualwebauthn.RelyingParty{ID: "pay.example.test", Name: "x", Origin: origin}
	auth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserHandle: []byte("alice")})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	// Registration.
	regID, cc, err := m.BeginRegistration("alice")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(cc)
	ao, err := virtualwebauthn.ParseAttestationOptions(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.FinishRegistration(regID, post(virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *ao))); err != nil {
		t.Fatal(err)
	}
	auth.AddCredential(cred)
	if !m.HasPasskey("alice") {
		t.Fatal("not registered")
	}

	approve := func(id string) error {
		opts, _, err := m.Options(id)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(opts)
		as, err := virtualwebauthn.ParseAssertionOptions(string(b))
		if err != nil {
			return err
		}
		return m.Finish(id, post(virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *as)))
	}

	binding := []byte("payment-1")
	c, err := m.Begin("alice", binding, "pay 50 USDC to 0xabc")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Consume(c.ID, binding); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("unapproved consumed: %v", err)
	}
	if err := approve(c.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.Consume(c.ID, []byte("payment-2")); !errors.Is(err, ErrBinding) {
		t.Fatalf("other payment: %v", err)
	}
	if err := m.Consume(c.ID, binding); err != nil {
		t.Fatal(err)
	}
	if err := m.Consume(c.ID, binding); !errors.Is(err, ErrUsed) {
		t.Fatalf("reuse: %v", err)
	}

	// An assertion from a different origin is rejected.
	c2, _ := m.Begin("alice", binding, "again")
	opts, _, _ := m.Options(c2.ID)
	ob, _ := json.Marshal(opts)
	as, _ := virtualwebauthn.ParseAssertionOptions(string(ob))
	evil := virtualwebauthn.RelyingParty{ID: "pay.example.test", Name: "x", Origin: "https://evil.example"}
	if err := m.Finish(c2.ID, post(virtualwebauthn.CreateAssertionResponse(evil, auth, cred, *as))); err == nil {
		t.Fatal("phishing origin accepted")
	}
	// Expiry.
	c3, _ := m.Begin("alice", binding, "late")
	m.Now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	if err := approve(c3.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	// Passkeys persist.
	m2, err := New(Config{RPID: "pay.example.test", Origins: []string{origin}, Credentials: credFile})
	if err != nil || !m2.HasPasskey("alice") {
		t.Fatal("passkey not persisted", err)
	}
	if _, err := m2.Begin("bob", binding, ""); !errors.Is(err, ErrNoPasskey) {
		t.Fatal(err)
	}
}
