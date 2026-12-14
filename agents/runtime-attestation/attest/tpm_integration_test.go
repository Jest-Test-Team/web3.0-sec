//go:build integration

package attest

import (
	"context"
	"os"
	"testing"
)

// Run with an swtpm: docker compose -f deploy/compose/dev.yml up -d swtpm
// CEG_SWTPM=tcp://127.0.0.1:2321 go test -tags integration ./attest
func TestTPMQuote(t *testing.T) {
	addr := os.Getenv("CEG_SWTPM")
	if addr == "" {
		addr = "tcp://127.0.0.1:2321"
	}
	ctx := context.Background()
	m, _ := fixture(t)
	events, err := Measure(m)
	if err != nil {
		t.Fatal(err)
	}
	tpm, err := OpenTPM(addr)
	if err != nil {
		t.Skipf("no TPM at %s: %v", addr, err)
	}
	nonce := []byte("integration-nonce")
	ev, err := tpm.Quote(nonce, events)
	if err != nil {
		tpm.Close()
		t.Fatal(err)
	}
	// The TPM's PCR must equal the software replay of the event log.
	replay, _ := Replay(events)
	if PCRHex(replay)["16"] != ev.PCRs["16"] {
		t.Fatalf("TPM PCR16 %s, replay %s", ev.PCRs["16"], PCRHex(replay)["16"])
	}
	v, _ := NewVerifier(ctx)
	defer v.Close(ctx)
	got, err := v.Verify(ctx, ev, nonce, PolicyFrom(ev, true))
	if err != nil || !got.Trusted {
		t.Fatalf("%v %+v", err, got)
	}
	// Same TPM, same template → same attestation key (pinnable). swtpm serves one
	// connection at a time, so close the first session before opening the second.
	first := tpm.PublicKey()
	tpm.Close()
	again, err := OpenTPM(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.PublicKey() != first {
		t.Fatal("attestation key not stable")
	}
}
