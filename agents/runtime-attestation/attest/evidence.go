// Package attest is the wallet runtime attestation agent (N8): it measures a wallet or signer
// runtime (binaries, configuration), extends the measurements into a PCR, and produces a quote
// signed by a TPM attestation key (or, for development, by a software ECDSA key). Verification
// runs the Rust verifier (crates/attestation-verifier) embedded as WASM.
package attest

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
)

// DefaultPCR is the resettable debug PCR used for runtime measurements.
const DefaultPCR = 16

// Event is one measurement, in extend order.
type Event struct {
	PCR    int    `json:"pcr"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Evidence is what the agent sends to a verifier.
type Evidence struct {
	Spec      string            `json:"spec"`
	Mode      string            `json:"mode"` // tpm | software
	Attest    string            `json:"attest"`
	Signature string            `json:"signature"`
	PublicKey string            `json:"public_key"`
	PCRs      map[string]string `json:"pcrs"`
	EventLog  []Event           `json:"event_log"`
	Host      string            `json:"host,omitempty"`
}

// Replay extends the events into PCR values starting from zero, as a TPM would after reset.
func Replay(events []Event) (map[int][32]byte, error) {
	out := map[int][32]byte{}
	for _, e := range events {
		d, err := hex.DecodeString(e.Digest)
		if err != nil || len(d) != 32 {
			return nil, fmt.Errorf("%s: digest is not SHA-256 hex", e.Name)
		}
		cur := out[e.PCR]
		out[e.PCR] = sha256.Sum256(append(cur[:], d...))
	}
	return out, nil
}

// PCRHex renders PCR values as the evidence map.
func PCRHex(p map[int][32]byte) map[string]string {
	m := map[string]string{}
	for k, v := range p {
		m[strconv.Itoa(k)] = hex.EncodeToString(v[:])
	}
	return m
}

const (
	tpmGenerated     = 0xff544347
	stAttestQuote    = 0x8018
	algSHA256        = 0x000b
	algECDSA         = 0x0018
)

// buildAttest encodes a TPMS_ATTEST quote over SHA-256 PCRs (software mode). The layout is
// the TPM 2.0 one, so the same verifier checks both modes.
func buildAttest(signerName, nonce []byte, clock uint64, pcrs map[int][32]byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, tpmGenerated)
	b = binary.BigEndian.AppendUint16(b, stAttestQuote)
	b = binary.BigEndian.AppendUint16(b, uint16(len(signerName)))
	b = append(b, signerName...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(nonce)))
	b = append(b, nonce...)
	b = binary.BigEndian.AppendUint64(b, clock)
	b = binary.BigEndian.AppendUint32(b, 0) // resetCount
	b = binary.BigEndian.AppendUint32(b, 0) // restartCount
	b = append(b, 1)                        // safe
	b = binary.BigEndian.AppendUint64(b, 0) // firmwareVersion
	b = binary.BigEndian.AppendUint32(b, 1) // one bank
	b = binary.BigEndian.AppendUint16(b, algSHA256)
	sel := []byte{0, 0, 0}
	idx := make([]int, 0, len(pcrs))
	for i := range pcrs {
		if i >= 0 && i < 24 {
			idx = append(idx, i)
		}
	}
	sort.Ints(idx)
	h := sha256.New()
	for _, i := range idx {
		sel[i/8] |= 1 << (i % 8)
		v := pcrs[i]
		h.Write(v[:])
	}
	b = append(b, byte(len(sel)))
	b = append(b, sel...)
	b = binary.BigEndian.AppendUint16(b, 32)
	return append(b, h.Sum(nil)...)
}

// tpmtSignature encodes an ECDSA/SHA-256 TPMT_SIGNATURE.
func tpmtSignature(r, s []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, algECDSA)
	b = binary.BigEndian.AppendUint16(b, algSHA256)
	for _, x := range [][]byte{r, s} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(x)))
		b = append(b, x...)
	}
	return b
}
