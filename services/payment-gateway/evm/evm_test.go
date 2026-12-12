package evm

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestKnownVectors(t *testing.T) {
	// Private key 1 -> the well-known address of the generator point.
	k := secp256k1.PrivKeyFromBytes(append(make([]byte, 31), 1))
	if got := PubkeyAddress(k.PubKey()); got != "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf" {
		t.Fatalf("address %s", got)
	}
	// EIP-55 test vectors.
	for _, s := range []string{"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"} {
		a, err := ParseAddress(s)
		if err != nil || Checksum(a) != s {
			t.Fatalf("%s: %v %s", s, err, Checksum(a))
		}
	}
	if _, err := ParseAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"); err == nil {
		t.Fatal("bad checksum accepted")
	}
	if hex.EncodeToString(Keccak256(nil)) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatal("keccak")
	}
}

func TestSignRecoverAndLowS(t *testing.T) {
	k, _ := secp256k1.GeneratePrivateKey()
	d := Keccak256([]byte("x"))
	sig := SignDigest(k, d)
	addr, err := RecoverAddress(d, sig)
	if err != nil || addr != PubkeyAddress(k.PubKey()) {
		t.Fatalf("%v %s", err, addr)
	}
	// High-s twin of the same signature is rejected (EIP-2 malleability).
	s := new(big.Int).SetBytes(sig[32:64])
	hi := append([]byte{}, sig...)
	new(big.Int).Sub(secp256k1.S256().N, s).FillBytes(hi[32:64])
	hi[64] ^= 1
	if _, err := Recover(d, hi); err == nil {
		t.Fatal("high-s accepted")
	}
	// FromRS normalizes a high-s pair and finds v.
	again, err := FromRS(new(big.Int).SetBytes(sig[:32]), new(big.Int).Sub(secp256k1.S256().N, s), d, k.PubKey())
	if err != nil || hex.EncodeToString(again) != hex.EncodeToString(sig) {
		t.Fatalf("FromRS %v", err)
	}
}

func TestUint256(t *testing.T) {
	for _, bad := range []string{"-1", "01", "+1", "1e3", "", "0x" + string(make([]byte, 0))} {
		if _, err := Uint256(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Uint256(new(big.Int).Lsh(big.NewInt(1), 256).String()); err == nil {
		t.Error("2^256 accepted")
	}
}
