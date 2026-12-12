package ethtx

import (
	"context"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/signer"
)

// EIP-155 example transaction (https://eips.ethereum.org/EIPS/eip-155).
func TestEIP155Vector(t *testing.T) {
	tx := Tx{Nonce: 9, GasPrice: big.NewInt(20e9), Gas: 21000, Value: new(big.Int).Mul(big.NewInt(1e9), big.NewInt(1e9))}
	to, _ := hex.DecodeString("3535353535353535353535353535353535353535")
	copy(tx.To[:], to)
	if got := hex.EncodeToString(tx.SigningHash(1)); got != "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53" {
		t.Fatal(got)
	}
	l, _ := signer.NewLocal("4646464646464646464646464646464646464646464646464646464646464646")
	s, err := Sign(context.Background(), l, tx, 1)
	if err != nil {
		t.Fatal(err)
	}
	const want = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
	if hex.EncodeToString(s.Raw) != want {
		t.Fatalf("raw %x", s.Raw)
	}
	d, err := Decode(s.Raw)
	if err != nil || d.From != s.From || d.ChainID != 1 || d.Tx.Nonce != 9 || d.Hash != s.Hash || d.From != "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F" {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := Decode(s.Raw[:40]); err == nil {
		t.Fatal("truncated accepted")
	}
}
