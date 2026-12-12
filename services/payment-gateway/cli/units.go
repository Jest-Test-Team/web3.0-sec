package cli

import (
	"math/big"

	"github.com/Jest-Test-Team/web3.0-sec/services/payment-gateway/evm"
)

func evmUint(s string) *big.Int { return evm.MustUint(s) }

// firewallMinor converts atomic token units to 2-decimal minor units, rounding up (the
// gateway's AP2 mapping).
func firewallMinor(a *big.Int, decimals int) int64 {
	if decimals <= 2 {
		return new(big.Int).Mul(a, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(2-decimals)), nil)).Int64()
	}
	d := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals-2)), nil)
	q, m := new(big.Int).QuoRem(a, d, new(big.Int))
	if m.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return q.Int64()
}
