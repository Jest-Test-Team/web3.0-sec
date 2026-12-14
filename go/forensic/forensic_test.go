package forensic

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
)

const tx170 = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000"
const eip155 = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }

func TestParsers(t *testing.T) {
	ctx := context.Background()
	p, err := New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)
	r, err := p.BTCTx(ctx, mustHex(tx170), "", nil)
	if err != nil || !r.Valid {
		t.Fatalf("%v %+v", err, r)
	}
	var btc struct{ Txid string }
	_ = json.Unmarshal(r.Result, &btc)
	if btc.Txid != "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16" {
		t.Fatal(btc.Txid)
	}
	r, _ = p.EVMTx(ctx, mustHex(eip155), nil)
	var evm struct {
		Hash    string
		ChainID int `json:"chain_id"`
	}
	_ = json.Unmarshal(r.Result, &evm)
	if !r.Valid || evm.ChainID != 1 || evm.Hash != "0x33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788" {
		t.Fatalf("%+v %s", r, r.Result)
	}
	r, _ = p.RLP(ctx, mustHex("8105"), nil)
	if r.Valid || r.Error.Code != "NON_CANONICAL_BYTE" {
		t.Fatalf("%+v", r)
	}
	r, _ = p.ABI(ctx, "transfer(address,uint256)", mustHex("a9059cbb0000000000000000000000001111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000000a"), nil)
	if !r.Valid {
		t.Fatalf("%+v", r.Error)
	}
	r, _ = p.EVMTx(ctx, mustHex(eip155), &Limits{MaxInput: 10})
	if r.Valid || r.Error.Code != "INPUT_TOO_LARGE" {
		t.Fatalf("limits: %+v", r)
	}
}
